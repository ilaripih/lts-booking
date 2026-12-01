package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	logoAssetID         = "logo"
	maxLogoBytes        = 512 * 1024
	maxLogoMultipartMem = maxLogoBytes + 64*1024
	maxLogoDimension    = 4096
)

var (
	pngSignature      = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}
	cssCommentPattern = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssURLPattern     = regexp.MustCompile(`(?i)url\s*\(\s*['"]?([^)'"\s]+)`)

	disallowedSVGTags = map[string]bool{
		"script":        true,
		"foreignobject": true,
		"iframe":        true,
		"object":        true,
		"embed":         true,
		"applet":        true,
		"base":          true,
		"meta":          true,
		"link":          true,
		"handler":       true,
		"listener":      true,
		"set":           true,
	}

	uriAttributes = map[string]bool{
		"href":       true,
		"src":        true,
		"action":     true,
		"formaction": true,
	}
)

func isValidPNG(data []byte) bool {
	if !bytes.HasPrefix(data, pngSignature) {
		return false
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return false
	}
	return cfg.Width > 0 && cfg.Height > 0 && cfg.Width <= maxLogoDimension && cfg.Height <= maxLogoDimension
}

func isSafeCSS(raw string) bool {
	cleaned := cssCommentPattern.ReplaceAllString(raw, "")
	lower := strings.ToLower(cleaned)
	if strings.Contains(lower, "javascript:") ||
		strings.Contains(lower, "vbscript:") ||
		strings.Contains(lower, "expression(") ||
		strings.Contains(lower, "@import") {
		return false
	}
	for _, match := range cssURLPattern.FindAllStringSubmatch(cleaned, -1) {
		if len(match) >= 2 && !strings.HasPrefix(strings.TrimSpace(match[1]), "#") {
			return false
		}
	}
	return true
}

func isValidSVG(data []byte) bool {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true

	hasRoot := false
	inStyle := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return hasRoot
		}
		if err != nil {
			return false
		}

		switch t := tok.(type) {
		case xml.Directive:
			// Disallow DOCTYPE and ENTITY declarations.
			return false
		case xml.ProcInst:
			// Allow standard <?xml ...?> prolog only; disallow <?xml-stylesheet?> etc.
			if !strings.EqualFold(t.Target, "xml") {
				return false
			}
		case xml.StartElement:
			tag := strings.ToLower(t.Name.Local)
			if !hasRoot {
				if tag != "svg" {
					return false
				}
				hasRoot = true
			}
			if disallowedSVGTags[tag] {
				return false
			}
			if tag == "style" {
				inStyle = true
			}
			for _, attr := range t.Attr {
				attrName := strings.ToLower(attr.Name.Local)
				if strings.HasPrefix(attrName, "on") {
					return false
				}
				if uriAttributes[attrName] {
					val := strings.TrimSpace(attr.Value)
					if val != "" && !strings.HasPrefix(val, "#") {
						return false
					}
				}
				if attrName == "style" && !isSafeCSS(attr.Value) {
					return false
				}
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "style") {
				inStyle = false
			}
		case xml.CharData:
			if inStyle && !isSafeCSS(string(t)) {
				return false
			}
		}
	}
}

func detectAndValidateLogo(data []byte) (string, error) {
	if isValidPNG(data) {
		return "image/png", nil
	}
	if isValidSVG(data) {
		return "image/svg+xml", nil
	}
	return "", errors.New("invalid_logo_format")
}

func (s *Server) getLogoAsset(ctx context.Context) (*Asset, error) {
	var asset Asset
	err := s.db.Collection("assets").FindOne(ctx, bson.M{"_id": logoAssetID}).Decode(&asset)
	if err != nil {
		return nil, err
	}
	return &asset, nil
}

func etagMatches(headerValue, etag string) bool {
	for candidate := range strings.SplitSeq(headerValue, ",") {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == "*" || trimmed == etag || strings.TrimPrefix(trimmed, "W/") == etag {
			return true
		}
	}
	return false
}

func writeLogoResponse(w http.ResponseWriter, r *http.Request, asset *Asset) {
	etag := fmt.Sprintf("%q", asset.Hash)
	w.Header().Set("Content-Type", asset.ContentType)
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")

	if r.URL.Query().Get("v") == asset.Hash {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
	}

	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(asset.Data); err != nil {
		slog.Warn("failed to write logo response", "err", err)
	}
}

func (s *Server) getLogoHandler(w http.ResponseWriter, r *http.Request) {
	asset, err := s.getLogoAsset(r.Context())
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			http.NotFound(w, r)
			return
		}
		slog.Error("failed to load logo asset", "err", err)
		http.Error(w, "database_error", http.StatusInternalServerError)
		return
	}

	writeLogoResponse(w, r, asset)
}

func (s *Server) faviconHandler(w http.ResponseWriter, r *http.Request) {
	asset, err := s.getLogoAsset(r.Context())
	if err == nil {
		writeLogoResponse(w, r, asset)
		return
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		slog.Error("failed to load logo asset for favicon", "err", err)
		http.Error(w, "database_error", http.StatusInternalServerError)
		return
	}

	faviconPath := filepath.Join(s.appDir, "favicon.ico")
	if _, statErr := os.Stat(faviconPath); statErr != nil {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, faviconPath)
}

func (s *Server) uploadLogoHandler(w http.ResponseWriter, r *http.Request) {
	sess, err := s.store.Get(r, sessionName)
	if err != nil {
		slog.Error("session load failed", "path", r.URL.Path, "remote", r.RemoteAddr, "err", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	username := sessionUsername(sess)
	if username == "" || !isAdminSession(sess) {
		s.recordAudit(r.Context(), r, auditEvent{
			UserID:   username,
			Category: AuditCategoryOrg,
			Action:   AuditActionUpdate,
			AssetID:  logoAssetID,
			Status:   AuditStatusDenied,
			Message:  "Unauthorized attempt to upload organization logo",
		})
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLogoMultipartMem)
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "missing_parameter", http.StatusBadRequest)
		return
	}

	var data []byte
	found := false
	for {
		part, nextErr := mr.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(nextErr, &maxBytesErr) {
				http.Error(w, "logo_too_large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "missing_parameter", http.StatusBadRequest)
			return
		}

		if part.FormName() != "logo" {
			_ = part.Close()
			continue
		}

		found = true
		readData, readErr := io.ReadAll(io.LimitReader(part, maxLogoBytes+1))
		_ = part.Close()
		if readErr != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(readErr, &maxBytesErr) {
				http.Error(w, "logo_too_large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid_logo_format", http.StatusBadRequest)
			return
		}
		data = readData
		break
	}

	if !found || len(data) == 0 {
		http.Error(w, "missing_parameter", http.StatusBadRequest)
		return
	}
	if len(data) > maxLogoBytes {
		http.Error(w, "logo_too_large", http.StatusRequestEntityTooLarge)
		return
	}

	contentType, err := detectAndValidateLogo(data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:16])

	asset := Asset{
		ID:          logoAssetID,
		ContentType: contentType,
		Data:        data,
		Hash:        hash,
		UpdatedAt:   time.Now().UTC(),
	}

	if _, err := s.db.Collection("assets").ReplaceOne(
		r.Context(),
		bson.M{"_id": logoAssetID},
		asset,
		options.Replace().SetUpsert(true),
	); err != nil {
		slog.Error("failed to store logo asset", "err", err)
		http.Error(w, "database_error", http.StatusInternalServerError)
		return
	}

	if _, err := s.db.Collection("settings").UpdateOne(
		r.Context(),
		bson.M{},
		bson.M{"$set": bson.M{"logo_version": hash}},
		options.UpdateOne().SetUpsert(true),
	); err != nil {
		slog.Error("failed to update logo_version in settings", "err", err)
		http.Error(w, "database_error", http.StatusInternalServerError)
		return
	}

	s.recordAudit(r.Context(), r, auditEvent{
		UserID:   username,
		Category: AuditCategoryOrg,
		Action:   AuditActionUpdate,
		AssetID:  logoAssetID,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Uploaded organization logo (%s)", contentType),
	})

	status, writeErr := writeJSON(w, map[string]string{"logo_version": hash})
	if writeErr != nil {
		http.Error(w, writeErr.Error(), status)
	}
}

func (s *Server) deleteLogoHandler(_ http.ResponseWriter, r *http.Request, _ map[string]any, sess *sessions.Session) (int, error) {
	if _, err := s.db.Collection("assets").DeleteOne(r.Context(), bson.M{"_id": logoAssetID}); err != nil {
		return http.StatusInternalServerError, err
	}

	if _, err := s.db.Collection("settings").UpdateOne(
		r.Context(),
		bson.M{},
		bson.M{"$set": bson.M{"logo_version": ""}},
		options.UpdateOne().SetUpsert(true),
	); err != nil {
		return http.StatusInternalServerError, err
	}

	s.recordAudit(r.Context(), r, auditEvent{
		UserID:   sessionUsername(sess),
		Category: AuditCategoryOrg,
		Action:   AuditActionDelete,
		AssetID:  logoAssetID,
		Status:   AuditStatusAllowed,
		Message:  "Deleted organization logo",
	})

	return http.StatusOK, nil
}
