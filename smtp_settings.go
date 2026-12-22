package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	emailSettingsCollectionName = "email_settings"
	smtpSettingsDocID           = "smtp"

	envEncryptionKey      = "LTS_BOOKING_ENCRYPTION_KEY"
	encryptedSecretPrefix = "enc:v1:"
	aes256KeyBytes        = 32

	maxSMTPHostLength          = 255
	maxSMTPFieldLength         = 255
	maxSMTPPasswordBytes       = 512
	maxEncryptedPasswordLength = 4096
)

var (
	errEncryptionKeyNotConfigured = errors.New("encryption_key_not_configured")
	errSMTPPasswordDecryptFailed  = errors.New("smtp_decrypt_failed")
)

// parseEncryptionKey decodes a 32-byte AES-256 key from either 64 hex characters
// (e.g. `openssl rand -hex 32`) or Base64 (e.g. `openssl rand -base64 32`).
// An empty input returns (nil, nil) to indicate encryption is unconfigured.
func parseEncryptionKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	if len(trimmed) == aes256KeyBytes*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == aes256KeyBytes {
			return decoded, nil
		}
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == aes256KeyBytes {
			return decoded, nil
		}
	}

	return nil, fmt.Errorf("%s must decode to exactly %d bytes (64 hex chars or base64)", envEncryptionKey, aes256KeyBytes)
}

func loadEncryptionKeyFromEnv() ([]byte, error) {
	return parseEncryptionKey(os.Getenv(envEncryptionKey))
}

func encryptSecret(key []byte, plaintext string) (string, error) {
	if len(key) != aes256KeyBytes {
		return "", errEncryptionKeyNotConfigured
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encryptedSecretPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSecret(key []byte, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if len(key) != aes256KeyBytes {
		return "", errEncryptionKeyNotConfigured
	}
	payload, ok := strings.CutPrefix(encoded, encryptedSecretPrefix)
	if !ok {
		return "", errSMTPPasswordDecryptFailed
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return "", errSMTPPasswordDecryptFailed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errSMTPPasswordDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", errSMTPPasswordDecryptFailed
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", errSMTPPasswordDecryptFailed
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errSMTPPasswordDecryptFailed
	}
	return string(plaintext), nil
}

func validateSMTPHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxSMTPHostLength || strings.Contains(trimmed, "://") ||
		strings.ContainsAny(trimmed, " \t\r\n/\\*?@#") {
		return "", errors.New("invalid_smtp_host")
	}

	if addr, err := netip.ParseAddr(strings.Trim(trimmed, "[]")); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			return "", errors.New("invalid_smtp_host")
		}
		return addr.String(), nil
	}

	if strings.Contains(trimmed, ":") {
		return "", errors.New("invalid_smtp_host")
	}
	lower := strings.ToLower(strings.TrimSuffix(trimmed, "."))
	if lower == "" {
		return "", errors.New("invalid_smtp_host")
	}
	for label := range strings.SplitSeq(lower, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid_smtp_host")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid_smtp_host")
		}
		for i := range len(label) {
			if !isDNSLabelChar(label[i]) {
				return "", errors.New("invalid_smtp_host")
			}
		}
	}
	return lower, nil
}

func validateSMTPPort(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultSMTPPort, nil
	}
	portNum, err := strconv.Atoi(trimmed)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", errors.New("invalid_smtp_port")
	}
	return strconv.Itoa(portNum), nil
}

func validateSMTPTLSMode(raw, port string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		if port == "465" {
			return "tls", nil
		}
		return "starttls", nil
	}
	switch mode {
	case "starttls", "tls", "none":
		return mode, nil
	default:
		return "", errors.New("invalid_smtp_tls_mode")
	}
}

func validateSMTPFrom(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("invalid_smtp_from")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > maxSMTPFieldLength {
		return "", errors.New("invalid_smtp_from")
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", errors.New("invalid_smtp_from")
	}
	if _, err := validateEmail(addr.Address); err != nil {
		return "", errors.New("invalid_smtp_from")
	}
	return trimmed, nil
}

func validateSMTPUsername(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("invalid_smtp_username")
	}
	trimmed := strings.TrimSpace(raw)
	if utf8.RuneCountInString(trimmed) > maxSMTPFieldLength {
		return "", errors.New("invalid_smtp_username")
	}
	return trimmed, nil
}

func validateSMTPPassword(raw string) error {
	if len(raw) > maxSMTPPasswordBytes || strings.ContainsAny(raw, "\r\n\x00") {
		return errors.New("invalid_smtp_password")
	}
	return nil
}

func (s *Server) getEmailSettingsDoc(ctx context.Context) (*EmailSettings, error) {
	if s.db == nil {
		return &EmailSettings{ID: smtpSettingsDocID}, nil
	}
	var doc EmailSettings
	err := s.db.Collection(emailSettingsCollectionName).FindOne(ctx, bson.M{"_id": smtpSettingsDocID}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return &EmailSettings{ID: smtpSettingsDocID}, nil
		}
		return nil, err
	}
	return &doc, nil
}

func (s *Server) smtpSettingsResponse(doc *EmailSettings) SMTPSettingsResponse {
	port := doc.Port
	if port == "" && doc.Host != "" {
		port = defaultSMTPPort
	}
	tlsMode := doc.TLSMode
	if tlsMode == "" && doc.Host != "" {
		if port == "465" {
			tlsMode = "tls"
		} else {
			tlsMode = "starttls"
		}
	}
	return SMTPSettingsResponse{
		Host:                    doc.Host,
		Port:                    port,
		Username:                doc.Username,
		HasPassword:             doc.EncryptedPassword != "",
		From:                    doc.From,
		TLSMode:                 tlsMode,
		EncryptionKeyConfigured: len(s.encryptionKey) == aes256KeyBytes,
	}
}

func (s *Server) loadSMTPConfig(ctx context.Context) (SMTPConfig, error) {
	doc, err := s.getEmailSettingsDoc(ctx)
	if err != nil {
		return SMTPConfig{}, err
	}
	if doc.Host == "" {
		return SMTPConfig{}, nil
	}

	password := ""
	if doc.EncryptedPassword != "" {
		password, err = decryptSecret(s.encryptionKey, doc.EncryptedPassword)
		if err != nil {
			return SMTPConfig{}, err
		}
	}

	port := doc.Port
	if port == "" {
		port = defaultSMTPPort
	}
	tlsMode := doc.TLSMode
	if tlsMode == "" {
		if port == "465" {
			tlsMode = "tls"
		} else {
			tlsMode = "starttls"
		}
	}

	return SMTPConfig{
		Host:     doc.Host,
		Port:     port,
		Username: doc.Username,
		Password: password,
		From:     doc.From,
		TLSMode:  tlsMode,
	}, nil
}

func (s *Server) newSMTPSender(cfg SMTPConfig) EmailSender {
	if s.smtpSenderFactory != nil {
		return s.smtpSenderFactory(cfg)
	}
	return NewSMTPEmailSender(cfg)
}

func (s *Server) smtpSettingsHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, _ *SessionInfo) (int, error) {
	doc, err := s.getEmailSettingsDoc(r.Context())
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return writeJSON(w, s.smtpSettingsResponse(doc))
}

func paramPortString(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", true
	}
	switch val := v.(type) {
	case string:
		return val, true
	case float64:
		if val != float64(int(val)) {
			return "", false
		}
		return strconv.Itoa(int(val)), true
	case int:
		return strconv.Itoa(val), true
	default:
		return "", false
	}
}

func (s *Server) updateSMTPSettingsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()

	rawHost, ok := paramString(m, "host")
	if !ok {
		if _, exists := m["host"]; exists {
			return http.StatusBadRequest, errors.New("invalid_smtp_host")
		}
	}

	host, err := validateSMTPHost(rawHost)
	if err != nil {
		return http.StatusBadRequest, err
	}

	var doc EmailSettings
	now := s.currentTime().UTC().Truncate(time.Millisecond)
	if host == "" {
		// Clearing host disables SMTP and reverts to stdout logging; clear stored secret as well.
		doc = EmailSettings{
			ID:                smtpSettingsDocID,
			Host:              "",
			Port:              "",
			Username:          "",
			EncryptedPassword: "",
			From:              "",
			TLSMode:           "",
			UpdatedAt:         now,
		}
	} else {
		rawPort, ok := paramPortString(m, "port")
		if !ok {
			return http.StatusBadRequest, errors.New("invalid_smtp_port")
		}
		port, err := validateSMTPPort(rawPort)
		if err != nil {
			return http.StatusBadRequest, err
		}

		rawTLSMode, _ := paramString(m, "tls_mode")
		if _, exists := m["tls_mode"]; exists {
			if _, isStr := paramString(m, "tls_mode"); !isStr {
				return http.StatusBadRequest, errors.New("invalid_smtp_tls_mode")
			}
		}
		tlsMode, err := validateSMTPTLSMode(rawTLSMode, port)
		if err != nil {
			return http.StatusBadRequest, err
		}

		rawFrom, _ := paramString(m, "from")
		from, err := validateSMTPFrom(rawFrom)
		if err != nil {
			return http.StatusBadRequest, err
		}

		rawUsername, _ := paramString(m, "username")
		if _, exists := m["username"]; exists {
			if _, isStr := paramString(m, "username"); !isStr {
				return http.StatusBadRequest, errors.New("invalid_smtp_username")
			}
		}
		username, err := validateSMTPUsername(rawUsername)
		if err != nil {
			return http.StatusBadRequest, err
		}

		rawPassword, hasPasswordParam := paramString(m, "password")
		if _, exists := m["password"]; exists && !hasPasswordParam {
			return http.StatusBadRequest, errors.New("invalid_smtp_password")
		}
		clearPassword, _ := paramBool(m, "clear_password")

		existing, err := s.getEmailSettingsDoc(ctx)
		if err != nil {
			return http.StatusInternalServerError, err
		}

		encryptedPassword := existing.EncryptedPassword
		if rawPassword != "" {
			if err := validateSMTPPassword(rawPassword); err != nil {
				return http.StatusBadRequest, err
			}
			enc, err := encryptSecret(s.encryptionKey, rawPassword)
			if err != nil {
				if errors.Is(err, errEncryptionKeyNotConfigured) {
					return http.StatusServiceUnavailable, errEncryptionKeyNotConfigured
				}
				return http.StatusInternalServerError, err
			}
			encryptedPassword = enc
		} else if clearPassword {
			encryptedPassword = ""
		}

		doc = EmailSettings{
			ID:                smtpSettingsDocID,
			Host:              host,
			Port:              port,
			Username:          username,
			EncryptedPassword: encryptedPassword,
			From:              from,
			TLSMode:           tlsMode,
			UpdatedAt:         now,
		}
	}

	if _, err := s.db.Collection(emailSettingsCollectionName).ReplaceOne(
		ctx,
		bson.M{"_id": smtpSettingsDocID},
		&doc,
		options.Replace().SetUpsert(true),
	); err != nil {
		return http.StatusInternalServerError, err
	}

	msg := "Disabled SMTP settings"
	if doc.Host != "" {
		msg = fmt.Sprintf("Updated SMTP settings (host: %s, port: %s, tls: %s, from: %s)", doc.Host, doc.Port, doc.TLSMode, doc.From)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   sessionUsername(sess),
		Category: AuditCategoryOrg,
		Action:   AuditActionUpdate,
		AssetID:  smtpSettingsDocID,
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return writeJSON(w, s.smtpSettingsResponse(&doc))
}

func (s *Server) testSMTPSettingsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actor := sessionUsername(sess)

	rawTo, hasTo := paramString(m, "to")
	if !hasTo || strings.TrimSpace(rawTo) == "" {
		if sess != nil && sess.User != nil {
			rawTo = sess.User.Email
		}
	}
	to, err := validateEmail(rawTo)
	if err != nil {
		return http.StatusBadRequest, errors.New("invalid_email")
	}
	lang, _ := paramString(m, "language")

	cfg, err := s.loadSMTPConfig(ctx)
	if err != nil {
		if errors.Is(err, errEncryptionKeyNotConfigured) {
			return http.StatusServiceUnavailable, errEncryptionKeyNotConfigured
		}
		if errors.Is(err, errSMTPPasswordDecryptFailed) {
			return http.StatusInternalServerError, errSMTPPasswordDecryptFailed
		}
		return http.StatusInternalServerError, err
	}
	if cfg.Host == "" {
		return http.StatusBadRequest, errors.New("smtp_not_configured")
	}

	if allowed, retryAfter := s.smtpTestLimiter.Allow("smtp_test"); !allowed {
		setRetryAfterHeader(w, retryAfter)
		return http.StatusTooManyRequests, errors.New("rate_limited")
	}

	settings, settingsErr := s.getSettings(ctx, true)
	systemName := ""
	if settingsErr == nil {
		systemName = settings.SystemName
	}
	msg := buildTestEmail(to, systemName, lang)

	if err := s.newSMTPSender(cfg).Send(ctx, msg); err != nil {
		slog.Warn("SMTP test email failed", "host", sanitizeLogValue(cfg.Host), "port", sanitizeLogValue(cfg.Port), "err", err)
		return http.StatusBadGateway, errors.New("smtp_test_failed")
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   actor,
		Category: AuditCategoryOrg,
		Action:   AuditActionUpdate,
		AssetID:  "smtp_test",
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Sent SMTP test email to %s", to),
	})

	return writeJSON(w, map[string]string{"sent_to": to})
}
