package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const maxSystemNameLength = 100

var hexColorPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func (s *Server) getSettings(ctx context.Context, isAdmin bool) (*Settings, error) {
	c := s.db.Collection("settings")

	var settings Settings
	if err := c.FindOne(ctx, bson.M{}).Decode(&settings); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			settings.OpenRegistration = true
		} else {
			return nil, err
		}
	}

	// Don't return restricted fields to non-admins.
	if !isAdmin {
		filtered := make([]CustomUserDetail, 0, len(settings.UserDetails))
		for _, detail := range settings.UserDetails {
			if !detail.Restricted {
				filtered = append(filtered, detail)
			}
		}
		settings.UserDetails = filtered
	}

	return &settings, nil
}

func (s *Server) settingsHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, sess *sessions.Session) (int, error) {
	settings, err := s.getSettings(r.Context(), isAdminSession(sess))
	if err != nil {
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, settings)
}

func validateGroups(groups any) error {
	values, ok := groups.([]any)
	if !ok {
		return errors.New("invalid type for groups")
	}

	keys := make(map[string]bool, len(values))
	for _, val := range values {
		strVal, ok := val.(string)
		if !ok {
			return errors.New("invalid type for groups")
		}
		if strVal == "" {
			return errors.New("empty_value")
		}
		if keys[strVal] {
			return errors.New("already_exists")
		}
		keys[strVal] = true
	}

	return nil
}

func validateSystemName(val any) (string, error) {
	strVal, ok := val.(string)
	if !ok {
		return "", errors.New("invalid_system_name")
	}
	trimmed := strings.TrimSpace(strVal)
	if utf8.RuneCountInString(trimmed) > maxSystemNameLength {
		return "", errors.New("invalid_system_name")
	}
	return trimmed, nil
}

func validateHexColor(val any) (string, error) {
	strVal, ok := val.(string)
	if !ok {
		return "", errors.New("invalid_color")
	}
	trimmed := strings.TrimSpace(strVal)
	if trimmed == "" {
		return "", nil
	}
	if !hexColorPattern.MatchString(trimmed) {
		return "", errors.New("invalid_color")
	}
	return strings.ToLower(trimmed), nil
}

func (s *Server) updateSettingsHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
	c := s.db.Collection("settings")

	obj := bson.M{}
	if val, ok := m["open_registration"]; ok {
		obj["open_registration"] = val
	}
	if val, ok := m["user_details"]; ok {
		obj["user_details"] = val
	}
	if val, ok := m["groups"]; ok {
		if err := validateGroups(val); err != nil {
			return http.StatusBadRequest, err
		}
		obj["groups"] = val
	}
	if val, ok := m["help_text"]; ok {
		obj["help_text"] = val
	}
	if val, ok := m["unique"]; ok {
		obj["unique"] = val
	}
	if val, ok := m["restricted"]; ok {
		obj["restricted"] = val
	}
	if val, ok := m["system_name"]; ok {
		name, err := validateSystemName(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["system_name"] = name
	}
	if val, ok := m["primary_color"]; ok {
		color, err := validateHexColor(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["primary_color"] = color
	}
	if val, ok := m["secondary_color"]; ok {
		color, err := validateHexColor(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["secondary_color"] = color
	}

	if len(obj) == 0 {
		return http.StatusOK, nil
	}

	if _, err := c.UpdateOne(r.Context(), bson.M{}, bson.M{"$set": obj}, options.UpdateOne().SetUpsert(true)); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}
