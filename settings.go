package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	maxSystemNameLength    = 100
	maxPrivacyPolicyLength = 50000
)

var (
	hexColorPattern                 = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	supportedPrivacyPolicyLanguages = map[string]bool{
		"fi": true,
		"en": true,
	}
)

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

	if settings.PrivacyPolicy == nil {
		settings.PrivacyPolicy = map[string]string{}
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

func (s *Server) isPublicCalendar(ctx context.Context) (bool, error) {
	var doc struct {
		PublicCalendar bool `bson:"public_calendar"`
	}
	err := s.db.Collection("settings").FindOne(
		ctx,
		bson.M{},
		options.FindOne().SetProjection(bson.M{"public_calendar": 1}),
	).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return false, nil
		}
		return false, err
	}
	return doc.PublicCalendar, nil
}

func (s *Server) settingsHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, sess *SessionInfo) (int, error) {
	settings, err := s.getSettings(r.Context(), isAdminSession(sess))
	if err != nil {
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, settings)
}

func validateGroups(groups any) ([]string, error) {
	values, ok := groups.([]any)
	if !ok {
		return nil, errors.New("invalid type for groups")
	}

	keys := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, val := range values {
		strVal, ok := val.(string)
		if !ok {
			return nil, errors.New("invalid type for groups")
		}
		if strVal == "" {
			return nil, errors.New("empty_value")
		}
		if keys[strVal] {
			return nil, errors.New("already_exists")
		}
		keys[strVal] = true
		result = append(result, strVal)
	}

	return result, nil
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

func validatePrivacyPolicy(val any) (map[string]string, error) {
	rawMap, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("invalid_privacy_policy")
	}

	result := make(map[string]string, len(supportedPrivacyPolicyLanguages))
	for lang, rawText := range rawMap {
		if !supportedPrivacyPolicyLanguages[lang] {
			return nil, errors.New("invalid_privacy_policy")
		}
		text, ok := rawText.(string)
		if !ok {
			return nil, errors.New("invalid_privacy_policy")
		}
		trimmed := strings.TrimSpace(text)
		if utf8.RuneCountInString(trimmed) > maxPrivacyPolicyLength {
			return nil, errors.New("invalid_privacy_policy")
		}
		if trimmed != "" {
			result[lang] = trimmed
		}
	}

	return result, nil
}

func (s *Server) auditCourtCategoryChanges(ctx context.Context, r *http.Request, actor string, prevGroups, nextGroups []string) {
	prevSet := make(map[string]struct{}, len(prevGroups))
	for _, g := range prevGroups {
		prevSet[g] = struct{}{}
	}
	nextSet := make(map[string]struct{}, len(nextGroups))
	for _, g := range nextGroups {
		nextSet[g] = struct{}{}
	}

	changed := false
	for _, g := range nextGroups {
		if _, existed := prevSet[g]; !existed {
			changed = true
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryCourtCategory,
				Action:   AuditActionCreate,
				AssetID:  g,
				Status:   AuditStatusAllowed,
				Message:  fmt.Sprintf("Created court category %q", g),
			})
		}
	}
	for _, g := range prevGroups {
		if _, exists := nextSet[g]; !exists {
			changed = true
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryCourtCategory,
				Action:   AuditActionDelete,
				AssetID:  g,
				Status:   AuditStatusAllowed,
				Message:  fmt.Sprintf("Deleted court category %q", g),
			})
		}
	}
	if !changed && !slices.Equal(prevGroups, nextGroups) {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryCourtCategory,
			Action:   AuditActionMove,
			AssetID:  "groups",
			Status:   AuditStatusAllowed,
			Message:  "Reordered court categories",
		})
	}
}

func (s *Server) updateSettingsHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	c := s.db.Collection("settings")

	obj := bson.M{}
	var hasGroups bool
	var nextGroups []string
	var orgFields []string

	if val, ok := m["open_registration"]; ok {
		obj["open_registration"] = val
		orgFields = append(orgFields, "open_registration")
	}
	if _, ok := m["public_calendar"]; ok {
		if !isOwnerSession(sess) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   sessionUsername(sess),
				Category: AuditCategoryOrg,
				Action:   AuditActionUpdate,
				AssetID:  "public_calendar",
				Status:   AuditStatusDenied,
				Message:  "Denied updating public calendar setting: insufficient permissions",
			})
			return http.StatusForbidden, errors.New("unauthorized")
		}
		enabled, ok := paramBool(m, "public_calendar")
		if !ok {
			return http.StatusBadRequest, errors.New("invalid_parameter")
		}
		obj["public_calendar"] = enabled
		orgFields = append(orgFields, "public_calendar")
	}
	if val, ok := m["user_details"]; ok {
		obj["user_details"] = val
		orgFields = append(orgFields, "user_details")
	}
	if val, ok := m["groups"]; ok {
		parsedGroups, err := validateGroups(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["groups"] = val
		hasGroups = true
		nextGroups = parsedGroups
	}
	if val, ok := m["help_text"]; ok {
		obj["help_text"] = val
		orgFields = append(orgFields, "help_text")
	}
	if val, ok := m["privacy_policy"]; ok {
		policy, err := validatePrivacyPolicy(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["privacy_policy"] = policy
		orgFields = append(orgFields, "privacy_policy")
	}
	if val, ok := m["unique"]; ok {
		obj["unique"] = val
		orgFields = append(orgFields, "unique")
	}
	if val, ok := m["restricted"]; ok {
		obj["restricted"] = val
		orgFields = append(orgFields, "restricted")
	}
	if val, ok := m["system_name"]; ok {
		name, err := validateSystemName(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["system_name"] = name
		orgFields = append(orgFields, "system_name")
	}
	if val, ok := m["primary_color"]; ok {
		color, err := validateHexColor(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["primary_color"] = color
		orgFields = append(orgFields, "primary_color")
	}
	if val, ok := m["secondary_color"]; ok {
		color, err := validateHexColor(val)
		if err != nil {
			return http.StatusBadRequest, err
		}
		obj["secondary_color"] = color
		orgFields = append(orgFields, "secondary_color")
	}

	if len(obj) == 0 {
		return http.StatusOK, nil
	}

	var prevGroups []string
	if hasGroups {
		prevSettings, err := s.getSettings(ctx, true)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		prevGroups = prevSettings.Groups
	}

	if _, err := c.UpdateOne(ctx, bson.M{}, bson.M{"$set": obj}, options.UpdateOne().SetUpsert(true)); err != nil {
		return http.StatusInternalServerError, err
	}

	actor := sessionUsername(sess)
	if hasGroups {
		s.auditCourtCategoryChanges(ctx, r, actor, prevGroups, nextGroups)
	}
	if len(orgFields) > 0 {
		sort.Strings(orgFields)
		assetID := "settings"
		msg := "Updated organization settings: " + strings.Join(orgFields, ", ")
		if len(orgFields) == 1 {
			assetID = orgFields[0]
			switch orgFields[0] {
			case "help_text":
				msg = "Updated help text"
			case "privacy_policy":
				msg = "Updated privacy policy"
			case "open_registration":
				if enabled, ok := paramBool(m, "open_registration"); ok {
					if enabled {
						msg = "Enabled open registration"
					} else {
						msg = "Disabled open registration"
					}
				}
			case "public_calendar":
				if enabled, ok := paramBool(m, "public_calendar"); ok {
					if enabled {
						msg = "Enabled public calendar"
					} else {
						msg = "Disabled public calendar"
					}
				}
			case "user_details":
				msg = "Updated required user details"
			}
		}
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryOrg,
			Action:   AuditActionUpdate,
			AssetID:  assetID,
			Status:   AuditStatusAllowed,
			Message:  msg,
		})
	}

	return http.StatusOK, nil
}
