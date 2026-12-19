package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestSettingsHandlersAndValidation(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")

	// Default settings when collection is empty: open_registration defaults to true.
	anon := env.newClient()
	resp, body := anon.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("default settings status = %d: %s", resp.StatusCode, body)
	}
	var st Settings
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode default settings: %v", err)
	}
	if !st.OpenRegistration {
		t.Fatalf("expected default OpenRegistration = true")
	}
	if st.PublicCalendar {
		t.Fatalf("expected default PublicCalendar = false")
	}

	// Admin updates settings including restricted custom detail, groups, help text.
	admin := env.newClient()
	admin.login("admin", "admin123")

	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"open_registration": false,
		"groups":            []string{"Sisäkentät", "Padel"},
		"help_text":         "Tervetuloa!",
		"unique":            true,
		"restricted":        false,
		"user_details": []map[string]any{
			{"name": "Jäsenyystyyppi", "type": 1, "options": []string{"Aikuisjäsen"}, "unique": false, "restricted": false},
			{"name": "Avainkortti", "type": 0, "options": []string{}, "unique": true, "restricted": true},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update_settings status = %d: %s", resp.StatusCode, body)
	}

	// Empty update_settings payload is a safe no-op.
	resp, body = admin.postJSON("/api/update_settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("empty update_settings status = %d: %s", resp.StatusCode, body)
	}

	// Non-admin does NOT see restricted fields.
	resp, body = anon.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("anon settings status = %d", resp.StatusCode)
	}
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode anon settings: %v", err)
	}
	if st.OpenRegistration || len(st.Groups) != 2 || st.HelpText != "Tervetuloa!" {
		t.Fatalf("unexpected anon settings: %+v", st)
	}
	if len(st.UserDetails) != 1 || st.UserDetails[0].Name != "Jäsenyystyyppi" {
		t.Fatalf("expected restricted detail filtered out for non-admin, got %+v", st.UserDetails)
	}

	// Admin sees all fields including restricted ones.
	resp, body = admin.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin settings status = %d", resp.StatusCode)
	}
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode admin settings: %v", err)
	}
	if len(st.UserDetails) != 2 {
		t.Fatalf("expected 2 user_details for admin, got %+v", st.UserDetails)
	}

	// Group validation error cases.
	invalidGroupPayloads := []struct {
		name    string
		groups  any
		wantErr string
	}{
		{"non-array", "not-a-list", "invalid type for groups"},
		{"non-string item", []any{"Valid", 123}, "invalid type for groups"},
		{"empty item", []any{"Valid", ""}, "empty_value"},
		{"duplicate item", []any{"Padel", "Padel"}, "already_exists"},
	}
	for _, tc := range invalidGroupPayloads {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := admin.postJSON("/api/update_settings", map[string]any{"groups": tc.groups})
			if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != tc.wantErr {
				t.Fatalf("got (%d, %q), want (400, %q)", resp.StatusCode, body, tc.wantErr)
			}
		})
	}

	// System customization fields (system_name, primary_color, secondary_color).
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"system_name":     "  LTS ajanvaraus  ",
		"primary_color":   "#1E56A0",
		"secondary_color": "#2E7D32",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update customization status = %d: %s", resp.StatusCode, body)
	}

	resp, body = anon.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("anon settings after customization status = %d", resp.StatusCode)
	}
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode customized settings: %v", err)
	}
	if st.SystemName != "LTS ajanvaraus" || st.PrimaryColor != "#1e56a0" || st.SecondaryColor != "#2e7d32" {
		t.Fatalf("unexpected customized settings: %+v", st)
	}

	// Empty strings reset customization fields back to defaults.
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"system_name":     "",
		"primary_color":   "",
		"secondary_color": "",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset customization status = %d: %s", resp.StatusCode, body)
	}
	resp, body = anon.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("anon settings after reset status = %d", resp.StatusCode)
	}
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode reset settings: %v", err)
	}
	if st.SystemName != "" || st.PrimaryColor != "" || st.SecondaryColor != "" {
		t.Fatalf("expected reset settings to be empty, got %+v", st)
	}

	// Validation errors for system_name and color fields.
	invalidCustomizationPayloads := []struct {
		name    string
		payload map[string]any
		wantErr string
	}{
		{"non-string system_name", map[string]any{"system_name": 123}, "invalid_system_name"},
		{"too long system_name", map[string]any{"system_name": strings.Repeat("a", maxSystemNameLength+1)}, "invalid_system_name"},
		{"non-string primary_color", map[string]any{"primary_color": 123}, "invalid_color"},
		{"short primary_color", map[string]any{"primary_color": "#fff"}, "invalid_color"},
		{"named primary_color", map[string]any{"primary_color": "blue"}, "invalid_color"},
		{"invalid secondary_color", map[string]any{"secondary_color": "#gggggg"}, "invalid_color"},
	}
	for _, tc := range invalidCustomizationPayloads {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := admin.postJSON("/api/update_settings", tc.payload)
			if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != tc.wantErr {
				t.Fatalf("got (%d, %q), want (400, %q)", resp.StatusCode, body, tc.wantErr)
			}
		})
	}

	// Privacy policy updates across supported languages, trimming, clearing, and audit logging.
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"privacy_policy": map[string]any{
			"fi": "  Seuran oma tietosuojaseloste  ",
			"en": "  Club privacy policy  ",
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update privacy_policy status = %d: %s", resp.StatusCode, body)
	}

	resp, body = anon.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("anon settings after privacy_policy status = %d", resp.StatusCode)
	}
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode settings with privacy_policy: %v", err)
	}
	if st.PrivacyPolicy["fi"] != "Seuran oma tietosuojaseloste" || st.PrivacyPolicy["en"] != "Club privacy policy" {
		t.Fatalf("unexpected privacy_policy: %+v", st.PrivacyPolicy)
	}

	// Clearing privacy_policy with empty/whitespace strings resets it to an empty map.
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"privacy_policy": map[string]any{
			"fi": "   ",
			"en": "",
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear privacy_policy status = %d: %s", resp.StatusCode, body)
	}
	resp, body = anon.postJSON("/api/settings", map[string]any{})
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode cleared privacy_policy settings: %v", err)
	}
	if len(st.PrivacyPolicy) != 0 {
		t.Fatalf("expected empty privacy_policy after reset, got %+v", st.PrivacyPolicy)
	}

	// Audit log records privacy policy updates cleanly.
	resp, body = admin.get("/api/audit_logs?category=org&limit=20")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get org audit logs = (%d, %q)", resp.StatusCode, body)
	}
	var auditPage AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &auditPage); err != nil {
		t.Fatalf("decode audit logs: %v", err)
	}
	var sawPrivacyAudit bool
	for _, entry := range auditPage.Logs {
		if entry.AssetID == "privacy_policy" && entry.Status == AuditStatusAllowed && entry.Message == "Updated privacy policy" {
			sawPrivacyAudit = true
			break
		}
	}
	if !sawPrivacyAudit {
		t.Fatalf("expected privacy_policy audit log entry, got %+v", auditPage.Logs)
	}

	// Validation errors for privacy_policy.
	invalidPrivacyPayloads := []struct {
		name    string
		payload map[string]any
	}{
		{"non-object privacy_policy", map[string]any{"privacy_policy": "plain text"}},
		{"unsupported language key", map[string]any{"privacy_policy": map[string]any{"sv": "Integritetspolicy"}}},
		{"non-string language value", map[string]any{"privacy_policy": map[string]any{"fi": 123}}},
		{"too long privacy_policy", map[string]any{"privacy_policy": map[string]any{"en": strings.Repeat("a", maxPrivacyPolicyLength+1)}}},
	}
	for _, tc := range invalidPrivacyPayloads {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := admin.postJSON("/api/update_settings", tc.payload)
			if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_privacy_policy" {
				t.Fatalf("got (%d, %q), want (400, %q)", resp.StatusCode, body, "invalid_privacy_policy")
			}
		})
	}
}

func TestPublicCalendarSettingAndAccessControl(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "owner", Name: "Owner", Level: "owner"}, "owner1234567")
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin1234567")
	env.seedUser(User{Username: "matti", Name: "Matti", Level: "user"}, "password1234")
	court := env.seedCourt(Court{Name: "Kenttä 1", Group: "Sisäkentät"})

	anon := env.newClient()
	user := env.newClient()
	user.login("matti", "password1234")
	admin := env.newClient()
	admin.login("admin", "admin1234567")
	owner := env.newClient()
	owner.login("owner", "owner1234567")

	assertCalendarAccess := func(c *testClient, label string, wantStatus int) {
		t.Helper()
		checks := []struct {
			name   string
			invoke func() (testResponse, string)
		}{
			{"POST /api/courts", func() (testResponse, string) {
				return c.postJSON("/api/courts", map[string]any{})
			}},
			{"POST /api/court", func() (testResponse, string) {
				return c.postJSON("/api/court", map[string]any{"_id": court.ID.Hex()})
			}},
			{"POST /api/court_closures", func() (testResponse, string) {
				return c.postJSON("/api/court_closures", map[string]any{})
			}},
			{"POST /api/bookings", func() (testResponse, string) {
				return c.postJSON("/api/bookings", map[string]any{
					"date_begin": "2026-06-01",
					"date_end":   "2026-06-01",
				})
			}},
			{"GET /api/bookings", func() (testResponse, string) {
				return c.get("/api/bookings?date_begin=2026-06-01&date_end=2026-06-01")
			}},
		}
		for _, chk := range checks {
			resp, body := chk.invoke()
			if resp.StatusCode != wantStatus {
				t.Fatalf("%s %s = (%d, %q), want %d", label, chk.name, resp.StatusCode, body, wantStatus)
			}
		}
	}

	// Default (public_calendar = false): anonymous visitors are blocked, logged-in users succeed.
	assertCalendarAccess(anon, "anon default private", http.StatusUnauthorized)
	assertCalendarAccess(user, "user default private", http.StatusOK)

	// Regular user cannot update public_calendar (401 from authAdmin).
	resp, body := user.postJSON("/api/update_settings", map[string]any{"public_calendar": true})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("user update public_calendar = (%d, %q), want 401", resp.StatusCode, body)
	}

	// Non-owner admin cannot update public_calendar (403 forbidden) and no other field in the same payload is persisted.
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"public_calendar": true,
		"system_name":     "Should Not Save",
	})
	if resp.StatusCode != http.StatusForbidden || strings.TrimSpace(body) != "unauthorized" {
		t.Fatalf("admin update public_calendar = (%d, %q), want (403, unauthorized)", resp.StatusCode, body)
	}
	resp, body = anon.postJSON("/api/settings", map[string]any{})
	var st Settings
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if st.PublicCalendar || st.SystemName != "" {
		t.Fatalf("expected settings unchanged after denied admin update, got %+v", st)
	}

	// Invalid type for public_calendar returns 400 invalid_parameter.
	resp, body = owner.postJSON("/api/update_settings", map[string]any{"public_calendar": "not-a-bool"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_parameter" {
		t.Fatalf("invalid public_calendar = (%d, %q), want (400, invalid_parameter)", resp.StatusCode, body)
	}

	// Owner enables public_calendar -> anonymous visitors now have access to all calendar endpoints.
	resp, body = owner.postJSON("/api/update_settings", map[string]any{"public_calendar": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner enable public_calendar = (%d, %q), want 200", resp.StatusCode, body)
	}
	resp, body = anon.postJSON("/api/settings", map[string]any{})
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if !st.PublicCalendar {
		t.Fatalf("expected PublicCalendar = true after owner update")
	}
	assertCalendarAccess(anon, "anon when public", http.StatusOK)

	// Owner disables public_calendar -> anonymous visitors are blocked again, logged-in users still succeed.
	resp, body = owner.postJSON("/api/update_settings", map[string]any{"public_calendar": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner disable public_calendar = (%d, %q), want 200", resp.StatusCode, body)
	}
	assertCalendarAccess(anon, "anon after disabling public", http.StatusUnauthorized)
	assertCalendarAccess(user, "user after disabling public", http.StatusOK)

	// Verify audit logs recorded the denied admin attempt and both owner toggles.
	resp, body = owner.get("/api/audit_logs?category=org&limit=20")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get org audit logs = (%d, %q)", resp.StatusCode, body)
	}
	var auditPage AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &auditPage); err != nil {
		t.Fatalf("decode audit logs: %v", err)
	}
	var sawDenied, sawEnabled, sawDisabled bool
	for _, entry := range auditPage.Logs {
		if entry.AssetID == "public_calendar" && entry.Status == AuditStatusDenied && entry.UserID == "admin" {
			sawDenied = true
		}
		if entry.AssetID == "public_calendar" && entry.Status == AuditStatusAllowed && entry.Message == "Enabled public calendar" {
			sawEnabled = true
		}
		if entry.AssetID == "public_calendar" && entry.Status == AuditStatusAllowed && entry.Message == "Disabled public calendar" {
			sawDisabled = true
		}
	}
	if !sawDenied || !sawEnabled || !sawDisabled {
		t.Fatalf("expected denied=%v, enabled=%v, disabled=%v in audit logs: %+v", sawDenied, sawEnabled, sawDisabled, auditPage.Logs)
	}
}
