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
}
