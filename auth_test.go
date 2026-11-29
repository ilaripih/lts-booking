package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestSignupLoginSessionLogout(t *testing.T) {
	env := newTestEnv(t)
	client := env.newClient()

	// Unauthenticated session is empty JSON object.
	resp, body := client.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session status = %d", resp.StatusCode)
	}
	var sessData map[string]any
	if err := json.Unmarshal([]byte(body), &sessData); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if len(sessData) != 0 {
		t.Fatalf("expected empty session, got %v", sessData)
	}

	// Validation errors on signup.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "abc", "password": "password123"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_username" {
		t.Fatalf("short username = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "validuser", "password": "123"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "short_password" {
		t.Fatalf("short password = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/signup", map[string]any{"username": 12345, "password": "password123"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_username" {
		t.Fatalf("non-string username = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "validuser", "password": 123456})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "short_password" {
		t.Fatalf("non-string password = (%d, %q)", resp.StatusCode, body)
	}

	// Successful signup trims whitespace and logs in user.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "  matti  ", "password": "password123"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup status = %d: %s", resp.StatusCode, body)
	}
	var created User
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("decode signup user: %v", err)
	}
	if created.Username != "matti" || created.Level != "user" {
		t.Fatalf("unexpected signup user: %+v", created)
	}

	// Duplicate signup rejected.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "matti", "password": "password123"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "user_already_exists" {
		t.Fatalf("duplicate signup = (%d, %q)", resp.StatusCode, body)
	}

	// Session now reflects logged-in user.
	resp, body = client.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session status = %d", resp.StatusCode)
	}
	if err := json.Unmarshal([]byte(body), &sessData); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if sessData["username"] != "matti" || sessData["level"] != "user" {
		t.Fatalf("unexpected session: %v", sessData)
	}

	// Logout clears session.
	resp, _ = client.postJSON("/api/logout", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d", resp.StatusCode)
	}
	resp, body = client.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-logout session status = %d", resp.StatusCode)
	}
	sessData = nil
	if err := json.Unmarshal([]byte(body), &sessData); err != nil {
		t.Fatalf("decode post-logout session: %v", err)
	}
	if len(sessData) != 0 {
		t.Fatalf("expected empty session after logout, got %v", sessData)
	}

	// Login failure cases.
	resp, body = client.postJSON("/api/login", map[string]any{"username": "matti", "password": "wrong"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_credentials" {
		t.Fatalf("wrong password = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/login", map[string]any{"username": "nobody", "password": "password123"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_credentials" {
		t.Fatalf("unknown user = (%d, %q)", resp.StatusCode, body)
	}
	resp, _ = client.postJSON("/api/login", map[string]any{"username": 123, "password": "password123"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-string login username = %d", resp.StatusCode)
	}
	resp, _ = client.postJSON("/api/login", map[string]any{"username": "matti", "password": 123})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-string login password = %d", resp.StatusCode)
	}

	// Disabled account cannot log in.
	env.seedUser(User{Username: "disableduser", Disabled: true}, "password123")
	resp, body = client.postJSON("/api/login", map[string]any{"username": "disableduser", "password": "password123"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "account_disabled" {
		t.Fatalf("disabled login = (%d, %q)", resp.StatusCode, body)
	}

	// Successful login.
	client.login("matti", "password123")
}

func TestSignupOpenRegistrationRestriction(t *testing.T) {
	env := newTestEnv(t)
	env.seedSettings(Settings{OpenRegistration: false})
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")

	anon := env.newClient()
	resp, body := anon.postJSON("/api/signup", map[string]any{"username": "newuser", "password": "password123"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "open_registration_disallowed" {
		t.Fatalf("closed registration anon signup = (%d, %q)", resp.StatusCode, body)
	}

	// Admin can still create users when open registration is disabled, and keeps admin session.
	admin := env.newClient()
	admin.login("admin", "admin123")
	resp, body = admin.postJSON("/api/signup", map[string]any{"username": "newuser", "password": "password123"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin signup = (%d, %q)", resp.StatusCode, body)
	}

	resp, body = admin.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin session status = %d", resp.StatusCode)
	}
	var sess map[string]any
	if err := json.Unmarshal([]byte(body), &sess); err != nil {
		t.Fatalf("decode admin session: %v", err)
	}
	if sess["username"] != "admin" || sess["level"] != "admin" {
		t.Fatalf("admin session was overwritten: %v", sess)
	}
}
