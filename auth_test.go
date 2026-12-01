package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestSignupActivateLoginSessionLogout(t *testing.T) {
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
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "abc", "email": "abc@example.fi"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_username" {
		t.Fatalf("short username = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "validuser", "email": "not-an-email"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_email" {
		t.Fatalf("invalid email = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/signup", map[string]any{"username": 12345, "email": "valid@example.fi"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_username" {
		t.Fatalf("non-string username = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "validuser", "email": 123456})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_email" {
		t.Fatalf("non-string email = (%d, %q)", resp.StatusCode, body)
	}

	// If email delivery fails during signup, user creation is rolled back.
	env.mailer.failErr = errors.New("smtp down")
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "rollbackuser", "email": "rb@example.fi"})
	if resp.StatusCode != http.StatusInternalServerError || strings.TrimSpace(body) != "email_send_failed" {
		t.Fatalf("failed email signup = (%d, %q)", resp.StatusCode, body)
	}
	if _, err := env.srv.getUser(context.Background(), "rollbackuser"); err == nil {
		t.Fatalf("expected rollbackuser to be removed after email send failure")
	}
	env.mailer.failErr = nil

	// Successful signup trims whitespace, creates pending-activation user, sends activation email, and does NOT log in.
	resp, body = client.postJSON("/api/signup", map[string]any{
		"username": "  matti  ",
		"email":    " matti@example.fi ",
		"language": "en",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup status = %d: %s", resp.StatusCode, body)
	}
	var created User
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("decode signup user: %v", err)
	}
	if created.Username != "matti" || created.Email != "matti@example.fi" || created.Level != "user" || !created.PendingActivation {
		t.Fatalf("unexpected signup user: %+v", created)
	}

	// Session is still empty prior to activation.
	resp, body = client.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session status = %d", resp.StatusCode)
	}
	sessData = nil
	_ = json.Unmarshal([]byte(body), &sessData)
	if len(sessData) != 0 {
		t.Fatalf("expected empty session before activation, got %v", sessData)
	}

	// Duplicate signup rejected.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "matti", "email": "other@example.fi"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "user_already_exists" {
		t.Fatalf("duplicate signup = (%d, %q)", resp.StatusCode, body)
	}

	// Unactivated account cannot log in.
	resp, body = client.postJSON("/api/login", map[string]any{"username": "matti", "password": "anypassword12"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "account_not_activated" {
		t.Fatalf("unactivated login = (%d, %q)", resp.StatusCode, body)
	}

	// Verify activation email and token.
	emailMsg := env.mailer.last(t)
	if emailMsg.To != "matti@example.fi" {
		t.Fatalf("activation email To = %q, want matti@example.fi", emailMsg.To)
	}
	if !strings.Contains(emailMsg.Body, "https://booking.example.fi/activate?token=") {
		t.Fatalf("activation email missing activation link:\n%s", emailMsg.Body)
	}
	activationToken := extractTokenFromEmail(t, emailMsg)

	// Verify token endpoint returns username for valid activation token, rejects wrong purpose or bogus token.
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": activationToken, "purpose": "activation"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify_token activation = (%d, %q)", resp.StatusCode, body)
	}
	var verified map[string]string
	_ = json.Unmarshal([]byte(body), &verified)
	if verified["username"] != "matti" {
		t.Fatalf("verify_token username = %q, want matti", verified["username"])
	}
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": activationToken, "purpose": "password_reset"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("verify_token wrong purpose = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": activationToken, "purpose": "unknown"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_parameter" {
		t.Fatalf("verify_token invalid purpose = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": "bogus", "purpose": "activation"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("verify_token unknown token = (%d, %q)", resp.StatusCode, body)
	}

	// Activation rejects password < 12 chars WITHOUT burning the token.
	resp, body = client.postJSON("/api/activate", map[string]any{"token": activationToken, "password": "short11char"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "short_password" {
		t.Fatalf("activate short password = (%d, %q)", resp.StatusCode, body)
	}

	// Activation rejects password > 72 bytes WITHOUT burning the token.
	resp, body = client.postJSON("/api/activate", map[string]any{"token": activationToken, "password": strings.Repeat("x", 73)})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "password_too_long" {
		t.Fatalf("activate too long password = (%d, %q)", resp.StatusCode, body)
	}

	// Activation succeeds with >= 12 character password.
	resp, body = client.postJSON("/api/activate", map[string]any{"token": activationToken, "password": "strongpassword12"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("activate valid password = (%d, %q)", resp.StatusCode, body)
	}
	var activated User
	_ = json.Unmarshal([]byte(body), &activated)
	if activated.Username != "matti" || activated.PendingActivation {
		t.Fatalf("unexpected activated user: %+v", activated)
	}

	// Single-use: reusing activation token must fail.
	resp, body = client.postJSON("/api/activate", map[string]any{"token": activationToken, "password": "anotherstrong12"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("reused activation token = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": activationToken, "purpose": "activation"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("verify reused activation token = (%d, %q)", resp.StatusCode, body)
	}

	// Now user can log in!
	client.login("matti", "strongpassword12")

	// Session reflects logged-in user.
	resp, body = client.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session status = %d", resp.StatusCode)
	}
	sessData = nil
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
	resp, body = client.postJSON("/api/login", map[string]any{"username": "nobody", "password": "strongpassword12"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_credentials" {
		t.Fatalf("unknown user = (%d, %q)", resp.StatusCode, body)
	}
	resp, _ = client.postJSON("/api/login", map[string]any{"username": 123, "password": "strongpassword12"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-string login username = %d", resp.StatusCode)
	}
	resp, _ = client.postJSON("/api/login", map[string]any{"username": "matti", "password": 123})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-string login password = %d", resp.StatusCode)
	}

	// Existing legacy user with shorter password (< 12 chars) continues to log in without issue.
	env.seedUser(User{Username: "legacyuser", Email: "legacy@example.fi"}, "short6")
	client.login("legacyuser", "short6")

	// Disabled account cannot log in.
	env.seedUser(User{Username: "disableduser", Disabled: true}, "password123")
	resp, body = client.postJSON("/api/login", map[string]any{"username": "disableduser", "password": "password123"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "account_disabled" {
		t.Fatalf("disabled login = (%d, %q)", resp.StatusCode, body)
	}
}

func TestSignupOpenRegistrationRestrictionAndResendActivation(t *testing.T) {
	env := newTestEnv(t)
	env.seedSettings(Settings{OpenRegistration: false})
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin"}, "admin123")

	anon := env.newClient()
	resp, body := anon.postJSON("/api/signup", map[string]any{"username": "newuser", "email": "new@example.fi"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "open_registration_disallowed" {
		t.Fatalf("closed registration anon signup = (%d, %q)", resp.StatusCode, body)
	}

	// Admin can still create users when open registration is disabled, keeps admin session, and sends activation link.
	admin := env.newClient()
	admin.login("admin", "admin123")
	resp, body = admin.postJSON("/api/signup", map[string]any{"username": "newuser", "email": "new@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin signup = (%d, %q)", resp.StatusCode, body)
	}
	firstToken := extractTokenFromEmail(t, env.mailer.last(t))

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

	// Non-admin cannot call resend_activation.
	resp, _ = anon.postJSON("/api/resend_activation", map[string]any{"username": "newuser"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon resend_activation = %d, want 401", resp.StatusCode)
	}

	// Admin resends activation link -> invalidates previous token and issues a new one.
	resp, body = admin.postJSON("/api/resend_activation", map[string]any{"username": "newuser", "language": "fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin resend_activation = (%d, %q)", resp.StatusCode, body)
	}
	secondToken := extractTokenFromEmail(t, env.mailer.last(t))
	if firstToken == secondToken {
		t.Fatalf("expected resend_activation to issue a fresh token")
	}

	// First token is now invalid, second token works.
	resp, body = anon.postJSON("/api/verify_token", map[string]any{"token": firstToken, "purpose": "activation"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("old activation token after resend = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = anon.postJSON("/api/activate", map[string]any{"token": secondToken, "password": "brandnewpass12"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("activate with resent token = (%d, %q)", resp.StatusCode, body)
	}

	// Resending activation for already-activated user returns 400 already_activated.
	resp, body = admin.postJSON("/api/resend_activation", map[string]any{"username": "newuser"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "already_activated" {
		t.Fatalf("resend on active user = (%d, %q)", resp.StatusCode, body)
	}

	// Resending activation for unknown user returns 404.
	resp, _ = admin.postJSON("/api/resend_activation", map[string]any{"username": "ghost"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("resend on missing user = %d, want 404", resp.StatusCode)
	}
}

func TestActivationTokenExpirationAndDisabledUser(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	client := env.newClient()
	resp, body := client.postJSON("/api/signup", map[string]any{"username": "expireuser", "email": "expire@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup = (%d, %q)", resp.StatusCode, body)
	}
	tok := extractTokenFromEmail(t, env.mailer.last(t))

	// Advance clock past 24-hour expiration.
	now = now.Add(25 * time.Hour)
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": tok, "purpose": "activation"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("expired verify_token = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/activate", map[string]any{"token": tok, "password": "validpassword12"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("expired activate = (%d, %q)", resp.StatusCode, body)
	}

	// Fresh user disabled before activation cannot activate.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "lockedpending", "email": "lp@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup lockedpending = (%d, %q)", resp.StatusCode, body)
	}
	lockedTok := extractTokenFromEmail(t, env.mailer.last(t))
	if _, err := env.db.Collection("users").UpdateOne(
		context.Background(),
		bson.M{"username": "lockedpending"},
		bson.M{"$set": bson.M{"disabled": true}},
	); err != nil {
		t.Fatalf("disable lockedpending: %v", err)
	}
	resp, body = client.postJSON("/api/activate", map[string]any{"token": lockedTok, "password": "validpassword12"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "account_disabled" {
		t.Fatalf("disabled user activate = (%d, %q)", resp.StatusCode, body)
	}
}

func TestForgotPasswordAndResetFlow(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	env.seedUser(User{Username: "matti", Name: "Matti", Email: "matti@example.fi"}, "oldshort")
	env.seedUser(User{Username: "disableduser", Email: "disabled@example.fi", Disabled: true}, "password123")

	client := env.newClient()

	// Invalid email format rejected.
	resp, body := client.postJSON("/api/forgot_password", map[string]any{"email": "bad-email"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_email" {
		t.Fatalf("forgot_password invalid email = (%d, %q)", resp.StatusCode, body)
	}

	// Unknown email returns 200 OK without sending any email (no user enumeration).
	resp, body = client.postJSON("/api/forgot_password", map[string]any{"email": "nobody@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password unknown email = (%d, %q)", resp.StatusCode, body)
	}
	if len(env.mailer.all()) != 0 {
		t.Fatalf("expected 0 emails for unknown address, got %d", len(env.mailer.all()))
	}

	// Disabled user email returns 200 OK without sending any email.
	resp, body = client.postJSON("/api/forgot_password", map[string]any{"email": "disabled@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password disabled email = (%d, %q)", resp.StatusCode, body)
	}
	if len(env.mailer.all()) != 0 {
		t.Fatalf("expected 0 emails for disabled user, got %d", len(env.mailer.all()))
	}

	// Pending-activation user receives a fresh activation link via forgot_password.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "pendingu", "email": "pending@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup pendingu = (%d, %q)", resp.StatusCode, body)
	}
	env.mailer.clear()
	resp, body = client.postJSON("/api/forgot_password", map[string]any{"email": "PENDING@EXAMPLE.FI"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password pending user = (%d, %q)", resp.StatusCode, body)
	}
	if len(env.mailer.all()) != 1 || !strings.Contains(env.mailer.last(t).Body, "/activate?token=") {
		t.Fatalf("expected activation email for pending user, got %+v", env.mailer.all())
	}
	env.mailer.clear()

	// Active user receives password reset link (case-insensitive email lookup).
	resp, body = client.postJSON("/api/forgot_password", map[string]any{"email": "  MATTI@Example.FI ", "language": "en"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password matti = (%d, %q)", resp.StatusCode, body)
	}
	if len(env.mailer.all()) != 1 {
		t.Fatalf("expected 1 reset email, got %d", len(env.mailer.all()))
	}
	resetMsg := env.mailer.last(t)
	if resetMsg.To != "matti@example.fi" || !strings.Contains(resetMsg.Body, "https://booking.example.fi/reset-password?token=") {
		t.Fatalf("unexpected reset email: %+v", resetMsg)
	}
	resetToken := extractTokenFromEmail(t, resetMsg)

	// Verify token succeeds for password_reset purpose and fails for activation purpose.
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": resetToken, "purpose": "password_reset"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify_token reset = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSON("/api/verify_token", map[string]any{"token": resetToken, "purpose": "activation"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("verify_token reset as activation = (%d, %q)", resp.StatusCode, body)
	}

	// Weak password (< 12 chars) rejected WITHOUT burning the reset token.
	resp, body = client.postJSON("/api/reset_password", map[string]any{"token": resetToken, "password": "tooshort11!"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "short_password" {
		t.Fatalf("reset_password short = (%d, %q)", resp.StatusCode, body)
	}

	// Strong password (>= 12 chars) succeeds.
	resp, body = client.postJSON("/api/reset_password", map[string]any{"token": resetToken, "password": "newstrongpass12"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset_password valid = (%d, %q)", resp.StatusCode, body)
	}

	// Single-use: reusing reset token fails.
	resp, body = client.postJSON("/api/reset_password", map[string]any{"token": resetToken, "password": "anotherstrong12"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("reused reset token = (%d, %q)", resp.StatusCode, body)
	}

	// Old password no longer works, new password works.
	resp, _ = client.postJSON("/api/login", map[string]any{"username": "matti", "password": "oldshort"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password still accepted: %d", resp.StatusCode)
	}
	client.login("matti", "newstrongpass12")

	// Expiration test for password reset token (1 hour TTL).
	env.mailer.clear()
	resp, _ = client.postJSON("/api/forgot_password", map[string]any{"email": "matti@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second forgot_password = %d", resp.StatusCode)
	}
	expiringToken := extractTokenFromEmail(t, env.mailer.last(t))
	now = now.Add(61 * time.Minute)
	resp, body = client.postJSON("/api/reset_password", map[string]any{"token": expiringToken, "password": "anotherstrong12"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_or_expired_token" {
		t.Fatalf("expired reset token = (%d, %q)", resp.StatusCode, body)
	}
}
