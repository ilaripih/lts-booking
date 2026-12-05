package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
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
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }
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

	// Advance past email resend cooldown before resending activation link.
	now = now.Add(defaultEmailCooldown + time.Second)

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

	// Pending-activation user receives a fresh activation link via forgot_password once cooldown elapses.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "pendingu", "email": "pending@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup pendingu = (%d, %q)", resp.StatusCode, body)
	}
	env.mailer.clear()
	now = now.Add(defaultEmailCooldown + time.Second)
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

func TestServerSideSessionSecurityAndRevocation(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	env.srv.now = func() time.Time { return now }
	env.srv.sessionTTL = 2 * time.Hour

	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin"}, "admin123")
	env.seedUser(User{
		Username:      "matti",
		Name:          "Matti Meikäläinen",
		Email:         "matti@example.fi",
		StreetAddress: "Kauppakatu 1",
		PostalCode:    "53100",
		PhoneNumber:   "0401234567",
		Level:         "user",
	}, "password1234")
	env.seedUser(User{
		Username: "incomplete",
		Email:    "incomplete@example.fi",
		Level:    "user",
	}, "password1234")
	court := env.seedCourt(Court{
		Name:               "Kenttä 1",
		MaxBookingLength:   2,
		MaxBookings:        5,
		CancellationPeriod: 12,
		WeekDaysOpen:       360,
		WeekDaysClose:      1320,
		SaturdayOpen:       360,
		SaturdayClose:      1320,
		SundayOpen:         360,
		SundayClose:        1320,
	})

	getSessionCookieValue := func(t *testing.T, c *testClient) string {
		t.Helper()
		u, err := url.Parse(env.ts.URL)
		if err != nil {
			t.Fatalf("parse url: %v", err)
		}
		for _, ck := range c.http.Jar.Cookies(u) {
			if ck.Name == sessionName {
				return ck.Value
			}
		}
		t.Fatalf("expected %q cookie to be present", sessionName)
		return ""
	}

	clientWithCookie := func(t *testing.T, val string) *testClient {
		t.Helper()
		c := env.newClient()
		u, err := url.Parse(env.ts.URL)
		if err != nil {
			t.Fatalf("parse url: %v", err)
		}
		c.http.Jar.SetCookies(u, []*http.Cookie{{Name: sessionName, Value: val}})
		return c
	}

	// 1. Session cookie is opaque (contains no PII) and is stored hashed in MongoDB.
	matti := env.newClient()
	matti.login("matti", "password1234")
	rawCookie := getSessionCookieValue(t, matti)
	for _, sensitive := range []string{"matti", "Matti", "example.fi", "Kauppakatu", "53100", "0401234567", "user"} {
		if strings.Contains(rawCookie, sensitive) {
			t.Fatalf("session cookie leaked sensitive data %q: %q", sensitive, rawCookie)
		}
	}
	var storedSess Session
	if err := env.db.Collection("sessions").FindOne(ctx, bson.M{"token_hash": hashAuthToken(rawCookie)}).Decode(&storedSess); err != nil {
		t.Fatalf("expected hashed session in MongoDB: %v", err)
	}
	if storedSess.Username != "matti" {
		t.Fatalf("stored session username = %q, want matti", storedSess.Username)
	}

	// 2. Logout revokes session server-side; replaying a copied cookie fails.
	replay := clientWithCookie(t, rawCookie)
	resp, _ := matti.postJSON("/api/logout", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d", resp.StatusCode)
	}
	resp, _ = replay.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed cookie after logout status = %d, want 401", resp.StatusCode)
	}
	resp, body := replay.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "{}" {
		t.Fatalf("replayed /api/session after logout = (%d, %q), want (200, {})", resp.StatusCode, body)
	}

	// 3. Re-login on an already-logged-in client deletes the previous session document.
	matti.login("matti", "password1234")
	firstToken := getSessionCookieValue(t, matti)
	matti.login("matti", "password1234")
	secondToken := getSessionCookieValue(t, matti)
	if firstToken == secondToken {
		t.Fatal("expected re-login to rotate session token")
	}
	replayOldLogin := clientWithCookie(t, firstToken)
	resp, _ = replayOldLogin.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("previous session after re-login status = %d, want 401", resp.StatusCode)
	}

	// 4. Disabling a user immediately revokes active sessions.
	admin := env.newClient()
	admin.login("admin", "admin123")
	resp, _ = admin.postJSON("/api/update_user_disabled", map[string]any{"username": "matti", "disabled": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable matti status = %d", resp.StatusCode)
	}
	resp, _ = matti.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled user existing session status = %d, want 401", resp.StatusCode)
	}
	count, err := env.db.Collection("sessions").CountDocuments(ctx, bson.M{"username": "matti"})
	if err != nil || count != 0 {
		t.Fatalf("expected 0 sessions for disabled user, got count=%d err=%v", count, err)
	}

	// Re-enable matti for subsequent tests.
	resp, _ = admin.postJSON("/api/update_user_disabled", map[string]any{"username": "matti", "disabled": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-enable matti status = %d", resp.StatusCode)
	}

	// 5. Self password change rotates current session (keeps it active) and revokes other devices + old token.
	deviceA := env.newClient()
	deviceA.login("matti", "password1234")
	oldDeviceAToken := getSessionCookieValue(t, deviceA)
	deviceB := env.newClient()
	deviceB.login("matti", "password1234")

	resp, body = deviceA.postJSON("/api/update_user_password", map[string]any{
		"current_password": "password1234",
		"new_password":     "newstrongpass12",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("self password change = (%d, %s)", resp.StatusCode, body)
	}
	newDeviceAToken := getSessionCookieValue(t, deviceA)
	if newDeviceAToken == oldDeviceAToken {
		t.Fatal("expected self password change to rotate session token")
	}
	resp, _ = deviceA.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("current device after self password change status = %d, want 200", resp.StatusCode)
	}
	resp, _ = clientWithCookie(t, oldDeviceAToken).postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old token from current device after self password change status = %d, want 401", resp.StatusCode)
	}
	resp, _ = deviceB.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other device after self password change status = %d, want 401", resp.StatusCode)
	}

	// 6. Admin password reset immediately revokes all sessions of the target user.
	resp, _ = admin.postJSON("/api/update_user_password", map[string]any{
		"username":     "matti",
		"new_password": "adminresetpass12",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin password reset status = %d", resp.StatusCode)
	}
	resp, _ = deviceA.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session after admin password reset status = %d, want 401", resp.StatusCode)
	}

	// 7. Password reset via email token immediately revokes all active sessions.
	deviceC := env.newClient()
	deviceC.login("matti", "adminresetpass12")
	env.mailer.clear()
	resp, _ = env.newClient().postJSON("/api/forgot_password", map[string]any{"email": "matti@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password status = %d", resp.StatusCode)
	}
	resetTok := extractTokenFromEmail(t, env.mailer.last(t))
	resp, _ = env.newClient().postJSON("/api/reset_password", map[string]any{
		"token":    resetTok,
		"password": "tokenresetpass12",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset_password status = %d", resp.StatusCode)
	}
	resp, _ = deviceC.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session after token password reset status = %d, want 401", resp.StatusCode)
	}

	// 8. Admin editing user details takes effect immediately in the user's active session (no stale cookie state).
	incClient := env.newClient()
	incClient.login("incomplete", "password1234")
	tomorrow := time.Now().In(env.loc).AddDate(0, 0, 1).Format("2006-01-02")
	resp, body = incClient.postJSON("/api/book_court", map[string]any{
		"court_id":   court.ID.Hex(),
		"date":       tomorrow,
		"time_begin": 600,
		"time_end":   660,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "missing_user_details" {
		t.Fatalf("incomplete user book_court = (%d, %q), want (401, missing_user_details)", resp.StatusCode, body)
	}

	resp, _ = admin.postJSON("/api/update_user_data", map[string]any{
		"username":       "incomplete",
		"name":           "Updated Live Name",
		"email":          "incomplete@example.fi",
		"street_address": "Uusikatu 2",
		"postal_code":    "53100",
		"phone_number":   "0409999999",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin update incomplete user status = %d", resp.StatusCode)
	}

	// Without re-logging in, /api/session reflects updated name and /api/book_court succeeds with the updated name.
	resp, body = incClient.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"Updated Live Name"`) {
		t.Fatalf("/api/session after admin edit = (%d, %q), want Updated Live Name", resp.StatusCode, body)
	}
	resp, body = incClient.postJSON("/api/book_court", map[string]any{
		"court_id":   court.ID.Hex(),
		"date":       tomorrow,
		"time_begin": 600,
		"time_end":   660,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("book_court after admin completed user details = (%d, %s)", resp.StatusCode, body)
	}
	var booked Booking
	if err := env.db.Collection("bookings").FindOne(ctx, bson.M{"username": "incomplete"}).Decode(&booked); err != nil {
		t.Fatalf("find booking: %v", err)
	}
	if booked.Title != "Updated Live Name" {
		t.Fatalf("booking title = %q, want Updated Live Name", booked.Title)
	}

	// 9. Deleting a user immediately revokes their active session.
	resp, _ = admin.postJSON("/api/delete_user", map[string]any{"username": "incomplete"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete_user status = %d", resp.StatusCode)
	}
	resp, _ = incClient.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session after user deletion status = %d, want 401", resp.StatusCode)
	}

	// 10. Expired session is rejected and cleared.
	expClient := env.newClient()
	expClient.login("matti", "tokenresetpass12")
	now = now.Add(3 * time.Hour)
	resp, _ = expClient.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired session status = %d, want 401", resp.StatusCode)
	}
}
