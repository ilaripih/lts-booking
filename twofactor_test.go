package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestComputeTOTPCodeRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 test seed: ASCII "12345678901234567890"
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

	// Expected 6-digit codes are the last 6 digits of the 8-digit RFC 6238 SHA-1 vectors.
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}

	for _, tc := range cases {
		got, err := computeTOTPCode(secret, tc.unix/totpPeriodSeconds)
		if err != nil {
			t.Fatalf("computeTOTPCode(%d): %v", tc.unix, err)
		}
		if got != tc.want {
			t.Errorf("computeTOTPCode(unix=%d) = %q, want %q", tc.unix, got, tc.want)
		}
	}

	if _, err := computeTOTPCode(secret, -1); err == nil {
		t.Error("expected error for negative counter")
	}
	if _, err := computeTOTPCode("!!!invalid!!!", 1); err == nil {
		t.Error("expected error for invalid base32 secret")
	}
}

func TestVerifyTOTPCodeSkewAndReplayProtection(t *testing.T) {
	secret, err := generateTOTPSecret()
	if err != nil {
		t.Fatalf("generateTOTPSecret: %v", err)
	}
	now := time.Unix(1_700_000_015, 0)
	currentStep := now.Unix() / totpPeriodSeconds

	prevCode, err := computeTOTPCode(secret, currentStep-1)
	if err != nil {
		t.Fatalf("computeTOTPCode(prev): %v", err)
	}
	currCode, err := computeTOTPCode(secret, currentStep)
	if err != nil {
		t.Fatalf("computeTOTPCode(curr): %v", err)
	}
	nextCode, err := computeTOTPCode(secret, currentStep+1)
	if err != nil {
		t.Fatalf("computeTOTPCode(next): %v", err)
	}
	oldCode, err := computeTOTPCode(secret, currentStep-2)
	if err != nil {
		t.Fatalf("computeTOTPCode(old): %v", err)
	}

	// Formatting with spaces or hyphens is accepted.
	formatted := currCode[:3] + " " + currCode[3:]
	if step, ok := verifyTOTPCode(secret, formatted, now, 0); !ok || step != currentStep {
		t.Fatalf("verifyTOTPCode(formatted) = (%d, %v), want (%d, true)", step, ok, currentStep)
	}
	if step, ok := verifyTOTPCode(secret, prevCode, now, 0); !ok || step != currentStep-1 {
		t.Fatalf("verifyTOTPCode(prev) = (%d, %v), want (%d, true)", step, ok, currentStep-1)
	}
	if step, ok := verifyTOTPCode(secret, nextCode, now, 0); !ok || step != currentStep+1 {
		t.Fatalf("verifyTOTPCode(next) = (%d, %v), want (%d, true)", step, ok, currentStep+1)
	}
	if _, ok := verifyTOTPCode(secret, oldCode, now, 0); ok {
		t.Fatal("expected code outside ±1 skew window to fail")
	}
	if _, ok := verifyTOTPCode(secret, "12345", now, 0); ok {
		t.Fatal("expected 5-digit code to fail")
	}
	if _, ok := verifyTOTPCode(secret, "12345a", now, 0); ok {
		t.Fatal("expected non-numeric code to fail")
	}

	// Replay protection: reject same or earlier step.
	if _, ok := verifyTOTPCode(secret, currCode, now, currentStep); ok {
		t.Fatal("expected replayed currentStep to fail")
	}
	if _, ok := verifyTOTPCode(secret, prevCode, now, currentStep); ok {
		t.Fatal("expected step older than lastUsedStep to fail")
	}
	if step, ok := verifyTOTPCode(secret, nextCode, now, currentStep); !ok || step != currentStep+1 {
		t.Fatalf("expected newer step to succeed, got (%d, %v)", step, ok)
	}
}

func TestBuildTOTPURIAndRecoveryCodes(t *testing.T) {
	uri := buildTOTPURI("LTS: Ajanvaraus\n", "matti", "JBSWY3DPEHPK3PXP")
	if !strings.HasPrefix(uri, "otpauth://totp/LTS%20Ajanvaraus:matti?") {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}
	if !strings.Contains(uri, "secret=JBSWY3DPEHPK3PXP") || !strings.Contains(uri, "issuer=LTS+Ajanvaraus") {
		t.Fatalf("missing expected query params in URI: %s", uri)
	}
	fallbackURI := buildTOTPURI("   ", "matti", "JBSWY3DPEHPK3PXP")
	if !strings.HasPrefix(fallbackURI, "otpauth://totp/LTS%20Booking:matti?") {
		t.Fatalf("unexpected fallback URI: %s", fallbackURI)
	}

	raw, hashes, err := generateRecoveryCodes("matti")
	if err != nil {
		t.Fatalf("generateRecoveryCodes: %v", err)
	}
	if len(raw) != recoveryCodeCount || len(hashes) != recoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d / %d", recoveryCodeCount, len(raw), len(hashes))
	}
	for i, code := range raw {
		if len(code) != 14 || code[4] != '-' || code[9] != '-' {
			t.Fatalf("unexpected recovery code format: %q", code)
		}
		norm, ok := normalizeRecoveryCode(strings.ToLower(strings.ReplaceAll(code, "-", " ")))
		if !ok {
			t.Fatalf("normalizeRecoveryCode failed for %q", code)
		}
		if hashRecoveryCode("matti", norm) != hashes[i] {
			t.Fatalf("hash mismatch for code %d", i)
		}
	}
	if _, ok := normalizeRecoveryCode("0000-0000-0000"); ok {
		t.Fatal("expected ambiguous char '0' to be rejected")
	}
}

// enableTestTwoFactor is a helper that completes the 2FA setup flow for a logged-in client.
func enableTestTwoFactor(t *testing.T, env *testEnv, c *testClient, password string) string {
	t.Helper()
	resp, body := c.postJSON("/api/2fa/setup/begin", map[string]any{
		"current_password": password,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup/begin failed (%d): %s", resp.StatusCode, body)
	}
	var beginResp struct {
		SetupToken string `json:"setup_token"`
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal([]byte(body), &beginResp); err != nil {
		t.Fatalf("unmarshal setup/begin: %v", err)
	}
	if beginResp.SetupToken == "" || beginResp.Secret == "" || !strings.HasPrefix(beginResp.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("unexpected setup/begin response: %+v", beginResp)
	}

	step := env.srv.currentTime().Unix() / totpPeriodSeconds
	code, err := computeTOTPCode(beginResp.Secret, step)
	if err != nil {
		t.Fatalf("computeTOTPCode: %v", err)
	}

	resp, body = c.postJSON("/api/2fa/setup/confirm", map[string]any{
		"setup_token": beginResp.SetupToken,
		"code":        code,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup/confirm failed (%d): %s", resp.StatusCode, body)
	}
	var confirmResp struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal([]byte(body), &confirmResp); err != nil {
		t.Fatalf("unmarshal setup/confirm: %v", err)
	}
	if len(confirmResp.RecoveryCodes) != recoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", recoveryCodeCount, len(confirmResp.RecoveryCodes))
	}
	return beginResp.Secret
}

func TestTwoFactorSetupLoginRecoveryAndDisableFlow(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	env.seedSettings(Settings{SystemName: "LTS Ajanvaraus"})
	env.seedUser(User{
		Username: "matti",
		Name:     "Matti Meikäläinen",
		Email:    "matti@example.fi",
		Level:    "user",
	}, "password1234")

	// Login from two sessions to verify enabling 2FA revokes other sessions.
	c1 := env.newClient()
	c1.login("matti", "password1234")
	c2 := env.newClient()
	c2.login("matti", "password1234")

	// Initial status is disabled.
	resp, body := c1.postJSON("/api/2fa/status", map[string]any{})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("initial status = %d %s", resp.StatusCode, body)
	}

	// Setup begin rejects wrong password and records Denied audit log.
	resp, body = c1.postJSON("/api/2fa/setup/begin", map[string]any{
		"current_password": "wrongpassword12",
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
		t.Fatalf("wrong password setup/begin = %d %q", resp.StatusCode, body)
	}

	// Setup begin succeeds with correct password.
	resp, body = c1.postJSON("/api/2fa/setup/begin", map[string]any{
		"current_password": "password1234",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup/begin failed: %d %s", resp.StatusCode, body)
	}
	var beginResp struct {
		SetupToken string `json:"setup_token"`
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal([]byte(body), &beginResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !strings.Contains(beginResp.OTPAuthURI, "LTS%20Ajanvaraus:matti") {
		t.Fatalf("expected system name in otpauth URI, got %s", beginResp.OTPAuthURI)
	}

	// Wrong code on confirm fails.
	resp, body = c1.postJSON("/api/2fa/setup/confirm", map[string]any{
		"setup_token": beginResp.SetupToken,
		"code":        "000000",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_two_factor_code" {
		t.Fatalf("wrong TOTP confirm = %d %q", resp.StatusCode, body)
	}

	// Valid TOTP code enables 2FA and returns 10 recovery codes.
	validCode, err := computeTOTPCode(beginResp.Secret, now.Unix()/totpPeriodSeconds)
	if err != nil {
		t.Fatalf("computeTOTPCode: %v", err)
	}
	resp, body = c1.postJSON("/api/2fa/setup/confirm", map[string]any{
		"setup_token": beginResp.SetupToken,
		"code":        validCode,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup/confirm failed: %d %s", resp.StatusCode, body)
	}
	var confirmResp struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal([]byte(body), &confirmResp); err != nil {
		t.Fatalf("unmarshal confirm: %v", err)
	}
	if len(confirmResp.RecoveryCodes) != recoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", recoveryCodeCount, len(confirmResp.RecoveryCodes))
	}

	// c1 remains authenticated (rotated session) while c2 was revoked.
	resp, body = c1.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"two_factor_enabled":true`) {
		t.Fatalf("c1 session after enable = %d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, beginResp.Secret) {
		t.Fatal("TOTP secret leaked in /api/session")
	}
	resp, body = c2.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "{}" {
		t.Fatalf("expected c2 session to be revoked, got %d %s", resp.StatusCode, body)
	}

	// Cannot begin setup again when already enabled.
	resp, body = c1.postJSON("/api/2fa/setup/begin", map[string]any{
		"current_password": "password1234",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "two_factor_already_enabled" {
		t.Fatalf("expected two_factor_already_enabled, got %d %q", resp.StatusCode, body)
	}

	// Login requires 2FA challenge and does not issue a session cookie yet.
	c3 := env.newClient()
	resp, body = c3.postJSON("/api/login", map[string]any{
		"username": "matti",
		"password": "password1234",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login step 1 = %d %s", resp.StatusCode, body)
	}
	var loginChallenge struct {
		TwoFactorRequired bool   `json:"two_factor_required"`
		ChallengeToken    string `json:"challenge_token"`
	}
	if err := json.Unmarshal([]byte(body), &loginChallenge); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	if !loginChallenge.TwoFactorRequired || loginChallenge.ChallengeToken == "" {
		t.Fatalf("expected 2FA challenge, got %+v", loginChallenge)
	}
	resp, body = c3.postJSON("/api/session", map[string]any{})
	if strings.TrimSpace(body) != "{}" {
		t.Fatalf("expected no session before 2FA verification, got %s", body)
	}

	// Replaying the exact same step used during setup is rejected!
	resp, body = c3.postJSON("/api/login/2fa", map[string]any{
		"challenge_token": loginChallenge.ChallengeToken,
		"code":            validCode,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_two_factor_code" {
		t.Fatalf("expected replayed TOTP code rejection, got %d %q", resp.StatusCode, body)
	}

	// Advance clock by 30 seconds -> fresh TOTP code succeeds!
	now = now.Add(30 * time.Second)
	nextCode, err := computeTOTPCode(beginResp.Secret, now.Unix()/totpPeriodSeconds)
	if err != nil {
		t.Fatalf("computeTOTPCode: %v", err)
	}
	resp, body = c3.postJSON("/api/login/2fa", map[string]any{
		"challenge_token": loginChallenge.ChallengeToken,
		"code":            nextCode,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"username":"matti"`) {
		t.Fatalf("login/2fa with valid TOTP failed: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, beginResp.Secret) {
		t.Fatal("TOTP secret leaked in /api/login/2fa response")
	}

	// Challenge token is single-use.
	resp, body = c3.postJSON("/api/login/2fa", map[string]any{
		"challenge_token": loginChallenge.ChallengeToken,
		"code":            nextCode,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_or_expired_challenge" {
		t.Fatalf("expected single-use challenge rejection, got %d %q", resp.StatusCode, body)
	}

	// Login with a single-use recovery code (formatted with lowercase and spaces).
	c4 := env.newClient()
	resp, body = c4.postJSON("/api/login", map[string]any{
		"username": "matti",
		"password": "password1234",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login step 1 for recovery = %d %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &loginChallenge); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}

	firstRecovery := confirmResp.RecoveryCodes[0]
	resp, body = c4.postJSON("/api/login/2fa", map[string]any{
		"challenge_token":   loginChallenge.ChallengeToken,
		"code":              strings.ToLower(strings.ReplaceAll(firstRecovery, "-", " ")),
		"use_recovery_code": true,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"username":"matti"`) {
		t.Fatalf("login/2fa with recovery code failed: %d %s", resp.StatusCode, body)
	}

	// Remaining recovery codes decremented to 9.
	resp, body = c4.postJSON("/api/2fa/status", map[string]any{})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"recovery_codes_remaining":9`) {
		t.Fatalf("expected 9 recovery codes remaining, got %d %s", resp.StatusCode, body)
	}

	// Reusing the consumed recovery code fails.
	c5 := env.newClient()
	resp, body = c5.postJSON("/api/login", map[string]any{
		"username": "matti",
		"password": "password1234",
	})
	if err := json.Unmarshal([]byte(body), &loginChallenge); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	resp, body = c5.postJSON("/api/login/2fa", map[string]any{
		"challenge_token":   loginChallenge.ChallengeToken,
		"code":              firstRecovery,
		"use_recovery_code": true,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_recovery_code" {
		t.Fatalf("expected consumed recovery code to fail, got %d %q", resp.StatusCode, body)
	}

	// Regenerating recovery codes requires password and invalidates old codes.
	resp, _ = c4.postJSON("/api/2fa/recovery_codes/regenerate", map[string]any{
		"current_password": "wrongpassword12",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password regenerate, got %d", resp.StatusCode)
	}
	resp, body = c4.postJSON("/api/2fa/recovery_codes/regenerate", map[string]any{
		"current_password": "password1234",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("regenerate failed: %d %s", resp.StatusCode, body)
	}
	var regenResp struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal([]byte(body), &regenResp); err != nil {
		t.Fatalf("unmarshal regen: %v", err)
	}
	if len(regenResp.RecoveryCodes) != recoveryCodeCount {
		t.Fatalf("expected %d regenerated codes, got %d", recoveryCodeCount, len(regenResp.RecoveryCodes))
	}

	// Old unused code (index 1 from original set) is now rejected.
	resp, body = c5.postJSON("/api/login/2fa", map[string]any{
		"challenge_token":   loginChallenge.ChallengeToken,
		"code":              confirmResp.RecoveryCodes[1],
		"use_recovery_code": true,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_recovery_code" {
		t.Fatalf("expected invalidated recovery code to fail, got %d %q", resp.StatusCode, body)
	}

	// Password reset via email preserves 2FA enabled.
	resp, _ = c5.postJSON("/api/forgot_password", map[string]any{"email": "matti@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password failed: %d", resp.StatusCode)
	}
	resetToken := extractTokenFromEmail(t, env.mailer.last(t))
	resp, body = c5.postJSON("/api/reset_password", map[string]any{
		"token":    resetToken,
		"password": "newpassword1234",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset_password failed: %d %s", resp.StatusCode, body)
	}
	// Login with new password still requires 2FA!
	resp, body = c5.postJSON("/api/login", map[string]any{
		"username": "matti",
		"password": "newpassword1234",
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"two_factor_required":true`) {
		t.Fatalf("expected 2FA to remain enabled after password reset, got %d %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &loginChallenge); err != nil {
		t.Fatalf("unmarshal challenge: %v", err)
	}
	// Log in with one of the newly regenerated recovery codes.
	resp, body = c5.postJSON("/api/login/2fa", map[string]any{
		"challenge_token":   loginChallenge.ChallengeToken,
		"code":              regenResp.RecoveryCodes[0],
		"use_recovery_code": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login with regenerated recovery code failed: %d %s", resp.StatusCode, body)
	}

	// Disabling 2FA requires current password.
	resp, body = c5.postJSON("/api/2fa/disable", map[string]any{
		"current_password": "wrongpassword12",
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
		t.Fatalf("expected invalid_current_password on disable, got %d %q", resp.StatusCode, body)
	}
	resp, body = c5.postJSON("/api/2fa/disable", map[string]any{
		"current_password": "newpassword1234",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable 2FA failed: %d %s", resp.StatusCode, body)
	}

	// Disabling again returns two_factor_not_enabled.
	resp, body = c5.postJSON("/api/2fa/disable", map[string]any{
		"current_password": "newpassword1234",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "two_factor_not_enabled" {
		t.Fatalf("expected two_factor_not_enabled, got %d %q", resp.StatusCode, body)
	}

	// Subsequent login works with password alone (no 2FA challenge).
	c6 := env.newClient()
	resp, body = c6.postJSON("/api/login", map[string]any{
		"username": "matti",
		"password": "newpassword1234",
	})
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "two_factor_required") || !strings.Contains(body, `"two_factor_enabled":false`) {
		t.Fatalf("expected normal login after disable, got %d %s", resp.StatusCode, body)
	}

	// Verify audit trail recorded key 2FA events.
	cur, err := env.db.Collection(auditLogCollectionName).Find(context.Background(), bson.M{})
	if err != nil {
		t.Fatalf("find audit logs: %v", err)
	}
	var logs []AuditLogEntry
	if err := cur.All(context.Background(), &logs); err != nil {
		t.Fatalf("decode audit logs: %v", err)
	}
	hasMessage := func(substr string, status AuditStatus) bool {
		for _, entry := range logs {
			if entry.Status == status && strings.Contains(entry.Message, substr) {
				return true
			}
		}
		return false
	}
	expectedAudit := []struct {
		substr string
		status AuditStatus
	}{
		{"Started two-factor authentication setup", AuditStatusAllowed},
		{"Enabled two-factor authentication", AuditStatusAllowed},
		{"Password verified for user", AuditStatusAllowed},
		{"logged in with two-factor authentication", AuditStatusAllowed},
		{"logged in using a recovery code", AuditStatusAllowed},
		{"Regenerated two-factor authentication recovery codes", AuditStatusAllowed},
		{"Disabled two-factor authentication", AuditStatusAllowed},
		{"invalid authenticator code", AuditStatusDenied},
		{"invalid recovery code", AuditStatusDenied},
		{"invalid current password", AuditStatusDenied},
	}
	for _, exp := range expectedAudit {
		if !hasMessage(exp.substr, exp.status) {
			t.Errorf("expected audit log containing %q with status %q", exp.substr, exp.status)
		}
	}
}

func TestTwoFactorChallengeLockoutAndExpiration(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }
	// Raise sliding window limits slightly so we specifically exercise the 5-attempt challenge invalidation.
	env.srv.loginIPAccountLimiter = newSlidingWindowLimiter(20, loginFailureWindow, env.srv.currentTime)
	env.srv.loginAccountLimiter = newSlidingWindowLimiter(20, loginFailureWindow, env.srv.currentTime)

	env.seedUser(User{Username: "liisa", Email: "liisa@example.fi", Level: "user"}, "password1234")
	setupClient := env.newClient()
	setupClient.login("liisa", "password1234")
	secret := enableTestTwoFactor(t, env, setupClient, "password1234")

	// Start login challenge and fail 5 times -> 5th attempt invalidates challenge.
	c := env.newClient()
	resp, body := c.postJSON("/api/login", map[string]any{"username": "liisa", "password": "password1234"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", resp.StatusCode, body)
	}
	var ch struct {
		ChallengeToken string `json:"challenge_token"`
	}
	_ = json.Unmarshal([]byte(body), &ch)

	for i := range maxTwoFactorTokenAttempts - 1 {
		resp, body = c.postJSON("/api/login/2fa", map[string]any{
			"challenge_token": ch.ChallengeToken,
			"code":            "000000",
		})
		if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_two_factor_code" {
			t.Fatalf("attempt %d: got %d %q", i+1, resp.StatusCode, body)
		}
	}
	resp, body = c.postJSON("/api/login/2fa", map[string]any{
		"challenge_token": ch.ChallengeToken,
		"code":            "000000",
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_or_expired_challenge" {
		t.Fatalf("5th failed attempt should invalidate challenge, got %d %q", resp.StatusCode, body)
	}

	// Even a valid code now fails because the challenge was deleted.
	now = now.Add(30 * time.Second)
	validCode, _ := computeTOTPCode(secret, now.Unix()/totpPeriodSeconds)
	resp, body = c.postJSON("/api/login/2fa", map[string]any{
		"challenge_token": ch.ChallengeToken,
		"code":            validCode,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_or_expired_challenge" {
		t.Fatalf("expected invalidated challenge rejection, got %d %q", resp.StatusCode, body)
	}

	// Expired challenge fails after TTL.
	resp, body = c.postJSON("/api/login", map[string]any{"username": "liisa", "password": "password1234"})
	_ = json.Unmarshal([]byte(body), &ch)
	now = now.Add(defaultTwoFactorLoginTTL + time.Second)
	validCode, _ = computeTOTPCode(secret, now.Unix()/totpPeriodSeconds)
	resp, body = c.postJSON("/api/login/2fa", map[string]any{
		"challenge_token": ch.ChallengeToken,
		"code":            validCode,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_or_expired_challenge" {
		t.Fatalf("expected expired challenge rejection, got %d %q", resp.StatusCode, body)
	}
}

func TestTwoFactorAdminVisibilityAndAdminOwnerReset(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	env.seedSettings(Settings{SystemName: "LTS Booking"})
	env.seedUser(User{Username: "owner", Name: "Owner", Email: "owner@example.fi", Level: "owner"}, "ownerpass123")
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@example.fi", Level: "admin"}, "adminpass123")
	env.seedUser(User{Username: "matti", Name: "Matti", Email: "matti@example.fi", Level: "user"}, "userpass1234")
	env.seedUser(User{Username: "pekka", Name: "Pekka", Email: "pekka@example.fi", Level: "user"}, "userpass1234")

	// Enable 2FA for owner and matti.
	ownerClient := env.newClient()
	ownerClient.login("owner", "ownerpass123")
	enableTestTwoFactor(t, env, ownerClient, "ownerpass123")

	mattiClient := env.newClient()
	mattiClient.login("matti", "userpass1234")
	enableTestTwoFactor(t, env, mattiClient, "userpass1234")

	adminClient := env.newClient()
	adminClient.login("admin", "adminpass123")

	// Admins see two_factor_enabled on GET /api/users without leaking secrets.
	resp, body := adminClient.get("/api/users")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/users = %d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "totp_secret") || strings.Contains(body, "recovery_code_hashes") {
		t.Fatalf("2FA secrets leaked in GET /api/users: %s", body)
	}
	var page UsersPageResponse
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatalf("unmarshal users page: %v", err)
	}
	byName := make(map[string]User, len(page.Users))
	for _, u := range page.Users {
		byName[u.Username] = u
	}
	if !byName["matti"].TwoFactorEnabled || !byName["owner"].TwoFactorEnabled || byName["pekka"].TwoFactorEnabled {
		t.Fatalf("unexpected two_factor_enabled flags: matti=%v owner=%v pekka=%v",
			byName["matti"].TwoFactorEnabled, byName["owner"].TwoFactorEnabled, byName["pekka"].TwoFactorEnabled)
	}

	// Regular user cannot call admin_reset.
	resp, _ = mattiClient.postJSON("/api/2fa/admin_reset", map[string]any{
		"username":         "owner",
		"current_password": "userpass1234",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-admin admin_reset, got %d", resp.StatusCode)
	}

	// Admin cannot reset owner's 2FA.
	resp, body = adminClient.postJSON("/api/2fa/admin_reset", map[string]any{
		"username":         "owner",
		"current_password": "adminpass123",
	})
	if resp.StatusCode != http.StatusForbidden || strings.TrimSpace(body) != "unauthorized" {
		t.Fatalf("expected 403 when admin resets owner 2FA, got %d %q", resp.StatusCode, body)
	}

	// Admin cannot self-reset via admin endpoint.
	resp, body = adminClient.postJSON("/api/2fa/admin_reset", map[string]any{
		"username":         "admin",
		"current_password": "adminpass123",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "cannot_self_reset_2fa" {
		t.Fatalf("expected cannot_self_reset_2fa, got %d %q", resp.StatusCode, body)
	}

	// Admin must enter correct current password.
	resp, body = adminClient.postJSON("/api/2fa/admin_reset", map[string]any{
		"username":         "matti",
		"current_password": "wrongadminpass",
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
		t.Fatalf("expected invalid_current_password, got %d %q", resp.StatusCode, body)
	}

	// Cannot reset user who does not have 2FA enabled.
	resp, body = adminClient.postJSON("/api/2fa/admin_reset", map[string]any{
		"username":         "pekka",
		"current_password": "adminpass123",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "two_factor_not_enabled" {
		t.Fatalf("expected two_factor_not_enabled, got %d %q", resp.StatusCode, body)
	}

	// Admin successfully resets matti's 2FA -> revokes matti's session and sends notification email.
	env.mailer.clear()
	resp, body = adminClient.postJSON("/api/2fa/admin_reset", map[string]any{
		"username":         "matti",
		"current_password": "adminpass123",
		"language":         "en",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin_reset for matti failed: %d %s", resp.StatusCode, body)
	}

	// matti's active session was revoked.
	resp, body = mattiClient.postJSON("/api/session", map[string]any{})
	if strings.TrimSpace(body) != "{}" {
		t.Fatalf("expected matti session revoked after admin 2FA reset, got %s", body)
	}

	// Notification email was sent to matti.
	email := env.mailer.last(t)
	if email.To != "matti@example.fi" || !strings.Contains(email.Subject, "Two-factor authentication disabled") {
		t.Fatalf("unexpected notification email: %+v", email)
	}

	// matti can now log in with password only.
	mattiClient.login("matti", "userpass1234")
	resp, body = mattiClient.postJSON("/api/session", map[string]any{})
	if !strings.Contains(body, `"two_factor_enabled":false`) {
		t.Fatalf("expected matti two_factor_enabled=false after reset, got %s", body)
	}

	// Owner can reset another admin's 2FA (test Finnish email too).
	enableTestTwoFactor(t, env, adminClient, "adminpass123")
	env.mailer.clear()
	resp, body = ownerClient.postJSON("/api/2fa/admin_reset", map[string]any{
		"username":         "admin",
		"current_password": "ownerpass123",
		"language":         "fi",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner admin_reset for admin failed: %d %s", resp.StatusCode, body)
	}
	email = env.mailer.last(t)
	if email.To != "admin@example.fi" || !strings.Contains(email.Subject, "Kaksivaiheinen tunnistautuminen poistettu") {
		t.Fatalf("unexpected Finnish notification email: %+v", email)
	}
}
