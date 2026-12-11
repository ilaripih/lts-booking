package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func (c *testClient) postJSONWithHeaders(path string, payload any, headers map[string]string) (testResponse, string) {
	c.t.Helper()
	var buf bytes.Buffer
	if payload != nil {
		if err := json.NewEncoder(&buf).Encode(payload); err != nil {
			c.t.Fatalf("json.Encode: %v", err)
		}
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, c.base+path, &buf)
	if err != nil {
		c.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("http.Do POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("ReadAll: %v", err)
	}
	return testResponse{StatusCode: resp.StatusCode, Header: resp.Header}, string(raw)
}

func assertRetryAfterPositive(t *testing.T, h http.Header) int {
	t.Helper()
	val := strings.TrimSpace(h.Get("Retry-After"))
	if val == "" {
		t.Fatalf("expected non-empty Retry-After header")
	}
	secs, err := strconv.Atoi(val)
	if err != nil || secs < 1 {
		t.Fatalf("expected positive integer Retry-After, got %q (err=%v)", val, err)
	}
	return secs
}

func TestSlidingWindowLimiter(t *testing.T) {
	// Nil or disabled limiters always allow.
	var nilLimiter *slidingWindowLimiter
	if ok, retry := nilLimiter.Allow("k"); !ok || retry != 0 {
		t.Fatalf("nil Allow = (%v, %v), want (true, 0)", ok, retry)
	}
	if ok, retry := nilLimiter.Check("k"); !ok || retry != 0 {
		t.Fatalf("nil Check = (%v, %v), want (true, 0)", ok, retry)
	}
	nilLimiter.Record("k")
	nilLimiter.Reset("k")

	disabled := newSlidingWindowLimiter(0, time.Minute, nil)
	if ok, _ := disabled.Allow("k"); !ok {
		t.Fatal("disabled limiter should always allow")
	}

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	lim := newSlidingWindowLimiter(3, 10*time.Second, func() time.Time { return now })

	for i := range 3 {
		if ok, retry := lim.Allow("alice"); !ok || retry != 0 {
			t.Fatalf("attempt %d: Allow = (%v, %v), want (true, 0)", i+1, ok, retry)
		}
		now = now.Add(time.Second)
	}

	// 4th attempt within window is denied with accurate Retry-After.
	if ok, retry := lim.Allow("alice"); ok || retry < 6*time.Second || retry > 8*time.Second {
		t.Fatalf("4th Allow = (%v, %v), want (false, ~7s)", ok, retry)
	}
	if ok, _ := lim.Check("alice"); ok {
		t.Fatal("Check should report blocked while at limit")
	}

	// Other keys are unaffected.
	if ok, _ := lim.Allow("bob"); !ok {
		t.Fatal("bob should be unaffected by alice limit")
	}

	// Advance past first timestamp expiry -> one slot frees up.
	now = now.Add(8 * time.Second)
	if ok, _ := lim.Allow("alice"); !ok {
		t.Fatal("expected alice to be allowed after oldest event expired")
	}

	// Reset clears key immediately.
	lim.Reset("alice")
	if ok, _ := lim.Check("alice"); !ok {
		t.Fatal("expected alice to be allowed after Reset")
	}

	// Memory bound eviction works when maxKeys is reached.
	bounded := newSlidingWindowLimiter(2, time.Hour, func() time.Time { return now })
	bounded.maxKeys = 3
	for i := range 5 {
		now = now.Add(time.Second)
		bounded.Record(fmt.Sprintf("key-%d", i))
	}
	if len(bounded.entries) > 3 {
		t.Fatalf("expected bounded entries <= 3, got %d", len(bounded.entries))
	}

	// Concurrent safety under -race.
	conc := newSlidingWindowLimiter(50, time.Minute, time.Now)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("u-%d", id%3)
			for range 40 {
				conc.Allow(key)
				conc.Check(key)
			}
		}(g)
	}
	wg.Wait()
}

func TestLoginRateLimiting(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }
	env.srv.trustedProxies = defaultTrustedProxies()

	env.seedUser(User{Username: "alice", Name: "Alice", Email: "alice@example.fi"}, "alicepassword12")
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@example.fi", Level: "admin"}, "adminpassword12")

	client := env.newClient()
	ipA := map[string]string{"X-Forwarded-For": "1.1.1.1, 198.51.100.10"}

	// 5 failed attempts from IP A hit per-(IP, username) limit.
	for i := range loginIPAccountMaxFailures {
		resp, body := client.postJSONWithHeaders("/api/login", map[string]any{
			"username": "alice",
			"password": "wrongpassword",
		}, ipA)
		if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_credentials" {
			t.Fatalf("failure %d = (%d, %q), want (401, invalid_credentials)", i+1, resp.StatusCode, body)
		}
	}

	// 6th attempt from IP A (even with spoofed leftmost XFF rotated!) is rate limited with 429.
	ipASpoofed := map[string]string{"X-Forwarded-For": "9.9.9.9, 198.51.100.10"}
	resp, body := client.postJSONWithHeaders("/api/login", map[string]any{
		"username": "alice",
		"password": "alicepassword12",
	}, ipASpoofed)
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("6th login from same real IP = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}
	assertRetryAfterPositive(t, resp.Header)

	// Distributed failures from other IPs accumulate toward the account-wide limit (15 total).
	remainingAccountFailures := loginAccountMaxFailures - loginIPAccountMaxFailures
	for i := range remainingAccountFailures {
		otherIP := map[string]string{"X-Forwarded-For": fmt.Sprintf("203.0.113.%d", i+1)}
		resp, _ = client.postJSONWithHeaders("/api/login", map[string]any{
			"username": "alice",
			"password": "wrongpassword",
		}, otherIP)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("distributed failure %d = %d, want 401", i+1, resp.StatusCode)
		}
	}

	// Now a brand-new IP is also blocked for alice by the account-wide failure limit.
	freshIP := map[string]string{"X-Forwarded-For": "192.0.2.99"}
	resp, body = client.postJSONWithHeaders("/api/login", map[string]any{
		"username": "alice",
		"password": "alicepassword12",
	}, freshIP)
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("account-wide blocked login = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}
	assertRetryAfterPositive(t, resp.Header)

	// Resetting password via token clears login backoff so alice can log in immediately from freshIP.
	resp, _ = client.postJSONWithHeaders("/api/forgot_password", map[string]any{"email": "alice@example.fi"}, freshIP)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password status = %d", resp.StatusCode)
	}
	resetTok := extractTokenFromEmail(t, env.mailer.last(t))
	resp, body = client.postJSONWithHeaders("/api/reset_password", map[string]any{
		"token":    resetTok,
		"password": "newalicepass123",
	}, freshIP)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset_password = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = client.postJSONWithHeaders("/api/login", map[string]any{
		"username": "alice",
		"password": "newalicepass123",
	}, freshIP)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login after password reset = (%d, %q), want 200", resp.StatusCode, body)
	}

	// Advancing past failure window also unblocks IP A, and a successful login resets counters.
	now = now.Add(loginFailureWindow + time.Second)
	for range 3 {
		resp, _ = client.postJSONWithHeaders("/api/login", map[string]any{
			"username": "alice",
			"password": "wrongpassword",
		}, ipA)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("post-window wrong password = %d, want 401", resp.StatusCode)
		}
	}
	resp, body = client.postJSONWithHeaders("/api/login", map[string]any{
		"username": "alice",
		"password": "newalicepass123",
	}, ipA)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid login after 3 failures = (%d, %q), want 200", resp.StatusCode, body)
	}
	// After reset, another 4 failures from ipA are allowed before blocking on the 5th+1.
	for i := range loginIPAccountMaxFailures {
		resp, _ = client.postJSONWithHeaders("/api/login", map[string]any{
			"username": "alice",
			"password": "wrongpassword",
		}, ipA)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("post-reset failure %d = %d, want 401", i+1, resp.StatusCode)
		}
	}
}

func TestForgotPasswordCooldownAndEmailRateCap(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	env.seedUser(User{Username: "matti", Name: "Matti", Email: "matti@example.fi"}, "password1234")
	client := env.newClient()

	// First forgot_password sends an email.
	resp, _ := client.postJSON("/api/forgot_password", map[string]any{"email": "matti@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("1st forgot_password = %d", resp.StatusCode)
	}
	if len(env.mailer.all()) != 1 {
		t.Fatalf("expected 1 email, got %d", len(env.mailer.all()))
	}
	firstToken := extractTokenFromEmail(t, env.mailer.last(t))

	// Second request within cooldown returns 200 {} silently, sends NO email, and keeps firstToken valid!
	now = now.Add(defaultEmailCooldown / 2)
	resp, _ = client.postJSON("/api/forgot_password", map[string]any{"email": "matti@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cooldown forgot_password = %d, want 200", resp.StatusCode)
	}
	if len(env.mailer.all()) != 1 {
		t.Fatalf("expected cooldown to suppress email, got %d emails", len(env.mailer.all()))
	}
	resp, body := client.postJSON("/api/verify_token", map[string]any{"token": firstToken, "purpose": "password_reset"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected firstToken to remain valid during cooldown, got (%d, %q)", resp.StatusCode, body)
	}

	// After cooldown expires, subsequent requests send again up to forgotPasswordEmailLimit.
	for i := 1; i < forgotPasswordEmailLimit; i++ {
		now = now.Add(defaultEmailCooldown + time.Second)
		resp, _ = client.postJSON("/api/forgot_password", map[string]any{"email": "matti@example.fi"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("forgot_password %d = %d", i+1, resp.StatusCode)
		}
	}
	if len(env.mailer.all()) != forgotPasswordEmailLimit {
		t.Fatalf("expected %d emails before cap, got %d", forgotPasswordEmailLimit, len(env.mailer.all()))
	}

	// Once per-email window cap is reached, even after cooldown elapses, further requests are silently suppressed.
	now = now.Add(defaultEmailCooldown + time.Second)
	resp, _ = client.postJSON("/api/forgot_password", map[string]any{"email": "matti@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("capped forgot_password = %d, want 200", resp.StatusCode)
	}
	if len(env.mailer.all()) != forgotPasswordEmailLimit {
		t.Fatalf("expected email rate cap to suppress send, got %d emails", len(env.mailer.all()))
	}

	// Pending-activation user also respects active activation-token cooldown via forgot_password.
	resp, body = client.postJSON("/api/signup", map[string]any{"username": "pending1", "email": "pending1@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup pending1 = (%d, %q)", resp.StatusCode, body)
	}
	pendingTok := extractTokenFromEmail(t, env.mailer.last(t))
	env.mailer.clear()
	resp, _ = client.postJSON("/api/forgot_password", map[string]any{"email": "pending1@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cooldown forgot_password for pending user = %d", resp.StatusCode)
	}
	if len(env.mailer.all()) != 0 {
		t.Fatalf("expected 0 emails during activation cooldown, got %d", len(env.mailer.all()))
	}
	resp, _ = client.postJSON("/api/verify_token", map[string]any{"token": pendingTok, "purpose": "activation"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected original activation token to remain valid, got %d", resp.StatusCode)
	}
}

func TestResendActivationCooldown(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin"}, "adminpass1234")
	admin := env.newClient()
	admin.login("admin", "adminpass1234")

	resp, body := admin.postJSON("/api/signup", map[string]any{"username": "member1", "email": "member1@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin signup = (%d, %q)", resp.StatusCode, body)
	}
	firstTok := extractTokenFromEmail(t, env.mailer.last(t))

	// Immediate resend is rejected with 429 email_cooldown + Retry-After and preserves firstTok.
	now = now.Add(15 * time.Second)
	resp, body = admin.postJSON("/api/resend_activation", map[string]any{"username": "member1"})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "email_cooldown" {
		t.Fatalf("resend within cooldown = (%d, %q), want (429, email_cooldown)", resp.StatusCode, body)
	}
	secs := assertRetryAfterPositive(t, resp.Header)
	if secs < 40 || secs > 50 {
		t.Fatalf("Retry-After = %d, want ~45", secs)
	}
	resp, _ = env.newClient().postJSON("/api/verify_token", map[string]any{"token": firstTok, "purpose": "activation"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected firstTok to stay valid during cooldown, got %d", resp.StatusCode)
	}

	// After cooldown elapses, resend succeeds and replaces firstTok.
	now = now.Add(defaultEmailCooldown)
	resp, body = admin.postJSON("/api/resend_activation", map[string]any{"username": "member1"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resend after cooldown = (%d, %q), want 200", resp.StatusCode, body)
	}
	secondTok := extractTokenFromEmail(t, env.mailer.last(t))
	if secondTok == firstTok {
		t.Fatal("expected fresh activation token after cooldown")
	}
}

func TestSignupRateLimitingAndAdminExemption(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }
	env.srv.trustedProxies = defaultTrustedProxies()
	env.seedSettings(Settings{OpenRegistration: true})
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin"}, "adminpass1234")

	anon := env.newClient()

	// 1. Per-email pending activation cooldown and max-pending cap across different IPs.
	resp, body := anon.postJSONWithHeaders("/api/signup", map[string]any{
		"username": "victim1",
		"email":    "victim@example.fi",
	}, map[string]string{"X-Forwarded-For": "198.51.100.1"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup victim1 = (%d, %q)", resp.StatusCode, body)
	}

	// Immediate second signup to the same email (even from a new IP!) hits email_cooldown.
	resp, body = anon.postJSONWithHeaders("/api/signup", map[string]any{
		"username": "victim2",
		"email":    "VICTIM@example.fi",
	}, map[string]string{"X-Forwarded-For": "198.51.100.2"})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "email_cooldown" {
		t.Fatalf("same-email rapid signup = (%d, %q), want (429, email_cooldown)", resp.StatusCode, body)
	}
	assertRetryAfterPositive(t, resp.Header)

	// After cooldowns, up to defaultMaxPendingPerEmail pending accounts can be created, then blocked by cap.
	for i := 2; i <= defaultMaxPendingPerEmail; i++ {
		now = now.Add(defaultEmailCooldown + time.Second)
		resp, body = anon.postJSONWithHeaders("/api/signup", map[string]any{
			"username": fmt.Sprintf("victim%d", i),
			"email":    "victim@example.fi",
		}, map[string]string{"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", i+10)})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("signup victim%d = (%d, %q)", i, resp.StatusCode, body)
		}
	}
	now = now.Add(defaultEmailCooldown + time.Second)
	resp, body = anon.postJSONWithHeaders("/api/signup", map[string]any{
		"username": "victim_overflow",
		"email":    "victim@example.fi",
	}, map[string]string{"X-Forwarded-For": "198.51.100.99"})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("max pending per email signup = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}
	assertRetryAfterPositive(t, resp.Header)

	// 2. Per-IP creation limit for non-admin signups (5 per hour).
	ipSpammer := map[string]string{"X-Forwarded-For": "203.0.113.50"}
	for i := range signupIPCreateLimit {
		resp, body = anon.postJSONWithHeaders("/api/signup", map[string]any{
			"username": fmt.Sprintf("spamuser%d", i),
			"email":    fmt.Sprintf("spam%d@example.fi", i),
		}, ipSpammer)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("ip signup %d = (%d, %q)", i+1, resp.StatusCode, body)
		}
	}
	resp, body = anon.postJSONWithHeaders("/api/signup", map[string]any{
		"username": "spamuser_extra",
		"email":    "spamextra@example.fi",
	}, ipSpammer)
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("6th IP signup = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}

	// 3. Per-IP attempt limit stops rapid username enumeration.
	ipEnum := map[string]string{"X-Forwarded-For": "203.0.113.77"}
	for i := range signupIPAttemptLimit {
		resp, _ = anon.postJSONWithHeaders("/api/signup", map[string]any{
			"username": "admin",
			"email":    "probe@example.fi",
		}, ipEnum)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("enum attempt %d = %d, want 400", i+1, resp.StatusCode)
		}
	}
	resp, body = anon.postJSONWithHeaders("/api/signup", map[string]any{
		"username": "admin",
		"email":    "probe@example.fi",
	}, ipEnum)
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("enum attempt over limit = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}

	// 4. Authenticated admins are exempt from all signup rate limits and per-email caps.
	admin := env.newClient()
	admin.login("admin", "adminpass1234")
	for i := range signupIPCreateLimit + 2 {
		resp, body = admin.postJSONWithHeaders("/api/signup", map[string]any{
			"username": fmt.Sprintf("clubmember%d", i),
			"email":    "victim@example.fi",
		}, ipSpammer)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("admin batch signup %d = (%d, %q), want 200", i+1, resp.StatusCode, body)
		}
	}
}

func TestPasswordVerificationAndChangeRateLimits(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	env.seedUser(User{Username: "alice", Name: "Alice", Email: "alice@example.fi"}, "alicepassword12")
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin"}, "adminpassword12")

	alice := env.newClient()
	alice.login("alice", "alicepassword12")

	// Shared failure limit across update_user_password and close_account (3 + 2 = 5 failures).
	for i := range 3 {
		resp, body := alice.postJSON("/api/update_user_password", map[string]any{
			"current_password": "wrongpassword12",
			"new_password":     "newpassword1234",
		})
		if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
			t.Fatalf("update_user_password failure %d = (%d, %q)", i+1, resp.StatusCode, body)
		}
	}
	for i := range 2 {
		resp, body := alice.postJSON("/api/close_account", map[string]any{
			"current_password": "wrongpassword12",
		})
		if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
			t.Fatalf("close_account failure %d = (%d, %q)", i+1, resp.StatusCode, body)
		}
	}

	// Both endpoints are now rate limited for alice.
	resp, body := alice.postJSON("/api/close_account", map[string]any{"current_password": "alicepassword12"})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("rate-limited close_account = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}
	assertRetryAfterPositive(t, resp.Header)

	resp, body = alice.postJSON("/api/update_user_password", map[string]any{
		"current_password": "alicepassword12",
		"new_password":     "newpassword1234",
	})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("rate-limited update_user_password = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}

	// After window expires, self password changes are still capped by passwordChangeMaxAttempts.
	now = now.Add(passwordVerifyWindow + time.Second)
	current := "alicepassword12"
	for i := range passwordChangeMaxAttempts {
		next := fmt.Sprintf("rotatedpass%02d!", i)
		resp, body = alice.postJSON("/api/update_user_password", map[string]any{
			"current_password": current,
			"new_password":     next,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("password change %d = (%d, %q)", i+1, resp.StatusCode, body)
		}
		current = next
	}
	resp, body = alice.postJSON("/api/update_user_password", map[string]any{
		"current_password": current,
		"new_password":     "onemorepassword12",
	})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("excess self password change = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}

	// Admin resetting alice's password is not subject to alice's self-change limiter.
	admin := env.newClient()
	admin.login("admin", "adminpassword12")
	resp, body = admin.postJSON("/api/update_user_password", map[string]any{
		"username":     "alice",
		"new_password": "adminresetpass12",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin password reset = (%d, %q), want 200", resp.StatusCode, body)
	}
}

func TestBookingMutationRateLimiting(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	env.srv.now = func() time.Time { return now }

	env.seedUser(User{
		Username: "matti", Name: "Matti", Email: "matti@example.fi",
		StreetAddress: "Tie 1", PostalCode: "53100", PhoneNumber: "0401234567",
	}, "password1234")
	env.seedUser(User{
		Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin",
	}, "adminpass1234")
	court := env.seedCourt(Court{
		Name: "Kenttä 1", MaxBookingLength: 2, MaxBookings: 50, CancellationPeriod: 12,
		WeekDaysOpen: 360, WeekDaysClose: 1320,
		SaturdayOpen: 360, SaturdayClose: 1320,
		SundayOpen: 360, SundayClose: 1320,
	})

	matti := env.newClient()
	matti.login("matti", "password1234")

	// Hit shared booking/cancel mutation limit for regular user.
	futureDate := time.Now().In(env.loc).AddDate(0, 0, 3).Format("2006-01-02")
	for i := range bookingMutationLimit {
		if i%2 == 0 {
			resp, _ := matti.postJSON("/api/book_court", map[string]any{
				"court_id":   court.ID.Hex(),
				"date":       futureDate,
				"time_begin": 360 + (i/2)*60,
				"time_end":   420 + (i/2)*60,
				"recurring":  false,
			})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("booking %d status = %d, want 200", i, resp.StatusCode)
			}
		} else {
			resp, _ := matti.postJSON("/api/cancel_booking", map[string]any{
				"_id": "not-a-valid-id",
			})
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("cancel %d status = %d, want 404", i, resp.StatusCode)
			}
		}
	}

	// Next booking or cancel is rate limited with 429 + Retry-After.
	resp, body := matti.postJSON("/api/book_court", map[string]any{
		"court_id":   court.ID.Hex(),
		"date":       futureDate,
		"time_begin": 1200,
		"time_end":   1260,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("rate-limited book_court = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}
	assertRetryAfterPositive(t, resp.Header)

	resp, body = matti.postJSON("/api/cancel_booking", map[string]any{"_id": "not-a-valid-id"})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("rate-limited cancel_booking = (%d, %q), want (429, rate_limited)", resp.StatusCode, body)
	}

	// Advancing past window restores access.
	now = now.Add(bookingMutationWindow + time.Second)
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id":   court.ID.Hex(),
		"date":       futureDate,
		"time_begin": 1200,
		"time_end":   1260,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("book_court after window = (%d, %q), want 200", resp.StatusCode, body)
	}

	// Admin is exempt from booking mutation rate limits.
	admin := env.newClient()
	admin.login("admin", "adminpass1234")
	adminDate := time.Now().In(env.loc).AddDate(0, 0, 5).Format("2006-01-02")
	for i := range bookingMutationLimit + 2 {
		resp, body = admin.postJSON("/api/book_court", map[string]any{
			"court_id":   court.ID.Hex(),
			"date":       adminDate,
			"time_begin": 360 + i*30,
			"time_end":   390 + i*30,
			"recurring":  false,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("admin booking %d = (%d, %q), want 200", i+1, resp.StatusCode, body)
		}
	}
}

func TestBookingsDateRangeCapAndMaxBodySize(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "matti", Name: "Matti", Level: "user"}, "password12345")
	user := env.newClient()
	user.login("matti", "password12345")
	anon := env.newClient()

	// Reversed date range returns 400 invalid_date_range.
	resp, body := user.postJSON("/api/bookings", map[string]any{
		"date_begin": "2026-05-10",
		"date_end":   "2026-05-01",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_date_range" {
		t.Fatalf("reversed range = (%d, %q), want (400, invalid_date_range)", resp.StatusCode, body)
	}

	// Span exceeding maxBookingsQueryDays (366 days) returns 400 date_range_too_large.
	resp, body = user.postJSON("/api/bookings", map[string]any{
		"date_begin": "2026-01-01",
		"date_end":   "2027-01-02",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "date_range_too_large" {
		t.Fatalf("excessive range = (%d, %q), want (400, date_range_too_large)", resp.StatusCode, body)
	}

	// Exact 366-day inclusive span is allowed.
	resp, body = user.postJSON("/api/bookings", map[string]any{
		"date_begin": "2026-01-01",
		"date_end":   "2027-01-01",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("max allowed range = (%d, %q), want 200", resp.StatusCode, body)
	}

	// Oversized JSON payload (> maxAPIBodyBytes) returns 413 request_too_large.
	huge := `{"pad":"` + strings.Repeat("a", maxAPIBodyBytes+1024) + `"}`
	resp, body = anon.do(http.MethodPost, "/api/settings", strings.NewReader(huge), "application/json")
	if resp.StatusCode != http.StatusRequestEntityTooLarge || strings.TrimSpace(body) != "request_too_large" {
		t.Fatalf("oversized body = (%d, %q), want (413, request_too_large)", resp.StatusCode, body)
	}
}
