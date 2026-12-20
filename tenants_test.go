package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"golang.org/x/crypto/bcrypt"
)

func TestParseTenantConfigsAndEnv(t *testing.T) {
	validJSON := `[
		{"domains":["Org-A.Example.COM","www.org-a.example.com."],"database":"org_a","base_url":"https://Org-A.Example.COM/"},
		{"domains":["org-b.example.com"],"database":"org_b"}
	]`

	configs, err := parseTenantConfigs([]byte(validJSON))
	if err != nil {
		t.Fatalf("parseTenantConfigs valid: %v", err)
	}
	if len(configs) != 2 {
		t.Fatalf("len(configs) = %d, want 2", len(configs))
	}
	if configs[0].Domains[0] != "org-a.example.com" || configs[0].Domains[1] != "www.org-a.example.com" ||
		configs[0].Database != "org_a" || configs[0].BaseURL != "https://org-a.example.com" {
		t.Fatalf("unexpected normalized tenant[0]: %+v", configs[0])
	}
	if configs[1].BaseURL != "" || configs[1].Database != "org_b" {
		t.Fatalf("unexpected normalized tenant[1]: %+v", configs[1])
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"empty array", `[]`},
		{"unknown field", `[{"domains":["a.example.com"],"database":"org_a","extra":1}]`},
		{"trailing data", `[{"domains":["a.example.com"],"database":"org_a"}] {}`},
		{"missing domains", `[{"domains":[],"database":"org_a"}]`},
		{"duplicate domain across tenants", `[{"domains":["a.example.com"],"database":"org_a"},{"domains":["A.EXAMPLE.COM"],"database":"org_b"}]`},
		{"duplicate database", `[{"domains":["a.example.com"],"database":"org_a"},{"domains":["b.example.com"],"database":"org_a"}]`},
		{"reserved database admin", `[{"domains":["a.example.com"],"database":"admin"}]`},
		{"reserved database local", `[{"domains":["a.example.com"],"database":"local"}]`},
		{"reserved database config", `[{"domains":["a.example.com"],"database":"config"}]`},
		{"invalid db chars", `[{"domains":["a.example.com"],"database":"org.a"}]`},
		{"db name too long", `[{"domains":["a.example.com"],"database":"` + strings.Repeat("a", 64) + `"}]`},
		{"domain with port", `[{"domains":["a.example.com:8080"],"database":"org_a"}]`},
		{"domain with scheme", `[{"domains":["https://a.example.com"],"database":"org_a"}]`},
		{"wildcard domain", `[{"domains":["*.example.com"],"database":"org_a"}]`},
		{"invalid base_url scheme", `[{"domains":["a.example.com"],"database":"org_a","base_url":"ftp://a.example.com"}]`},
		{"base_url with path", `[{"domains":["a.example.com"],"database":"org_a","base_url":"https://a.example.com/sub"}]`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseTenantConfigs([]byte(tc.raw)); err == nil {
				t.Fatalf("parseTenantConfigs(%s) unexpectedly succeeded", tc.name)
			}
		})
	}

	// Single-tenant fallback when neither env var is set.
	t.Setenv(envTenantsFile, "")
	t.Setenv(envTenantsJSON, "")
	cfgs, isMulti, err := loadTenantConfigsFromEnv()
	if err != nil || isMulti || cfgs != nil {
		t.Fatalf("unset env = (%v, %v, %v), want (nil, false, nil)", cfgs, isMulti, err)
	}

	// Inline JSON env var.
	t.Setenv(envTenantsJSON, `[{"domains":["a.example.com"],"database":"org_a"}]`)
	cfgs, isMulti, err = loadTenantConfigsFromEnv()
	if err != nil || !isMulti || len(cfgs) != 1 {
		t.Fatalf("inline env = (%v, %v, %v)", cfgs, isMulti, err)
	}

	// File env var.
	tmpFile := filepath.Join(t.TempDir(), "tenants.json")
	if err := os.WriteFile(tmpFile, []byte(`[{"domains":["b.example.com"],"database":"org_b"}]`), 0o600); err != nil {
		t.Fatalf("write temp tenants.json: %v", err)
	}
	t.Setenv(envTenantsJSON, "")
	t.Setenv(envTenantsFile, tmpFile)
	cfgs, isMulti, err = loadTenantConfigsFromEnv()
	if err != nil || !isMulti || len(cfgs) != 1 || cfgs[0].Database != "org_b" {
		t.Fatalf("file env = (%v, %v, %v)", cfgs, isMulti, err)
	}

	// Both env vars set simultaneously fails fast.
	t.Setenv(envTenantsJSON, `[{"domains":["a.example.com"],"database":"org_a"}]`)
	if _, _, err := loadTenantConfigsFromEnv(); err == nil {
		t.Fatalf("expected error when both %s and %s are set", envTenantsFile, envTenantsJSON)
	}
}

func TestNormalizeRequestHost(t *testing.T) {
	validCases := map[string]string{
		"org-a.example.com":       "org-a.example.com",
		"ORG-A.Example.COM:443":   "org-a.example.com",
		"org-a.example.com.:8080": "org-a.example.com",
		"127.0.0.1:8080":          "127.0.0.1",
		"[::1]:8080":              "::1",
		"[::1]":                   "::1",
	}
	for input, want := range validCases {
		got, ok := normalizeRequestHost(input)
		if !ok || got != want {
			t.Fatalf("normalizeRequestHost(%q) = (%q, %v), want (%q, true)", input, got, ok, want)
		}
	}

	for _, invalid := range []string{"", "   ", "bad host", "a.example.com/path", "a:b:c"} {
		if got, ok := normalizeRequestHost(invalid); ok {
			t.Fatalf("normalizeRequestHost(%q) unexpectedly returned (%q, true)", invalid, got)
		}
	}
}

func newIsolatedTestDB(t *testing.T) *mongo.Database {
	t.Helper()
	client := getTestMongoClient(t)
	db := client.Database(randomDBName(t))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := ensureValidators(ctx, db); err != nil {
		t.Fatalf("ensureValidators(%s): %v", db.Name(), err)
	}
	if err := ensureIndexes(ctx, db); err != nil {
		t.Fatalf("ensureIndexes(%s): %v", db.Name(), err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		_ = db.Drop(dropCtx)
	})
	return db
}

func doHostRequest(t *testing.T, handler http.Handler, host, method, path string, payload any, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if payload != nil {
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(payload); err != nil {
			t.Fatalf("encode payload: %v", err)
		}
		body = &buf
	}
	req := httptest.NewRequestWithContext(context.Background(), method, "http://"+host+path, body)
	req.Host = host
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func TestMultiTenantIsolationEndToEnd(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Helsinki")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	appDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(appDir, "index.html"), []byte("<html><body>Booking</body></html>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}

	encKey := testEncryptionKey(t)
	cert, pool := generateSelfSignedCert(t)
	smtpA := startMockSMTPServer(t, false, false, false, cert)
	smtpB := startMockSMTPServer(t, false, false, false, cert)

	dbA := newIsolatedTestDB(t)
	dbB := newIsolatedTestDB(t)

	buildTenantServer := func(db *mongo.Database, baseURL string) *Server {
		srv := NewServer(db, loc, appDir)
		srv.bcryptCost = bcrypt.MinCost
		srv.baseURL = baseURL
		srv.encryptionKey = encKey
		srv.smtpSenderFactory = func(cfg SMTPConfig) EmailSender {
			sender := NewSMTPEmailSender(cfg)
			sender.tlsConfig = &tls.Config{
				ServerName: "localhost",
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			}
			return sender
		}
		return srv
	}

	srvA := buildTenantServer(dbA, "https://org-a.example.com")
	srvB := buildTenantServer(dbB, "https://org-b.example.com")

	router, err := NewTenantRouter([]*Tenant{
		{
			Config: TenantConfig{
				Domains:  []string{"org-a.example.com", "www.org-a.example.com"},
				Database: dbA.Name(),
				BaseURL:  "https://org-a.example.com",
			},
			Server:  srvA,
			Handler: srvA.Routes(),
		},
		{
			Config: TenantConfig{
				Domains:  []string{"org-b.example.com"},
				Database: dbB.Name(),
				BaseURL:  "https://org-b.example.com",
			},
			Server:  srvB,
			Handler: srvB.Routes(),
		},
	})
	if err != nil {
		t.Fatalf("NewTenantRouter: %v", err)
	}

	// Verify AllDomains lists every configured domain.
	if got := strings.Join(router.AllDomains(), ","); got != "org-a.example.com,www.org-a.example.com,org-b.example.com" {
		t.Fatalf("AllDomains = %q", got)
	}

	// Unknown host is rejected with 404.
	unknownResp := doHostRequest(t, router, "unknown.example.com", http.MethodPost, "/api/settings", map[string]any{}, nil)
	if unknownResp.Code != http.StatusNotFound {
		t.Fatalf("unknown host status = %d, want 404", unknownResp.Code)
	}

	// Seed separate settings, owners, and users (same usernames!) in each database.
	ctx := context.Background()
	seedOwnerAndSettings := func(srv *Server, db *mongo.Database, systemName, ownerPass, userPass string) {
		if _, err := db.Collection("settings").InsertOne(ctx, &Settings{
			ID:               bson.NewObjectID(),
			OpenRegistration: true,
			SystemName:       systemName,
		}); err != nil {
			t.Fatalf("seed settings %s: %v", systemName, err)
		}
		ownerHash, _ := srv.hashPassword(ownerPass)
		userHash, _ := srv.hashPassword(userPass)
		for _, u := range []User{
			{Username: "owner", Name: systemName + " Owner", Email: "owner@" + strings.ToLower(strings.ReplaceAll(systemName, " ", "")) + ".example.com", Level: "owner", Password: ownerHash, CreatedAt: time.Now(), Custom: []CustomField{}},
			{Username: "member1", Name: systemName + " Member", Email: "member@" + strings.ToLower(strings.ReplaceAll(systemName, " ", "")) + ".example.com", Level: "user", Password: userHash, CreatedAt: time.Now(), Custom: []CustomField{}},
		} {
			if _, err := db.Collection("users").InsertOne(ctx, &u); err != nil {
				t.Fatalf("seed user %s in %s: %v", u.Username, systemName, err)
			}
		}
	}

	seedOwnerAndSettings(srvA, dbA, "Alpha Club", "alphaOwnerPass12", "alphaMemberPass1")
	seedOwnerAndSettings(srvB, dbB, "Beta Club", "betaOwnerPass123", "betaMemberPass12")

	// 1. Settings isolation & alias/case-insensitive/port host matching.
	for _, host := range []string{"org-a.example.com", "ORG-A.EXAMPLE.COM:443", "www.org-a.example.com"} {
		rr := doHostRequest(t, router, host, http.MethodPost, "/api/settings", map[string]any{}, nil)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Alpha Club") {
			t.Fatalf("settings for %s = (%d, %s), want Alpha Club", host, rr.Code, rr.Body.String())
		}
	}
	rrB := doHostRequest(t, router, "org-b.example.com", http.MethodPost, "/api/settings", map[string]any{}, nil)
	if rrB.Code != http.StatusOK || !strings.Contains(rrB.Body.String(), "Beta Club") {
		t.Fatalf("settings for org-b = (%d, %s), want Beta Club", rrB.Code, rrB.Body.String())
	}

	// 2. Session isolation: cookie issued by Org A is rejected on Org B.
	loginA := doHostRequest(t, router, "org-a.example.com", http.MethodPost, "/api/login", map[string]any{
		"username": "owner",
		"password": "alphaOwnerPass12",
	}, nil)
	if loginA.Code != http.StatusOK {
		t.Fatalf("org-a owner login failed: %d %s", loginA.Code, loginA.Body.String())
	}
	cookiesA := loginA.Result().Cookies()
	if len(cookiesA) == 0 {
		t.Fatalf("expected session cookie from org-a login")
	}

	// Cookie works on org-a...
	sessOnA := doHostRequest(t, router, "org-a.example.com", http.MethodPost, "/api/session", map[string]any{}, cookiesA)
	if sessOnA.Code != http.StatusOK || !strings.Contains(sessOnA.Body.String(), "Alpha Club Owner") {
		t.Fatalf("session on org-a = (%d, %s)", sessOnA.Code, sessOnA.Body.String())
	}
	// ...and is rejected (empty session) on org-b.
	sessOnB := doHostRequest(t, router, "org-b.example.com", http.MethodPost, "/api/session", map[string]any{}, cookiesA)
	if sessOnB.Code != http.StatusOK || strings.Contains(sessOnB.Body.String(), "owner") {
		t.Fatalf("expected org-a cookie to be invalid on org-b, got (%d, %s)", sessOnB.Code, sessOnB.Body.String())
	}

	// 3. Per-tenant rate-limiter isolation: locking out "member1" on Org A does NOT lock out "member1" on Org B.
	for range loginIPAccountMaxFailures {
		r := doHostRequest(t, router, "org-a.example.com", http.MethodPost, "/api/login", map[string]any{
			"username": "member1",
			"password": "wrong-password-123",
		}, nil)
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on wrong password, got %d", r.Code)
		}
	}
	lockedOnA := doHostRequest(t, router, "org-a.example.com", http.MethodPost, "/api/login", map[string]any{
		"username": "member1",
		"password": "alphaMemberPass1",
	}, nil)
	if lockedOnA.Code != http.StatusTooManyRequests {
		t.Fatalf("expected member1 on org-a to be rate limited (429), got %d", lockedOnA.Code)
	}
	okOnB := doHostRequest(t, router, "org-b.example.com", http.MethodPost, "/api/login", map[string]any{
		"username": "member1",
		"password": "betaMemberPass12",
	}, nil)
	if okOnB.Code != http.StatusOK {
		t.Fatalf("expected member1 on org-b to log in unaffected, got %d %s", okOnB.Code, okOnB.Body.String())
	}

	// 4. Per-org SMTP configuration & per-org base_url in activation emails.
	loginB := doHostRequest(t, router, "org-b.example.com", http.MethodPost, "/api/login", map[string]any{
		"username": "owner",
		"password": "betaOwnerPass123",
	}, nil)
	if loginB.Code != http.StatusOK {
		t.Fatalf("org-b owner login failed: %d %s", loginB.Code, loginB.Body.String())
	}
	cookiesB := loginB.Result().Cookies()

	hostA, portA, _ := net.SplitHostPort(smtpA.addr)
	hostB, portB, _ := net.SplitHostPort(smtpB.addr)

	saveA := doHostRequest(t, router, "org-a.example.com", http.MethodPost, "/api/update_smtp_settings", map[string]any{
		"host":     hostA,
		"port":     portA,
		"tls_mode": "none",
		"from":     "Alpha Club <noreply@org-a.example.com>",
	}, cookiesA)
	if saveA.Code != http.StatusOK {
		t.Fatalf("save org-a SMTP failed: %d %s", saveA.Code, saveA.Body.String())
	}
	saveB := doHostRequest(t, router, "org-b.example.com", http.MethodPost, "/api/update_smtp_settings", map[string]any{
		"host":     hostB,
		"port":     portB,
		"tls_mode": "none",
		"from":     "Beta Club <noreply@org-b.example.com>",
	}, cookiesB)
	if saveB.Code != http.StatusOK {
		t.Fatalf("save org-b SMTP failed: %d %s", saveB.Code, saveB.Body.String())
	}

	getSMTPA := doHostRequest(t, router, "org-a.example.com", http.MethodGet, "/api/smtp_settings", nil, cookiesA)
	if getSMTPA.Code != http.StatusOK || !strings.Contains(getSMTPA.Body.String(), "noreply@org-a.example.com") {
		t.Fatalf("GET org-a smtp_settings = (%d, %s)", getSMTPA.Code, getSMTPA.Body.String())
	}
	getSMTPB := doHostRequest(t, router, "org-b.example.com", http.MethodGet, "/api/smtp_settings", nil, cookiesB)
	if getSMTPB.Code != http.StatusOK || !strings.Contains(getSMTPB.Body.String(), "noreply@org-b.example.com") {
		t.Fatalf("GET org-b smtp_settings = (%d, %s)", getSMTPB.Code, getSMTPB.Body.String())
	}

	signupA := doHostRequest(t, router, "org-a.example.com", http.MethodPost, "/api/signup", map[string]any{
		"username": "newuser",
		"email":    "new-a@example.com",
		"language": "en",
	}, nil)
	if signupA.Code != http.StatusOK {
		t.Fatalf("signup on org-a failed: %d %s", signupA.Code, signupA.Body.String())
	}
	signupB := doHostRequest(t, router, "org-b.example.com", http.MethodPost, "/api/signup", map[string]any{
		"username": "newuser", // Same username allowed in separate org DB!
		"email":    "new-b@example.com",
		"language": "en",
	}, nil)
	if signupB.Code != http.StatusOK {
		t.Fatalf("signup on org-b failed: %d %s", signupB.Code, signupB.Body.String())
	}

	smtpA.mu.Lock()
	if smtpA.mailFrom != "<noreply@org-a.example.com>" || smtpA.rcptTo != "<new-a@example.com>" || !strings.Contains(smtpA.data, "https://org-a.example.com/activate?token=") {
		t.Fatalf("unexpected smtpA delivery: from=%q to=%q data=%q", smtpA.mailFrom, smtpA.rcptTo, smtpA.data)
	}
	smtpA.mu.Unlock()

	smtpB.mu.Lock()
	if smtpB.mailFrom != "<noreply@org-b.example.com>" || smtpB.rcptTo != "<new-b@example.com>" || !strings.Contains(smtpB.data, "https://org-b.example.com/activate?token=") {
		t.Fatalf("unexpected smtpB delivery: from=%q to=%q data=%q", smtpB.mailFrom, smtpB.rcptTo, smtpB.data)
	}
	smtpB.mu.Unlock()
}
