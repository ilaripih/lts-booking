package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestParseMongoURI(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantURI    string
		wantDBName string
		wantErr    bool
	}{
		{
			name:       "empty uses defaults",
			input:      "",
			wantURI:    defaultMongoURI,
			wantDBName: defaultDBName,
		},
		{
			name:       "legacy schemeless uri",
			input:      "localhost/my-db",
			wantURI:    "mongodb://localhost/my-db",
			wantDBName: "my-db",
		},
		{
			name:       "full mongodb uri with db",
			input:      "mongodb://mongo:27017/lts-booking",
			wantURI:    "mongodb://mongo:27017/lts-booking",
			wantDBName: "lts-booking",
		},
		{
			name:       "full mongodb uri without db uses default db",
			input:      "mongodb://mongo:27017",
			wantURI:    "mongodb://mongo:27017",
			wantDBName: defaultDBName,
		},
		{
			name:    "invalid uri returns error",
			input:   "mongodb://[::1",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotURI, gotDB, err := parseMongoURI(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotURI != tc.wantURI || gotDB != tc.wantDBName {
				t.Fatalf("got (%q, %q), want (%q, %q)", gotURI, gotDB, tc.wantURI, tc.wantDBName)
			}
		})
	}
}

func TestConnectMongoInvalidURI(t *testing.T) {
	if _, _, err := connectMongo(context.Background(), "mongodb://[::1"); err == nil {
		t.Fatal("expected error for invalid URI")
	}
}

func TestEnsureIndexes(t *testing.T) {
	env := newTestEnv(t)

	// Calling ensureIndexes a second time must be idempotent.
	if err := ensureIndexes(context.Background(), env.db); err != nil {
		t.Fatalf("second ensureIndexes call failed: %v", err)
	}

	checkIndexes := func(col string, expected []string) {
		t.Helper()
		cur, err := env.db.Collection(col).Indexes().List(context.Background())
		if err != nil {
			t.Fatalf("list indexes on %s: %v", col, err)
		}
		defer func() { _ = cur.Close(context.Background()) }()

		var docs []bson.M
		if err := cur.All(context.Background(), &docs); err != nil {
			t.Fatalf("decode indexes on %s: %v", col, err)
		}
		names := make(map[string]bson.M, len(docs))
		for _, doc := range docs {
			if name, ok := doc["name"].(string); ok {
				names[name] = doc
			}
		}
		for _, want := range expected {
			if _, ok := names[want]; !ok {
				t.Errorf("collection %s missing expected index %q (have: %v)", col, want, names)
			}
		}
		if col == "bookings" {
			parentIdx := names["parent_1"]
			if sparse, _ := parentIdx["sparse"].(bool); !sparse {
				t.Errorf("expected bookings.parent_1 index to be sparse, got %v", parentIdx)
			}
		}
	}

	checkIndexes("users", []string{
		"username_1",
		"name_1_username_1",
		"created_at_-1_username_-1",
		"custom.name_1_custom.value_1",
	})
	checkIndexes("courts", []string{"name_1", "group_1_name_1"})
	checkIndexes("bookings", []string{
		"court_id_1_begin_1_end_1",
		"username_1_begin_1_court_id_1",
		"username_1_begin_-1__id_-1",
		"begin_1_end_1",
		"begin_-1__id_-1",
		"weekday_1_end_1",
		"parent_1",
	})
}

func TestRoutingAndMethodEnforcement(t *testing.T) {
	env := newTestEnv(t)
	client := env.newClient()

	// Wrong HTTP method on POST API endpoint returns 405 with Allow header.
	resp, _ := client.get("/api/login")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/login status = %d, want 405", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); !strings.Contains(allow, "POST") {
		t.Fatalf("GET /api/login Allow = %q, want POST", allow)
	}

	// Wrong HTTP method on GET API endpoint returns 405.
	resp, _ = client.postJSON("/api/users_csv", map[string]any{})
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/users_csv status = %d, want 405", resp.StatusCode)
	}

	// Unknown API endpoints return 404 (not SPA index.html).
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		resp, _ = client.do(method, "/api/does_not_exist", nil, "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s /api/does_not_exist status = %d, want 404", method, resp.StatusCode)
		}
	}

	// Static file under /app/ serves correctly via GET, rejects POST.
	resp, body := client.get("/app/asset.txt")
	if resp.StatusCode != http.StatusOK || body != "static-asset-content" {
		t.Fatalf("GET /app/asset.txt = (%d, %q), want (200, static-asset-content)", resp.StatusCode, body)
	}
	resp, _ = client.do(http.MethodPost, "/app/asset.txt", nil, "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /app/asset.txt status = %d, want 405", resp.StatusCode)
	}

	// SPA fallback serves index.html via GET, rejects POST.
	resp, body = client.get("/calendar")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "LTS Booking") {
		t.Fatalf("GET /calendar = (%d, %q), want index.html", resp.StatusCode, body)
	}
	resp, _ = client.do(http.MethodPost, "/calendar", nil, "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /calendar status = %d, want 405", resp.StatusCode)
	}
}

func TestRequestParsingAndMiddleware(t *testing.T) {
	env := newTestEnv(t)
	client := env.newClient()

	// Content-Type with charset parameter must be accepted as JSON.
	resp, _ := client.do(http.MethodPost, "/api/settings", strings.NewReader(`{}`), "application/json; charset=utf-8")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("charset JSON status = %d, want 200", resp.StatusCode)
	}

	// Empty body with application/json is handled cleanly as empty object.
	resp, _ = client.do(http.MethodPost, "/api/settings", strings.NewReader(""), "application/json")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("empty JSON status = %d, want 200", resp.StatusCode)
	}

	// Malformed JSON returns 400.
	resp, _ = client.do(http.MethodPost, "/api/settings", strings.NewReader(`{invalid`), "application/json")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d, want 400", resp.StatusCode)
	}

	// Form-encoded body works for required parameters.
	env.seedUser(User{Username: "formuser", Name: "Form User"}, "secret123")
	form := url.Values{"username": {"formuser"}, "password": {"secret123"}}
	resp, _ = client.do(http.MethodPost, "/api/login", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("form login status = %d, want 200", resp.StatusCode)
	}

	// Missing required parameter returns 400 missing_parameter.
	resp, body := client.postJSON("/api/login", map[string]any{"username": "formuser"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "missing_parameter" {
		t.Fatalf("missing param = (%d, %q), want (400, missing_parameter)", resp.StatusCode, body)
	}

	// Non-admin calling admin route returns 401 unauthorized.
	resp, body = client.postJSON("/api/users", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "unauthorized" {
		t.Fatalf("non-admin /api/users = (%d, %q), want (401, unauthorized)", resp.StatusCode, body)
	}

	// Unauthenticated calling user route returns 401 unauthorized.
	anon := env.newClient()
	resp, body = anon.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "unauthorized" {
		t.Fatalf("anon /api/user_details = (%d, %q), want (401, unauthorized)", resp.StatusCode, body)
	}
}

func TestParamHelpersAndPanicRecovery(t *testing.T) {
	m := map[string]any{
		"s":        "hello",
		"f":        float64(42),
		"i":        7,
		"intStr":   "99",
		"badInt":   "abc",
		"b":        true,
		"boolStr":  "true",
		"badBool":  "nope",
		"wrongTyp": []int{1},
	}

	if v, ok := paramString(m, "s"); !ok || v != "hello" {
		t.Fatalf("paramString(s) = (%q, %v)", v, ok)
	}
	if _, ok := paramString(m, "missing"); ok {
		t.Fatal("expected missing string false")
	}
	if _, ok := paramString(m, "f"); ok {
		t.Fatal("expected float as string false")
	}

	if v, ok := paramInt(m, "f"); !ok || v != 42 {
		t.Fatalf("paramInt(f) = (%d, %v)", v, ok)
	}
	if v, ok := paramInt(m, "i"); !ok || v != 7 {
		t.Fatalf("paramInt(i) = (%d, %v)", v, ok)
	}
	if v, ok := paramInt(m, "intStr"); !ok || v != 99 {
		t.Fatalf("paramInt(intStr) = (%d, %v)", v, ok)
	}
	if _, ok := paramInt(m, "badInt"); ok {
		t.Fatal("expected badInt false")
	}
	if _, ok := paramInt(m, "wrongTyp"); ok {
		t.Fatal("expected wrongTyp int false")
	}
	if _, ok := paramInt(m, "missing"); ok {
		t.Fatal("expected missing int false")
	}

	if v, ok := paramBool(m, "b"); !ok || !v {
		t.Fatalf("paramBool(b) = (%v, %v)", v, ok)
	}
	if v, ok := paramBool(m, "boolStr"); !ok || !v {
		t.Fatalf("paramBool(boolStr) = (%v, %v)", v, ok)
	}
	if _, ok := paramBool(m, "badBool"); ok {
		t.Fatal("expected badBool false")
	}
	if _, ok := paramBool(m, "wrongTyp"); ok {
		t.Fatal("expected wrongTyp bool false")
	}
	if _, ok := paramBool(m, "missing"); ok {
		t.Fatal("expected missing bool false")
	}

	// Verify panic recovery returns 500 internal_error.
	env := newTestEnv(t)
	h := env.srv.apiHandler(func(http.ResponseWriter, *http.Request, map[string]any, *SessionInfo) (int, error) {
		panic("unexpected boom")
	}, authNone)
	rr := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/panic", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("panic recovery status = %d, want 500", rr.Code)
	}
}

func TestInvalidSessionCookieHandling(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "cookieuser", Name: "Cookie User"}, "secret123456")

	setStaleCookie := func(c *testClient) {
		u, err := url.Parse(env.ts.URL)
		if err != nil {
			t.Fatalf("parse url: %v", err)
		}
		c.http.Jar.SetCookies(u, []*http.Cookie{
			{Name: sessionName, Value: "stale-or-rotated-secret-cookie-value"},
		})
	}

	// Public endpoint succeeds and clears the stale cookie instead of returning 500.
	c1 := env.newClient()
	setStaleCookie(c1)
	resp, _ := c1.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/settings with stale cookie status = %d, want 200", resp.StatusCode)
	}
	cleared := false
	for _, sc := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, sessionName+"=;") && strings.Contains(sc, "Max-Age=0") {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("expected stale session cookie to be cleared, got Set-Cookie: %v", resp.Header.Values("Set-Cookie"))
	}

	// /api/session returns empty JSON object instead of 500.
	c2 := env.newClient()
	setStaleCookie(c2)
	resp, body := c2.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "{}" {
		t.Fatalf("POST /api/session with stale cookie = (%d, %q), want (200, {})", resp.StatusCode, body)
	}

	// Authenticated endpoint returns 401 unauthorized instead of 500.
	c3 := env.newClient()
	setStaleCookie(c3)
	resp, _ = c3.postJSON("/api/user_details", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /api/user_details with stale cookie status = %d, want 401", resp.StatusCode)
	}

	// /api/logout succeeds and clears the stale cookie.
	c4 := env.newClient()
	setStaleCookie(c4)
	resp, _ = c4.postJSON("/api/logout", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/logout with stale cookie status = %d, want 200", resp.StatusCode)
	}

	// /api/login succeeds even when the client sends a stale cookie, and establishes a valid session.
	c5 := env.newClient()
	setStaleCookie(c5)
	resp, _ = c5.postJSON("/api/login", map[string]any{"username": "cookieuser", "password": "secret123456"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/login with stale cookie status = %d, want 200", resp.StatusCode)
	}
	resp, body = c5.postJSON("/api/session", map[string]any{})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"cookieuser"`) {
		t.Fatalf("POST /api/session after re-login = (%d, %q), want cookieuser", resp.StatusCode, body)
	}
}

func TestSessionCookieSecurityAttributes(t *testing.T) {
	env := newTestEnv(t)

	checkCookie := func(t *testing.T, setCookie string, wantSecure bool) {
		t.Helper()
		if !strings.Contains(setCookie, "HttpOnly") {
			t.Errorf("cookie missing HttpOnly: %q", setCookie)
		}
		if !strings.Contains(setCookie, "SameSite=Lax") {
			t.Errorf("cookie missing SameSite=Lax: %q", setCookie)
		}
		if !strings.Contains(setCookie, "Path=/") {
			t.Errorf("cookie missing Path=/: %q", setCookie)
		}
		gotSecure := strings.Contains(setCookie, "; Secure")
		if gotSecure != wantSecure {
			t.Errorf("cookie Secure=%v, want %v (header=%q)", gotSecure, wantSecure, setCookie)
		}
	}

	// Nil request fails closed and sets Secure.
	rrNil := httptest.NewRecorder()
	env.srv.setSessionCookie(rrNil, nil, "tok0", defaultSessionTTL)
	checkCookie(t, rrNil.Header().Get("Set-Cookie"), true)

	// Plain HTTP request without TLS or proxy header omits Secure.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/login", nil)
	rr := httptest.NewRecorder()
	env.srv.setSessionCookie(rr, req, "tok1", defaultSessionTTL)
	checkCookie(t, rr.Header().Get("Set-Cookie"), false)

	// X-Forwarded-Proto: https sets Secure (including multi-hop header).
	reqProxy := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/login", nil)
	reqProxy.Header.Set("X-Forwarded-Proto", "https, http")
	rrProxy := httptest.NewRecorder()
	env.srv.setSessionCookie(rrProxy, reqProxy, "tok2", defaultSessionTTL)
	checkCookie(t, rrProxy.Header().Get("Set-Cookie"), true)

	// Direct TLS sets Secure.
	reqTLS := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://booking.example.fi/api/login", nil)
	rrTLS := httptest.NewRecorder()
	env.srv.setSessionCookie(rrTLS, reqTLS, "tok3", defaultSessionTTL)
	checkCookie(t, rrTLS.Header().Get("Set-Cookie"), true)

	// Server-level secureCookies forces Secure even on plain HTTP requests (for both set and clear).
	env.srv.secureCookies = true
	rrForced := httptest.NewRecorder()
	env.srv.setSessionCookie(rrForced, req, "tok4", defaultSessionTTL)
	checkCookie(t, rrForced.Header().Get("Set-Cookie"), true)

	rrClear := httptest.NewRecorder()
	env.srv.clearSessionCookie(rrClear, req)
	checkCookie(t, rrClear.Header().Get("Set-Cookie"), true)
}

func TestSanitizeLogValue(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "clean path", input: "/api/bookings", want: "/api/bookings"},
		{name: "lf removed", input: "/api/login\nlevel=INFO msg=forged", want: "/api/loginlevel=INFO msg=forged"},
		{name: "cr removed", input: "/api/login\rforged", want: "/api/loginforged"},
		{name: "crlf removed", input: "/api/a\r\n/api/b\r\n", want: "/api/a/api/b"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeLogValue(tc.input); got != tc.want {
				t.Fatalf("sanitizeLogValue(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSecurityHeaders(t *testing.T) {
	env := newTestEnv(t)
	client := env.newClient()

	assertCommonHeaders := func(t *testing.T, h http.Header, wantCSP, wantHSTS string) {
		t.Helper()
		checks := map[string]string{
			"Content-Security-Policy":      wantCSP,
			"X-Content-Type-Options":       "nosniff",
			"X-Frame-Options":              "DENY",
			"Referrer-Policy":              "no-referrer",
			"Permissions-Policy":           defaultPermissionsPolicy,
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		}
		for name, want := range checks {
			vals := h.Values(name)
			if len(vals) != 1 || vals[0] != want {
				t.Errorf("header %s = %v, want [%q]", name, vals, want)
			}
		}
		gotHSTS := h.Values("Strict-Transport-Security")
		if wantHSTS == "" {
			if len(gotHSTS) != 0 {
				t.Errorf("Strict-Transport-Security = %v, want empty", gotHSTS)
			}
		} else if len(gotHSTS) != 1 || gotHSTS[0] != wantHSTS {
			t.Errorf("Strict-Transport-Security = %v, want [%q]", gotHSTS, wantHSTS)
		}
	}

	// Plain HTTP SPA, static asset, API, 404, and 405 responses get strict headers without upgrade-insecure-requests or HSTS.
	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/", ""},
		{http.MethodGet, "/app/asset.txt", ""},
		{http.MethodPost, "/api/courts", `{}`},
		{http.MethodGet, "/api/does_not_exist", ""},
		{http.MethodGet, "/api/login", ""},
	}
	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			var bodyReader *strings.Reader
			var ct string
			if rt.body != "" {
				bodyReader = strings.NewReader(rt.body)
				ct = "application/json"
			} else {
				bodyReader = strings.NewReader("")
			}
			resp, _ := client.do(rt.method, rt.path, bodyReader, ct)
			assertCommonHeaders(t, resp.Header, defaultContentSecurityPolicy, "")
		})
	}

	handler := env.srv.Routes()

	// Reverse-proxied HTTPS adds upgrade-insecure-requests to CSP, but leaves HSTS to the proxy.
	t.Run("proxied HTTPS", func(t *testing.T) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		assertCommonHeaders(t, rr.Header(), defaultContentSecurityPolicy+"; upgrade-insecure-requests", "")
	})

	// Direct TLS (autocert mode) adds both upgrade-insecure-requests and HSTS.
	t.Run("direct TLS", func(t *testing.T) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://ltsvaraus.com/", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		assertCommonHeaders(t, rr.Header(), defaultContentSecurityPolicy+"; upgrade-insecure-requests", defaultStrictTransportHeader)
	})

	// Uploaded logo overrides CSP cleanly with sandbox policy without duplicate headers.
	t.Run("logo sandbox CSP override", func(t *testing.T) {
		env.seedUser(User{Username: "secadmin", Name: "Sec Admin", Level: "admin"}, "admin123")
		admin := env.newClient()
		admin.login("secadmin", "admin123")
		uploadResp, _ := admin.uploadLogo("logo", "club.png", makeTestPNG(t, 16, 16))
		if uploadResp.StatusCode != http.StatusOK {
			t.Fatalf("uploadLogo status = %d, want 200", uploadResp.StatusCode)
		}

		resp, _ := client.get("/api/logo")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/logo status = %d, want 200", resp.StatusCode)
		}
		assertCommonHeaders(t, resp.Header, "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox", "")
	})
}
