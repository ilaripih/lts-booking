package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcceptsGzip(t *testing.T) {
	tests := []struct {
		header string
		want   bool
	}{
		{"", false},
		{"br, deflate", false},
		{"gzip", true},
		{"br, gzip, deflate", true},
		{"GZIP", true},
		{"gzip;q=0.8, br;q=1.0", true},
		{"gzip;q=0", false},
		{"gzip; q=0.0, br", false},
		{"deflate, gzip;q=0.5", true},
	}

	for _, tc := range tests {
		if got := acceptsGzip(tc.header); got != tc.want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

func TestIsCompressibleContentType(t *testing.T) {
	tests := []struct {
		ct   string
		want bool
	}{
		{"", false},
		{"invalid/type; =", false},
		{"text/html; charset=utf-8", true},
		{"text/css", true},
		{"text/javascript; charset=utf-8", true},
		{"application/javascript", true},
		{"application/json", true},
		{"image/svg+xml", true},
		{"text/csv; charset=utf-8", true},
		{"font/woff2", false},
		{"image/png", false},
		{"image/x-icon", false},
		{"application/octet-stream", false},
	}

	for _, tc := range tests {
		if got := isCompressibleContentType(tc.ct); got != tc.want {
			t.Errorf("isCompressibleContentType(%q) = %v, want %v", tc.ct, got, tc.want)
		}
	}
}

func TestGzipMiddleware(t *testing.T) {
	payload := strings.Repeat("hello world from lts-booking! ", 50)

	t.Run("compresses compressible response when client accepts gzip", func(t *testing.T) {
		h := gzipMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/javascript")
			w.Header().Set("ETag", `"abc123"`)
			_, _ = io.WriteString(w, payload)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}))

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/app/assets/index.js", nil)
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		resp := rec.Result()
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		if got := resp.Header.Get("Vary"); !strings.Contains(got, "Accept-Encoding") {
			t.Fatalf("Vary = %q, want Accept-Encoding", got)
		}
		if got := resp.Header.Get("ETag"); got != `W/"abc123"` {
			t.Fatalf("ETag = %q, want W/\"abc123\"", got)
		}

		gr, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer func() { _ = gr.Close() }()

		decoded, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("read gzip body: %v", err)
		}
		if string(decoded) != payload {
			t.Fatalf("decoded payload mismatch: got len %d, want %d", len(decoded), len(payload))
		}
	})

	t.Run("sets Vary without compressing when client does not accept gzip", func(t *testing.T) {
		h := gzipMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, payload)
		}))

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		resp := rec.Result()
		defer func() { _ = resp.Body.Close() }()

		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Fatalf("Content-Encoding = %q, want empty", got)
		}
		if got := resp.Header.Get("Vary"); !strings.Contains(got, "Accept-Encoding") {
			t.Fatalf("Vary = %q, want Accept-Encoding", got)
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != payload {
			t.Fatalf("body mismatch")
		}
	})

	t.Run("skips already-compressed binary content types", func(t *testing.T) {
		binaryBody := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}
		h := gzipMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(binaryBody)
		}))

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/logo", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		resp := rec.Result()
		defer func() { _ = resp.Body.Close() }()

		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Fatalf("Content-Encoding = %q, want empty for PNG", got)
		}
	})

	t.Run("skips HEAD, Range, and 304 responses", func(t *testing.T) {
		h := gzipMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			if r.URL.Path == "/not-modified" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_, _ = io.WriteString(w, payload)
		}))

		for _, tc := range []struct {
			method string
			path   string
			rng    string
		}{
			{http.MethodHead, "/a", ""},
			{http.MethodGet, "/a", "bytes=0-10"},
			{http.MethodGet, "/not-modified", ""},
		} {
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
			req.Header.Set("Accept-Encoding", "gzip")
			if tc.rng != "" {
				req.Header.Set("Range", tc.rng)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got := rec.Header().Get("Content-Encoding"); got != "" {
				t.Errorf("%s %s (Range=%q): Content-Encoding = %q, want empty", tc.method, tc.path, tc.rng, got)
			}
		}
	})
}

func TestStaticCacheHeadersAndRobotsTxt(t *testing.T) {
	appDir := t.TempDir()
	assetsDir := filepath.Join(appDir, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		t.Fatalf("mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "index.html"), []byte("<!doctype html><html></html>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "favicon.ico"), []byte("ico"), 0o600); err != nil {
		t.Fatalf("write favicon.ico: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "index-abc123.js"), []byte(strings.Repeat("console.log(1);", 40)), 0o600); err != nil {
		t.Fatalf("write asset js: %v", err)
	}

	srv := NewServer(nil, nil, appDir)
	handler := srv.Routes()

	// Hashed asset under /app/assets/ gets immutable caching + gzip compression.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/app/assets/index-abc123.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /app/assets/index-abc123.js status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != staticImmutableCacheControl {
		t.Fatalf("asset Cache-Control = %q, want %q", got, staticImmutableCacheControl)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("asset Content-Encoding = %q, want gzip", got)
	}

	// Non-hashed static file under /app/ gets standard 1-day cache.
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/app/favicon.ico", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /app/favicon.ico status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != staticDefaultCacheControl {
		t.Fatalf("favicon Cache-Control = %q, want %q", got, staticDefaultCacheControl)
	}

	// Missing asset under /app/assets/ returns 404 without immutable Cache-Control.
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/app/assets/missing.js", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET missing asset status = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "" {
		t.Fatalf("404 Cache-Control = %q, want empty", got)
	}

	// SPA index.html gets Cache-Control: no-cache.
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/login", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != indexHTMLCacheControl {
		t.Fatalf("index.html Cache-Control = %q, want %q", got, indexHTMLCacheControl)
	}

	// /robots.txt returns valid plain text instead of SPA index.html.
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/robots.txt", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("robots.txt Content-Type = %q, want text/plain", ct)
	}
	if got := rec.Body.String(); got != robotsTxtBody {
		t.Fatalf("robots.txt body = %q, want %q", got, robotsTxtBody)
	}
}
