package main

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 30, G: 86, B: 160, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func (c *testClient) uploadLogo(fieldName, filename string, data []byte) (testResponse, string) {
	c.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile(fieldName, filename)
	if err != nil {
		c.t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		c.t.Fatalf("part.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		c.t.Fatalf("mw.Close: %v", err)
	}
	return c.do(http.MethodPost, "/api/upload_logo", &body, mw.FormDataContentType())
}

func TestLogoUploadServeCacheAndDelete(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	env.seedUser(User{Username: "matti", Name: "Matti", Level: "user"}, "user123")

	anon := env.newClient()
	regular := env.newClient()
	regular.login("matti", "user123")
	admin := env.newClient()
	admin.login("admin", "admin123")

	// Before any logo exists, GET /api/logo returns 404.
	resp, _ := anon.get("/api/logo")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("initial GET /api/logo status = %d, want 404", resp.StatusCode)
	}

	// Favicon falls back to static file if present, else 404.
	resp, _ = anon.get("/favicon.ico")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /favicon.ico without file status = %d, want 404", resp.StatusCode)
	}
	if err := os.WriteFile(filepath.Join(env.appDir, "favicon.ico"), []byte("static-ico"), 0o600); err != nil {
		t.Fatalf("write favicon.ico: %v", err)
	}
	resp, body := anon.get("/favicon.ico")
	if resp.StatusCode != http.StatusOK || body != "static-ico" {
		t.Fatalf("GET /favicon.ico fallback = (%d, %q), want (200, static-ico)", resp.StatusCode, body)
	}

	pngBytes := makeTestPNG(t, 32, 32)

	// Unauthenticated and non-admin users cannot upload or delete logo.
	resp, _ = anon.uploadLogo("logo", "club.png", pngBytes)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon upload status = %d, want 401", resp.StatusCode)
	}
	resp, _ = regular.uploadLogo("logo", "club.png", pngBytes)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("user upload status = %d, want 401", resp.StatusCode)
	}
	resp, _ = regular.postJSON("/api/delete_logo", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("user delete status = %d, want 401", resp.StatusCode)
	}

	// Admin uploads a valid PNG logo.
	resp, body = admin.uploadLogo("logo", "club.png", pngBytes)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin PNG upload status = %d: %s", resp.StatusCode, body)
	}
	var uploadResp struct {
		LogoVersion string `json:"logo_version"`
	}
	if err := json.Unmarshal([]byte(body), &uploadResp); err != nil {
		t.Fatalf("decode upload response: %v", err)
	}
	if uploadResp.LogoVersion == "" {
		t.Fatal("expected non-empty logo_version")
	}

	// Settings now report logo_version.
	resp, body = anon.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings status = %d", resp.StatusCode)
	}
	var st Settings
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if st.LogoVersion != uploadResp.LogoVersion {
		t.Fatalf("settings.logo_version = %q, want %q", st.LogoVersion, uploadResp.LogoVersion)
	}

	// GET /api/logo?v=<version> returns immutable cache headers and security headers.
	resp, body = anon.get("/api/logo?v=" + uploadResp.LogoVersion)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/logo?v= status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "image/png" {
		t.Fatalf("Content-Type = %q, want image/png", got)
	}
	if got := resp.Header.Get("Cache-Control"); !strings.Contains(got, "immutable") {
		t.Fatalf("Cache-Control = %q, want immutable", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("Content-Security-Policy"); !strings.Contains(got, "sandbox") {
		t.Fatalf("Content-Security-Policy = %q, want sandbox", got)
	}
	if !bytes.Equal([]byte(body), pngBytes) {
		t.Fatal("logo payload mismatch")
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag header")
	}

	// GET /api/logo without version uses must-revalidate and honors If-None-Match.
	resp, _ = anon.get("/api/logo")
	if got := resp.Header.Get("Cache-Control"); !strings.Contains(got, "must-revalidate") {
		t.Fatalf("unversioned Cache-Control = %q, want must-revalidate", got)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, env.ts.URL+"/api/logo", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("If-None-Match", etag)
	rawResp, err := anon.http.Do(req)
	if err != nil {
		t.Fatalf("If-None-Match request: %v", err)
	}
	_, _ = io.ReadAll(rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match status = %d, want 304", rawResp.StatusCode)
	}

	// /favicon.ico now serves the uploaded custom logo.
	resp, body = anon.get("/favicon.ico")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" || !bytes.Equal([]byte(body), pngBytes) {
		t.Fatalf("GET /favicon.ico with custom logo = (%d, %q)", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// Replace with a valid SVG logo (including internal #grad reference and safe inline style).
	svgData := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g1"><stop offset="0%" stop-color="#1e56a0"/></linearGradient>
  </defs>
  <style>.bg { fill: url(#g1); }</style>
  <rect class="bg" width="64" height="64" style="opacity: 1;" />
  <use href="#g1" />
</svg>`)
	resp, body = admin.uploadLogo("logo", "club.svg", svgData)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin SVG upload status = %d: %s", resp.StatusCode, body)
	}
	var svgUploadResp struct {
		LogoVersion string `json:"logo_version"`
	}
	if err := json.Unmarshal([]byte(body), &svgUploadResp); err != nil {
		t.Fatalf("decode svg upload response: %v", err)
	}
	if svgUploadResp.LogoVersion == "" || svgUploadResp.LogoVersion == uploadResp.LogoVersion {
		t.Fatalf("expected new logo_version after replacing logo, got %q", svgUploadResp.LogoVersion)
	}

	resp, body = anon.get("/api/logo?v=" + svgUploadResp.LogoVersion)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/svg+xml" || body != string(svgData) {
		t.Fatalf("GET SVG logo = (%d, %q)", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// Delete logo clears asset and settings.logo_version.
	resp, body = admin.postJSON("/api/delete_logo", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete_logo status = %d: %s", resp.StatusCode, body)
	}
	resp, _ = anon.get("/api/logo")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /api/logo after delete status = %d, want 404", resp.StatusCode)
	}
	resp, body = anon.postJSON("/api/settings", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings after delete status = %d", resp.StatusCode)
	}
	st = Settings{}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("decode settings after delete: %v", err)
	}
	if st.LogoVersion != "" {
		t.Fatalf("expected empty logo_version after delete, got %q", st.LogoVersion)
	}
}

func TestLogoUploadValidation(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	admin := env.newClient()
	admin.login("admin", "admin123")

	// Non-multipart request returns 400.
	resp, body := admin.postJSON("/api/upload_logo", map[string]any{})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "missing_parameter" {
		t.Fatalf("non-multipart = (%d, %q), want (400, missing_parameter)", resp.StatusCode, body)
	}

	// Wrong form field name returns 400 missing_parameter.
	resp, body = admin.uploadLogo("wrong_field", "club.png", makeTestPNG(t, 8, 8))
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "missing_parameter" {
		t.Fatalf("wrong field = (%d, %q), want (400, missing_parameter)", resp.StatusCode, body)
	}

	// Empty file returns 400 missing_parameter.
	resp, body = admin.uploadLogo("logo", "empty.png", nil)
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "missing_parameter" {
		t.Fatalf("empty file = (%d, %q), want (400, missing_parameter)", resp.StatusCode, body)
	}

	// Oversized file returns 413 logo_too_large.
	oversized := bytes.Repeat([]byte("a"), maxLogoBytes+1)
	resp, body = admin.uploadLogo("logo", "huge.svg", oversized)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || strings.TrimSpace(body) != "logo_too_large" {
		t.Fatalf("oversized file = (%d, %q), want (413, logo_too_large)", resp.StatusCode, body)
	}

	// Exceeding MaxBytesReader limit also returns 413 logo_too_large.
	wayTooLarge := bytes.Repeat([]byte("b"), maxLogoMultipartMem+1024)
	resp, body = admin.uploadLogo("logo", "massive.png", wayTooLarge)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || strings.TrimSpace(body) != "logo_too_large" {
		t.Fatalf("massive file = (%d, %q), want (413, logo_too_large)", resp.StatusCode, body)
	}

	// Invalid formats and unsafe SVGs must all be rejected with 400 invalid_logo_format.
	invalidPayloads := []struct {
		name string
		data []byte
	}{
		{"plain text", []byte("not an image")},
		{"corrupt png header", append(append([]byte{}, pngSignature...), []byte("garbage")...)},
		{"html document", []byte("<html><body>hello</body></html>")},
		{"malformed xml", []byte("<svg><rect></svg>")},
		{"svg with script tag", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)},
		{"svg with foreignObject", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>hi</div></foreignObject></svg>`)},
		{"svg with onload event", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><circle r="10"/></svg>`)},
		{"svg with javascript href", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><rect/></a></svg>`)},
		{"svg with external href", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><image href="https://evil.example/a.png"/></svg>`)},
		{"svg with doctype", []byte(`<!DOCTYPE svg [<!ENTITY xxe "bad">]><svg xmlns="http://www.w3.org/2000/svg"/>`)},
		{"svg with xml-stylesheet", []byte(`<?xml-stylesheet type="text/css" href="https://evil.example/x.css"?><svg xmlns="http://www.w3.org/2000/svg"/>`)},
		{"svg with unsafe inline style", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><rect style="background: url(https://evil.example/a.png)"/></svg>`)},
		{"svg with unsafe style tag", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><style>@import url('https://evil.example/x.css');</style></svg>`)},
	}

	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := admin.uploadLogo("logo", "bad.svg", tc.data)
			if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_logo_format" {
				t.Fatalf("%s: got (%d, %q), want (400, invalid_logo_format)", tc.name, resp.StatusCode, body)
			}
		})
	}
}
