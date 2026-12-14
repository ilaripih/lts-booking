package main

import (
	"compress/gzip"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

const (
	staticImmutableCacheControl = "public, max-age=31536000, immutable"
	staticDefaultCacheControl   = "public, max-age=86400"
	indexHTMLCacheControl       = "no-cache"
	robotsTxtBody               = "User-agent: *\nDisallow: /api/\n"
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		gz, err := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		if err != nil {
			// DefaultCompression is always a valid level.
			panic(err)
		}
		return gz
	},
}

// acceptsGzip reports whether the HTTP Accept-Encoding header permits gzip
// (i.e. contains a "gzip" coding with a non-zero quality value).
func acceptsGzip(header string) bool {
	for part := range strings.SplitSeq(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		coding, params, hasParams := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		if !hasParams {
			return true
		}
		q := 1.0
		for param := range strings.SplitSeq(params, ";") {
			k, v, ok := strings.Cut(param, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err == nil {
					q = parsed
				}
			}
		}
		if q > 0 {
			return true
		}
	}
	return false
}

// isCompressibleContentType reports whether the given Content-Type benefits
// from gzip compression (text, JS, JSON, XML, SVG) and skips already-compressed
// binary formats such as woff2, png, and ico.
func isCompressibleContentType(contentType string) bool {
	if contentType == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/javascript",
		"application/json",
		"application/xml",
		"application/xhtml+xml",
		"application/manifest+json",
		"image/svg+xml":
		return true
	default:
		return false
	}
}

func addVaryHeader(h http.Header, token string) {
	for existing := range strings.SplitSeq(h.Get("Vary"), ",") {
		if strings.EqualFold(strings.TrimSpace(existing), token) {
			return
		}
	}
	h.Add("Vary", token)
}

type gzipResponseWriter struct {
	http.ResponseWriter
	allowGzip     bool
	decided       bool
	compress      bool
	headerWritten bool
	statusCode    int
	gz            *gzip.Writer
}

func (w *gzipResponseWriter) decide(statusCode int, sniff []byte) {
	if w.decided {
		return
	}
	w.decided = true
	w.statusCode = statusCode

	h := w.Header()
	if statusCode < 200 || statusCode == http.StatusNoContent || statusCode == http.StatusPartialContent || statusCode == http.StatusNotModified {
		return
	}
	if h.Get("Content-Encoding") != "" {
		return
	}

	ct := h.Get("Content-Type")
	if ct == "" && len(sniff) > 0 {
		ct = http.DetectContentType(sniff)
		h.Set("Content-Type", ct)
	}
	if !isCompressibleContentType(ct) {
		return
	}

	addVaryHeader(h, "Accept-Encoding")
	if !w.allowGzip {
		return
	}

	h.Del("Content-Length")
	h.Del("Accept-Ranges")
	h.Set("Content-Encoding", "gzip")
	if etag := h.Get("ETag"); etag != "" && !strings.HasPrefix(etag, "W/") {
		h.Set("ETag", "W/"+etag)
	}

	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(w.ResponseWriter)
	w.gz = gz
	w.compress = true
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.headerWritten {
		return
	}
	w.decide(code, nil)
	w.headerWritten = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *gzipResponseWriter) Write(p []byte) (int, error) {
	if !w.decided {
		w.decide(http.StatusOK, p)
	}
	if !w.headerWritten {
		w.headerWritten = true
		w.ResponseWriter.WriteHeader(w.statusCode)
	}
	if w.compress && w.gz != nil {
		return w.gz.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *gzipResponseWriter) Flush() {
	if w.compress && w.gz != nil {
		_ = w.gz.Flush()
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) close() {
	if w.gz != nil {
		if err := w.gz.Close(); err != nil {
			slog.Warn("failed to close gzip writer", "err", err)
		}
		w.gz.Reset(io.Discard)
		gzipWriterPool.Put(w.gz)
		w.gz = nil
	}
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allow := r.Method != http.MethodHead &&
			r.Header.Get("Range") == "" &&
			acceptsGzip(r.Header.Get("Accept-Encoding"))

		gw := &gzipResponseWriter{
			ResponseWriter: w,
			allowGzip:      allow,
			statusCode:     http.StatusOK,
		}
		defer gw.close()

		next.ServeHTTP(gw, r)
	})
}

type cacheControlResponseWriter struct {
	http.ResponseWriter
	cacheControl  string
	headerWritten bool
}

func (w *cacheControlResponseWriter) WriteHeader(code int) {
	if !w.headerWritten {
		w.headerWritten = true
		if (code == http.StatusOK || code == http.StatusNotModified) && w.Header().Get("Cache-Control") == "" {
			w.Header().Set("Cache-Control", w.cacheControl)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *cacheControlResponseWriter) Write(p []byte) (int, error) {
	if !w.headerWritten {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *cacheControlResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func staticCacheMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cc := staticDefaultCacheControl
		if strings.HasPrefix(r.URL.Path, "/app/assets/") {
			cc = staticImmutableCacheControl
		}
		cw := &cacheControlResponseWriter{
			ResponseWriter: w,
			cacheControl:   cc,
		}
		next.ServeHTTP(cw, r)
	})
}
