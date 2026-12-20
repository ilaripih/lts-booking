package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	envTenantsFile = "LTS_BOOKING_TENANTS_FILE"
	envTenantsJSON = "LTS_BOOKING_TENANTS"
	maxMongoDBName = 63
)

var reservedMongoDBNames = map[string]bool{
	"admin":  true,
	"local":  true,
	"config": true,
}

// TenantConfig defines a single organization's domain mapping and MongoDB database.
type TenantConfig struct {
	Domains  []string `json:"domains"`
	Database string   `json:"database"`
	BaseURL  string   `json:"base_url,omitempty"`
}

// Tenant binds a validated TenantConfig to its isolated Server instance and HTTP handler.
type Tenant struct {
	Config  TenantConfig
	Server  *Server
	Handler http.Handler
}

// TenantRouter dispatches incoming HTTP requests to the matching tenant based on the Host header.
type TenantRouter struct {
	byDomain map[string]*Tenant
	tenants  []*Tenant
}

func loadTenantConfigsFromEnv() ([]TenantConfig, bool, error) {
	filePath := strings.TrimSpace(os.Getenv(envTenantsFile))
	inlineJSON := strings.TrimSpace(os.Getenv(envTenantsJSON))

	if filePath != "" && inlineJSON != "" {
		return nil, false, fmt.Errorf("both %s and %s are set; configure only one", envTenantsFile, envTenantsJSON)
	}

	if filePath != "" {
		cleanPath := filepath.Clean(filePath)
		// #nosec G304,G703 -- cleanPath comes from operator-configured environment variable LTS_BOOKING_TENANTS_FILE at startup.
		raw, err := os.ReadFile(cleanPath)
		if err != nil {
			return nil, false, fmt.Errorf("read %s (%s): %w", envTenantsFile, filePath, err)
		}
		configs, err := parseTenantConfigs(raw)
		if err != nil {
			return nil, false, fmt.Errorf("parse %s (%s): %w", envTenantsFile, filePath, err)
		}
		return configs, true, nil
	}

	if inlineJSON != "" {
		configs, err := parseTenantConfigs([]byte(inlineJSON))
		if err != nil {
			return nil, false, fmt.Errorf("parse %s: %w", envTenantsJSON, err)
		}
		return configs, true, nil
	}

	return nil, false, nil
}

func parseTenantConfigs(raw []byte) ([]TenantConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var configs []TenantConfig
	if err := dec.Decode(&configs); err != nil {
		return nil, fmt.Errorf("invalid tenant JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing data after tenant JSON array")
	}
	if len(configs) == 0 {
		return nil, errors.New("tenant configuration must define at least one organization")
	}

	seenDomains := make(map[string]struct{})
	seenDatabases := make(map[string]struct{})
	normalized := make([]TenantConfig, 0, len(configs))

	for i, cfg := range configs {
		dbName, err := validateMongoDBName(cfg.Database)
		if err != nil {
			return nil, fmt.Errorf("tenant[%d]: %w", i, err)
		}
		if _, dup := seenDatabases[dbName]; dup {
			return nil, fmt.Errorf("tenant[%d]: duplicate database %q", i, dbName)
		}
		seenDatabases[dbName] = struct{}{}

		if len(cfg.Domains) == 0 {
			return nil, fmt.Errorf("tenant[%d] (%s): must specify at least one domain", i, dbName)
		}
		domains := make([]string, 0, len(cfg.Domains))
		for _, rawDomain := range cfg.Domains {
			domain, err := normalizeTenantDomain(rawDomain)
			if err != nil {
				return nil, fmt.Errorf("tenant[%d] (%s): %w", i, dbName, err)
			}
			if _, dup := seenDomains[domain]; dup {
				return nil, fmt.Errorf("tenant[%d] (%s): duplicate domain %q", i, dbName, domain)
			}
			seenDomains[domain] = struct{}{}
			domains = append(domains, domain)
		}

		baseURL, err := validateTenantBaseURL(cfg.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("tenant[%d] (%s): %w", i, dbName, err)
		}

		normalized = append(normalized, TenantConfig{
			Domains:  domains,
			Database: dbName,
			BaseURL:  baseURL,
		})
	}

	return normalized, nil
}

func validateMongoDBName(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("invalid database name %q", raw)
	}
	if len(raw) > maxMongoDBName {
		return "", fmt.Errorf("database name %q exceeds %d bytes", raw, maxMongoDBName)
	}
	if strings.ContainsAny(raw, "/\\. \"$*<>:|?\x00\r\n\t") {
		return "", fmt.Errorf("database name %q contains disallowed characters", raw)
	}
	if reservedMongoDBNames[strings.ToLower(raw)] {
		return "", fmt.Errorf("database name %q is reserved", raw)
	}
	return raw, nil
}

func isDNSLabelChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'
}

func normalizeTenantDomain(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimSuffix(trimmed, ".")
	lower := strings.ToLower(trimmed)
	if lower == "" {
		return "", errors.New("domain cannot be empty")
	}
	if strings.Contains(lower, "://") || strings.ContainsAny(lower, " \t\r\n/\\*?@#") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}

	// Allow bare IP literals (IPv4 or IPv6) as well as standard hostnames.
	if addr, err := netip.ParseAddr(strings.Trim(lower, "[]")); err == nil {
		return addr.String(), nil
	}

	if strings.Contains(lower, ":") {
		return "", fmt.Errorf("domain %q must not include a port", raw)
	}
	if len(lower) > 253 {
		return "", fmt.Errorf("domain %q is too long", raw)
	}
	for label := range strings.SplitSeq(lower, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid domain %q", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q", raw)
		}
		for i := range len(label) {
			if !isDNSLabelChar(label[i]) {
				return "", fmt.Errorf("invalid domain %q", raw)
			}
		}
	}
	return lower, nil
}

func validateTenantBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid base_url %q: %w", raw, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("base_url %q must use http or https scheme", raw)
	}
	if parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("invalid base_url %q", raw)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("base_url %q must not include a path", raw)
	}
	return scheme + "://" + strings.ToLower(parsed.Host), nil
}

func normalizeRequestHost(rawHost string) (string, bool) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/\\") {
		return "", false
	}

	host := trimmed
	if strings.HasPrefix(host, "[") {
		if strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		} else {
			h, _, err := net.SplitHostPort(host)
			if err != nil {
				return "", false
			}
			host = h
		}
	} else if strings.Contains(host, ":") {
		h, _, err := net.SplitHostPort(host)
		if err != nil {
			return "", false
		}
		host = h
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), true
	}
	return host, true
}

func NewTenantRouter(tenants []*Tenant) (*TenantRouter, error) {
	if len(tenants) == 0 {
		return nil, errors.New("at least one tenant is required")
	}

	byDomain := make(map[string]*Tenant)
	for _, t := range tenants {
		if t == nil || t.Handler == nil {
			return nil, errors.New("tenant handler is required")
		}
		for _, rawDomain := range t.Config.Domains {
			domain, err := normalizeTenantDomain(rawDomain)
			if err != nil {
				return nil, err
			}
			if _, exists := byDomain[domain]; exists {
				return nil, fmt.Errorf("duplicate tenant domain %q", domain)
			}
			byDomain[domain] = t
		}
	}

	copied := make([]*Tenant, len(tenants))
	copy(copied, tenants)
	return &TenantRouter{
		byDomain: byDomain,
		tenants:  copied,
	}, nil
}

func (tr *TenantRouter) AllDomains() []string {
	domains := make([]string, 0, len(tr.byDomain))
	for _, t := range tr.tenants {
		domains = append(domains, t.Config.Domains...)
	}
	return domains
}

func (tr *TenantRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, ok := normalizeRequestHost(r.Host)
	if !ok {
		slog.Warn("rejecting request with invalid host header", "host", sanitizeLogValue(r.Host), "path", sanitizeLogValue(r.URL.Path))
		http.Error(w, "unknown_organization", http.StatusNotFound)
		return
	}
	tenant, exists := tr.byDomain[host]
	if !exists {
		slog.Warn("request for unknown tenant host", "host", sanitizeLogValue(host), "path", sanitizeLogValue(r.URL.Path))
		http.Error(w, "unknown_organization", http.StatusNotFound)
		return
	}
	tenant.Handler.ServeHTTP(w, r)
}
