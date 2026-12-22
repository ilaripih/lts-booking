package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func testEncryptionKey(t *testing.T) []byte {
	t.Helper()
	key, err := parseEncryptionKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("parseEncryptionKey: %v", err)
	}
	return key
}

func TestEncryptionKeyParsingAndAESGCM(t *testing.T) {
	if key, err := parseEncryptionKey("   "); err != nil || key != nil {
		t.Fatalf("empty key = (%v, %v), want (nil, nil)", key, err)
	}

	rawBytes := make([]byte, aes256KeyBytes)
	for i := range rawBytes {
		rawBytes[i] = byte(i + 1)
	}

	hexKey, err := parseEncryptionKey(hex.EncodeToString(rawBytes))
	if err != nil || !bytes.Equal(hexKey, rawBytes) {
		t.Fatalf("hex parseEncryptionKey = (%x, %v)", hexKey, err)
	}

	b64Key, err := parseEncryptionKey(base64.StdEncoding.EncodeToString(rawBytes))
	if err != nil || !bytes.Equal(b64Key, rawBytes) {
		t.Fatalf("base64 parseEncryptionKey = (%x, %v)", b64Key, err)
	}

	rawURLB64Key, err := parseEncryptionKey(base64.RawURLEncoding.EncodeToString(rawBytes))
	if err != nil || !bytes.Equal(rawURLB64Key, rawBytes) {
		t.Fatalf("raw url base64 parseEncryptionKey = (%x, %v)", rawURLB64Key, err)
	}

	for _, invalid := range []string{"short", "not-valid-base64!!!", hex.EncodeToString(rawBytes[:16])} {
		if _, err := parseEncryptionKey(invalid); err == nil {
			t.Fatalf("parseEncryptionKey(%q) unexpectedly succeeded", invalid)
		}
	}

	// Encrypt/decrypt roundtrip with unique nonces.
	enc1, err := encryptSecret(rawBytes, "super-secret-smtp-pass")
	if err != nil {
		t.Fatalf("encryptSecret: %v", err)
	}
	enc2, err := encryptSecret(rawBytes, "super-secret-smtp-pass")
	if err != nil {
		t.Fatalf("encryptSecret second call: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("expected unique ciphertexts per encryption due to random nonce")
	}
	if strings.Contains(enc1, "super-secret-smtp-pass") {
		t.Fatalf("ciphertext unexpectedly contains plaintext")
	}
	if !strings.HasPrefix(enc1, encryptedSecretPrefix) {
		t.Fatalf("ciphertext missing version prefix: %q", enc1)
	}

	dec, err := decryptSecret(rawBytes, enc1)
	if err != nil || dec != "super-secret-smtp-pass" {
		t.Fatalf("decryptSecret = (%q, %v)", dec, err)
	}

	// Missing key errors cleanly.
	if _, err := encryptSecret(nil, "secret"); !errors.Is(err, errEncryptionKeyNotConfigured) {
		t.Fatalf("encryptSecret(nil) err = %v, want errEncryptionKeyNotConfigured", err)
	}
	if _, err := decryptSecret(nil, enc1); !errors.Is(err, errEncryptionKeyNotConfigured) {
		t.Fatalf("decryptSecret(nil) err = %v, want errEncryptionKeyNotConfigured", err)
	}

	// Wrong key & tampered ciphertext fail authentication.
	wrongKey := make([]byte, aes256KeyBytes)
	wrongKey[0] = 0xff
	if _, err := decryptSecret(wrongKey, enc1); !errors.Is(err, errSMTPPasswordDecryptFailed) {
		t.Fatalf("decryptSecret(wrongKey) err = %v, want errSMTPPasswordDecryptFailed", err)
	}
	if _, err := decryptSecret(rawBytes, enc1[:len(enc1)-2]+"AA"); !errors.Is(err, errSMTPPasswordDecryptFailed) {
		t.Fatalf("decryptSecret(tampered) err = %v, want errSMTPPasswordDecryptFailed", err)
	}
	if _, err := decryptSecret(rawBytes, "plain-not-encrypted"); !errors.Is(err, errSMTPPasswordDecryptFailed) {
		t.Fatalf("decryptSecret(unprefixed) err = %v, want errSMTPPasswordDecryptFailed", err)
	}
}

func TestSMTPValidationHelpers(t *testing.T) {
	for _, valid := range []string{"", "smtp.example.com", "MAIL.Example.FI.", "127.0.0.1", "::1"} {
		if _, err := validateSMTPHost(valid); err != nil {
			t.Fatalf("validateSMTPHost(%q) failed: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"https://smtp.example.com",
		"smtp.example.com:587",
		"smtp.example.com/path",
		"bad host",
		"169.254.169.254",
		"fe80::1",
		"0.0.0.0",
		"::",
		"-bad.example.com",
	} {
		if _, err := validateSMTPHost(invalid); err == nil {
			t.Fatalf("validateSMTPHost(%q) unexpectedly succeeded", invalid)
		}
	}

	if port, err := validateSMTPPort(""); err != nil || port != "587" {
		t.Fatalf("validateSMTPPort empty = (%q, %v)", port, err)
	}
	for _, badPort := range []string{"0", "-1", "65536", "abc"} {
		if _, err := validateSMTPPort(badPort); err == nil {
			t.Fatalf("validateSMTPPort(%q) unexpectedly succeeded", badPort)
		}
	}

	if mode, err := validateSMTPTLSMode("", "465"); err != nil || mode != "tls" {
		t.Fatalf("validateSMTPTLSMode empty on 465 = (%q, %v)", mode, err)
	}
	if mode, err := validateSMTPTLSMode("", "587"); err != nil || mode != "starttls" {
		t.Fatalf("validateSMTPTLSMode empty on 587 = (%q, %v)", mode, err)
	}
	if _, err := validateSMTPTLSMode("ssl", "465"); err == nil {
		t.Fatalf("validateSMTPTLSMode(ssl) unexpectedly succeeded")
	}

	for _, validFrom := range []string{"noreply@example.com", "Club Booking <noreply@example.com>"} {
		if _, err := validateSMTPFrom(validFrom); err != nil {
			t.Fatalf("validateSMTPFrom(%q) failed: %v", validFrom, err)
		}
	}
	for _, badFrom := range []string{"", "not-an-email", "noreply@localhost", "a@example.com\r\nBcc: evil@example.com"} {
		if _, err := validateSMTPFrom(badFrom); err == nil {
			t.Fatalf("validateSMTPFrom(%q) unexpectedly succeeded", badFrom)
		}
	}
}

func TestSMTPSettingsOwnerAPIAndEncryption(t *testing.T) {
	env := newTestEnv(t)
	env.srv.encryptionKey = testEncryptionKey(t)

	env.seedUser(User{Username: "owner1", Name: "Owner", Email: "owner@example.com", Level: "owner"}, "owner1234567")
	env.seedUser(User{Username: "admin1", Name: "Admin", Email: "admin@example.com", Level: "admin"}, "admin1234567")
	env.seedUser(User{Username: "user1", Name: "User", Email: "user@example.com", Level: "user"}, "user12345678")

	anon := env.newClient()
	userClient := env.newClient()
	userClient.login("user1", "user12345678")
	adminClient := env.newClient()
	adminClient.login("admin1", "admin1234567")
	ownerClient := env.newClient()
	ownerClient.login("owner1", "owner1234567")

	// Non-owners are denied on all SMTP endpoints.
	for _, client := range []*testClient{anon, userClient, adminClient} {
		if resp, _ := client.get("/api/smtp_settings"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET /api/smtp_settings status = %d, want 401", resp.StatusCode)
		}
		if resp, _ := client.postJSON("/api/update_smtp_settings", map[string]any{"host": "smtp.example.com"}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /api/update_smtp_settings status = %d, want 401", resp.StatusCode)
		}
		if resp, _ := client.postJSON("/api/test_smtp_settings", map[string]any{}); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /api/test_smtp_settings status = %d, want 401", resp.StatusCode)
		}
	}

	// Owner initially sees empty config with encryption_key_configured=true.
	resp, body := ownerClient.get("/api/smtp_settings")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner GET /api/smtp_settings status = %d: %s", resp.StatusCode, body)
	}
	var initial SMTPSettingsResponse
	if err := json.Unmarshal([]byte(body), &initial); err != nil {
		t.Fatalf("unmarshal initial smtp settings: %v", err)
	}
	if initial.Host != "" || initial.HasPassword || !initial.EncryptionKeyConfigured {
		t.Fatalf("unexpected initial smtp settings: %+v", initial)
	}

	// Save SMTP config with a secret password.
	const secretPass = "my-secret-smtp-password-123"
	resp, body = ownerClient.postJSON("/api/update_smtp_settings", map[string]any{
		"host":     "smtp.example.com",
		"port":     "587",
		"tls_mode": "starttls",
		"from":     "Org Booking <noreply@example.com>",
		"username": "mailer@example.com",
		"password": secretPass,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update_smtp_settings status = %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(body, secretPass) {
		t.Fatalf("update response leaked plaintext password: %s", body)
	}
	var saved SMTPSettingsResponse
	if err := json.Unmarshal([]byte(body), &saved); err != nil {
		t.Fatalf("unmarshal saved smtp settings: %v", err)
	}
	if saved.Host != "smtp.example.com" || saved.Port != "587" || saved.TLSMode != "starttls" ||
		saved.From != "Org Booking <noreply@example.com>" || saved.Username != "mailer@example.com" || !saved.HasPassword {
		t.Fatalf("unexpected saved smtp settings: %+v", saved)
	}

	// Verify GET never returns the password and MongoDB stores only AES-GCM ciphertext.
	resp, getBody := ownerClient.get("/api/smtp_settings")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/smtp_settings status = %d: %s", resp.StatusCode, getBody)
	}
	if strings.Contains(getBody, secretPass) || strings.Contains(getBody, "enc:v1:") {
		t.Fatalf("GET /api/smtp_settings leaked password material: %s", getBody)
	}

	var storedDoc EmailSettings
	if err := env.db.Collection(emailSettingsCollectionName).FindOne(context.Background(), bson.M{"_id": smtpSettingsDocID}).Decode(&storedDoc); err != nil {
		t.Fatalf("find stored email_settings: %v", err)
	}
	if !strings.HasPrefix(storedDoc.EncryptedPassword, encryptedSecretPrefix) || strings.Contains(storedDoc.EncryptedPassword, secretPass) {
		t.Fatalf("stored password not properly encrypted: %q", storedDoc.EncryptedPassword)
	}
	decrypted, err := decryptSecret(env.srv.encryptionKey, storedDoc.EncryptedPassword)
	if err != nil || decrypted != secretPass {
		t.Fatalf("decrypt stored password = (%q, %v)", decrypted, err)
	}

	// Verify audit log never contains the password.
	var auditEntry AuditLogEntry
	if err := env.db.Collection(auditLogCollectionName).FindOne(context.Background(), bson.M{"asset_id": smtpSettingsDocID, "status": AuditStatusAllowed}).Decode(&auditEntry); err != nil {
		t.Fatalf("find audit entry for smtp update: %v", err)
	}
	if strings.Contains(auditEntry.Message, secretPass) {
		t.Fatalf("audit log leaked password: %q", auditEntry.Message)
	}

	// Updating other fields with empty password preserves the existing encrypted password.
	resp, body = ownerClient.postJSON("/api/update_smtp_settings", map[string]any{
		"host":     "smtp.example.com",
		"port":     465,
		"tls_mode": "tls",
		"from":     "noreply@example.com",
		"username": "mailer@example.com",
		"password": "",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update preserving password failed: %d %s", resp.StatusCode, body)
	}
	cfg, err := env.srv.loadSMTPConfig(context.Background())
	if err != nil || cfg.Password != secretPass || cfg.Port != "465" || cfg.TLSMode != "tls" {
		t.Fatalf("loadSMTPConfig after preserve = (%+v, %v)", cfg, err)
	}

	// Clearing password explicitly removes it.
	resp, body = ownerClient.postJSON("/api/update_smtp_settings", map[string]any{
		"host":           "smtp.example.com",
		"port":           "587",
		"tls_mode":       "starttls",
		"from":           "noreply@example.com",
		"username":       "mailer@example.com",
		"clear_password": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear_password update failed: %d %s", resp.StatusCode, body)
	}
	var cleared SMTPSettingsResponse
	if err := json.Unmarshal([]byte(body), &cleared); err != nil {
		t.Fatalf("unmarshal cleared: %v", err)
	}
	if cleared.HasPassword {
		t.Fatalf("expected has_password=false after clear_password")
	}

	// Saving a password when encryption key is unset returns 503.
	env.srv.encryptionKey = nil
	resp, body = ownerClient.postJSON("/api/update_smtp_settings", map[string]any{
		"host":     "smtp.example.com",
		"port":     "587",
		"tls_mode": "starttls",
		"from":     "noreply@example.com",
		"username": "mailer@example.com",
		"password": "new-password",
	})
	if resp.StatusCode != http.StatusServiceUnavailable || strings.TrimSpace(body) != "encryption_key_not_configured" {
		t.Fatalf("expected 503 encryption_key_not_configured, got %d %q", resp.StatusCode, body)
	}

	// Clearing host disables SMTP.
	resp, body = ownerClient.postJSON("/api/update_smtp_settings", map[string]any{"host": ""})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable SMTP failed: %d %s", resp.StatusCode, body)
	}
	cfg, err = env.srv.loadSMTPConfig(context.Background())
	if err != nil || cfg.Host != "" {
		t.Fatalf("expected empty SMTPConfig after disable, got (%+v, %v)", cfg, err)
	}
}

func TestDynamicDBBackedSMTPAndTestEndpoint(t *testing.T) {
	env := newTestEnv(t)
	env.srv.encryptionKey = testEncryptionKey(t)
	env.srv.mailer = nil // Use real DB-backed sendEmail path!

	var stdoutBuf bytes.Buffer
	env.srv.stdoutOut = &stdoutBuf

	env.seedSettings(Settings{OpenRegistration: true, SystemName: "Org One"})
	env.seedUser(User{Username: "owner1", Name: "Owner", Email: "owner@example.com", Level: "owner"}, "owner1234567")

	ownerClient := env.newClient()
	ownerClient.login("owner1", "owner1234567")

	// Before SMTP is configured, test endpoint returns 400 smtp_not_configured.
	resp, body := ownerClient.postJSON("/api/test_smtp_settings", map[string]any{})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "smtp_not_configured" {
		t.Fatalf("expected 400 smtp_not_configured, got %d %q", resp.StatusCode, body)
	}

	// And signup falls back to StdoutEmailSender with org DB name.
	anon := env.newClient()
	resp, body = anon.postJSON("/api/signup", map[string]any{
		"username": "stdoutuser",
		"email":    "stdout@example.com",
		"language": "en",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup with stdout fallback failed: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(stdoutBuf.String(), env.db.Name()) || !strings.Contains(stdoutBuf.String(), "stdout@example.com") {
		t.Fatalf("expected stdout fallback email with db name %q:\n%s", env.db.Name(), stdoutBuf.String())
	}

	// Now configure a real local STARTTLS mock SMTP server in the DB.
	cert, pool := generateSelfSignedCert(t)
	mockSMTP := startMockSMTPServer(t, false, true, true, cert)
	host, port, _ := net.SplitHostPort(mockSMTP.addr)

	env.srv.smtpSenderFactory = func(cfg SMTPConfig) EmailSender {
		sender := NewSMTPEmailSender(cfg)
		sender.tlsConfig = &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}
		return sender
	}

	resp, body = ownerClient.postJSON("/api/update_smtp_settings", map[string]any{
		"host":     host,
		"port":     port,
		"tls_mode": "starttls",
		"from":     "Org One <noreply@org-one.example.com>",
		"username": "org1-smtp",
		"password": "org1-password",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save SMTP config failed: %d %s", resp.StatusCode, body)
	}

	// Test email endpoint sends via mockSMTP using decrypted credentials.
	resp, body = ownerClient.postJSON("/api/test_smtp_settings", map[string]any{"language": "en"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("test_smtp_settings failed: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "owner@example.com") {
		t.Fatalf("expected sent_to owner@example.com in response: %s", body)
	}

	mockSMTP.mu.Lock()
	if !mockSMTP.usedStartTLS || !mockSMTP.authed || mockSMTP.mailFrom != "<noreply@org-one.example.com>" || mockSMTP.rcptTo != "<owner@example.com>" {
		t.Fatalf("unexpected mockSMTP state: starttls=%v authed=%v from=%q to=%q",
			mockSMTP.usedStartTLS, mockSMTP.authed, mockSMTP.mailFrom, mockSMTP.rcptTo)
	}
	mockSMTP.mu.Unlock()

	// Rate limit kicks in after smtpTestLimit attempts.
	for range smtpTestLimit - 1 {
		r, b := ownerClient.postJSON("/api/test_smtp_settings", map[string]any{"language": "fi"})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected test email to succeed within rate limit, got %d %s", r.StatusCode, b)
		}
	}
	resp, body = ownerClient.postJSON("/api/test_smtp_settings", map[string]any{})
	if resp.StatusCode != http.StatusTooManyRequests || strings.TrimSpace(body) != "rate_limited" {
		t.Fatalf("expected 429 rate_limited, got %d %q", resp.StatusCode, body)
	}
}
