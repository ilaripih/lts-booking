package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func (e *testEnv) listAuditLogs(t *testing.T, filter bson.M) []AuditLogEntry {
	t.Helper()
	if filter == nil {
		filter = bson.M{}
	}
	cur, err := e.db.Collection(auditLogCollectionName).Find(
		context.Background(),
		filter,
		options.Find().SetSort(bson.D{{Key: "timestamp", Value: 1}, {Key: "_id", Value: 1}}),
	)
	if err != nil {
		t.Fatalf("find audit_log: %v", err)
	}
	defer func() { _ = cur.Close(context.Background()) }()

	var entries []AuditLogEntry
	if err := cur.All(context.Background(), &entries); err != nil {
		t.Fatalf("decode audit_log: %v", err)
	}
	return entries
}

func (e *testEnv) seedAuditLog(entry AuditLogEntry) AuditLogEntry {
	e.t.Helper()
	if entry.ID.IsZero() {
		entry.ID = bson.NewObjectID()
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC().Truncate(time.Millisecond)
	}
	if _, err := e.db.Collection(auditLogCollectionName).InsertOne(context.Background(), &entry); err != nil {
		e.t.Fatalf("seedAuditLog: %v", err)
	}
	return entry
}

func TestAuditLogTTLIndexAndIndexes(t *testing.T) {
	env := newTestEnv(t)

	cur, err := env.db.Collection(auditLogCollectionName).Indexes().List(context.Background())
	if err != nil {
		t.Fatalf("list audit_log indexes: %v", err)
	}
	defer func() { _ = cur.Close(context.Background()) }()

	var indexes []bson.M
	if err := cur.All(context.Background(), &indexes); err != nil {
		t.Fatalf("decode indexes: %v", err)
	}

	foundTTL := false
	for _, idx := range indexes {
		if ttlVal, ok := idx["expireAfterSeconds"]; ok {
			switch v := ttlVal.(type) {
			case int32:
				if int(v) == auditLogRetentionSecs {
					foundTTL = true
				}
			case int64:
				if int(v) == auditLogRetentionSecs {
					foundTTL = true
				}
			}
		}
	}
	if !foundTTL {
		t.Fatalf("expected 365-day TTL index (%d seconds) on audit_log, got indexes: %+v", auditLogRetentionSecs, indexes)
	}
}

func TestClientIPExtraction(t *testing.T) {
	// Without trusted proxies, forwarded headers are ignored to prevent IP spoofing.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/login", nil)
	req.RemoteAddr = "198.51.100.10:54321"
	req.Header.Set("X-Real-IP", "203.0.113.5")
	req.Header.Set("X-Forwarded-For", "192.0.2.42")
	if got := extractClientIP(req, nil); got != "198.51.100.10" {
		t.Fatalf("extractClientIP(no trusted proxies) = %q, want 198.51.100.10", got)
	}

	trusted := defaultTrustedProxies()

	// Untrusted direct remote IP still ignores forged headers even when trusted proxies are configured.
	if got := extractClientIP(req, trusted); got != "198.51.100.10" {
		t.Fatalf("extractClientIP(untrusted remote) = %q, want 198.51.100.10", got)
	}

	// Trusted proxy (e.g. Nginx via Docker bridge): X-Real-IP is honored when XFF is absent.
	proxyReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/login", nil)
	proxyReq.RemoteAddr = "172.18.0.1:43210"
	proxyReq.Header.Set("X-Real-IP", "203.0.113.5")
	if got := extractClientIP(proxyReq, trusted); got != "203.0.113.5" {
		t.Fatalf("extractClientIP(trusted proxy X-Real-IP) = %q, want 203.0.113.5", got)
	}

	// Spoofed leftmost X-Forwarded-For entry is ignored; rightmost untrusted hop is chosen.
	proxyReq.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.7")
	if got := extractClientIP(proxyReq, trusted); got != "198.51.100.7" {
		t.Fatalf("extractClientIP(spoofed XFF) = %q, want 198.51.100.7", got)
	}

	// Multi-hop trusted proxy chain skips internal proxy hops from right to left.
	proxyReq.Header.Set("X-Forwarded-For", "192.0.2.42, 10.0.0.1")
	if got := extractClientIP(proxyReq, trusted); got != "192.0.2.42" {
		t.Fatalf("extractClientIP(multi-hop XFF) = %q, want 192.0.2.42", got)
	}

	// All-private XFF chain (e.g. local LAN dev) falls back to leftmost valid IP.
	proxyReq.Header.Set("X-Forwarded-For", "192.168.1.50, 10.0.0.1")
	if got := extractClientIP(proxyReq, trusted); got != "192.168.1.50" {
		t.Fatalf("extractClientIP(all-private XFF) = %q, want 192.168.1.50", got)
	}

	// IPv4-mapped IPv6 proxy remote address still matches IPv4 trusted CIDR.
	mappedReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/login", nil)
	mappedReq.RemoteAddr = "[::ffff:127.0.0.1]:54321"
	mappedReq.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := extractClientIP(mappedReq, trusted); got != "203.0.113.9" {
		t.Fatalf("extractClientIP(ipv4-mapped proxy) = %q, want 203.0.113.9", got)
	}

	// Invalid forwarded headers fall back to RemoteAddr.
	proxyReq.Header.Set("X-Forwarded-For", "not-an-ip")
	proxyReq.Header.Set("X-Real-IP", "also-invalid")
	proxyReq.RemoteAddr = "2001:db8::1"
	if got := extractClientIP(proxyReq, trusted); got != "2001:db8::1" {
		t.Fatalf("extractClientIP(fallback) = %q, want 2001:db8::1", got)
	}

	if got := extractClientIP(nil, trusted); got != "" {
		t.Fatalf("extractClientIP(nil) = %q, want empty", got)
	}

	// Verify parseTrustedProxies handles empty, none, IPs, CIDRs, and invalid entries.
	if p, err := parseTrustedProxies(""); err != nil || len(p) != 0 {
		t.Fatalf("parseTrustedProxies(empty) = (%v, %v)", p, err)
	}
	if p, err := parseTrustedProxies("none"); err != nil || len(p) != 0 {
		t.Fatalf("parseTrustedProxies(none) = (%v, %v)", p, err)
	}
	if p, err := parseTrustedProxies("127.0.0.1, 172.16.0.0/12, ::1"); err != nil || len(p) != 3 {
		t.Fatalf("parseTrustedProxies(valid) = (%v, %v)", p, err)
	}
	if _, err := parseTrustedProxies("not-a-cidr"); err == nil {
		t.Fatal("expected error for invalid trusted proxy entry")
	}
	if _, err := parseTrustedProxies("10.0.0.0/99"); err == nil {
		t.Fatal("expected error for invalid trusted proxy CIDR")
	}
}

func TestAuditLogAuthAndUserLifecycle(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now().UTC()
	env.srv.now = func() time.Time { return now }
	env.seedSettings(Settings{OpenRegistration: true, SystemName: "LTS"})
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@example.fi", Level: "admin"}, "adminpass1234")
	env.seedUser(User{Username: "disableduser", Name: "Locked", Email: "locked@example.fi", Disabled: true}, "userpass12345")

	// Self-signup -> activation -> login -> password change -> update data -> logout -> forgot password -> reset password
	anon := env.newClient()
	resp, body := anon.postJSON("/api/signup", map[string]any{
		"username": "alice",
		"email":    "alice@example.fi",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("signup status = %d: %s", resp.StatusCode, body)
	}

	// Duplicate signup denied
	resp, _ = anon.postJSON("/api/signup", map[string]any{
		"username": "alice",
		"email":    "alice@example.fi",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate signup status = %d, want 400", resp.StatusCode)
	}

	// Login before activation -> denied
	resp, _ = anon.postJSON("/api/login", map[string]any{
		"username": "alice",
		"password": "alicepassword1",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pending login status = %d, want 401", resp.StatusCode)
	}

	// Activate with bad token -> denied
	resp, _ = anon.postJSON("/api/activate", map[string]any{
		"token":    "bad-token",
		"password": "alicepassword1",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad token activate status = %d, want 400", resp.StatusCode)
	}

	// Activate with valid token -> allowed
	actToken := extractTokenFromEmail(t, env.mailer.last(t))
	resp, body = anon.postJSON("/api/activate", map[string]any{
		"token":    actToken,
		"password": "alicepassword1",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("activate status = %d: %s", resp.StatusCode, body)
	}

	// Login wrong password -> denied
	resp, _ = anon.postJSON("/api/login", map[string]any{
		"username": "alice",
		"password": "wrongpassword1",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password login status = %d, want 401", resp.StatusCode)
	}

	// Login disabled user -> denied
	resp, _ = anon.postJSON("/api/login", map[string]any{
		"username": "disableduser",
		"password": "userpass12345",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled login status = %d, want 401", resp.StatusCode)
	}

	// Login success -> allowed
	alice := env.newClient()
	alice.login("alice", "alicepassword1")

	// Update user data -> allowed
	resp, body = alice.postJSON("/api/update_user_data", map[string]any{
		"name":           "Alice Example",
		"email":          "alice@example.fi",
		"street_address": "Street 1",
		"postal_code":    "00100",
		"phone_number":   "0401234567",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update_user_data status = %d: %s", resp.StatusCode, body)
	}

	// Attempt to update another user -> denied
	resp, _ = alice.postJSON("/api/update_user_data", map[string]any{
		"username":       "admin",
		"name":           "Hacked",
		"email":          "admin@example.fi",
		"street_address": "Street 1",
		"postal_code":    "00100",
		"phone_number":   "0401234567",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthorized update_user_data status = %d, want 403", resp.StatusCode)
	}

	// Attempt admin endpoint as regular user -> denied
	resp, _ = alice.postJSON("/api/delete_user", map[string]any{"username": "disableduser"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("regular user delete_user status = %d, want 401", resp.StatusCode)
	}

	// Change password wrong current -> denied, right current -> allowed
	resp, _ = alice.postJSON("/api/update_user_password", map[string]any{
		"current_password": "wrongpassword1",
		"new_password":     "alicepassword2",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong current password status = %d, want 401", resp.StatusCode)
	}
	resp, body = alice.postJSON("/api/update_user_password", map[string]any{
		"current_password": "alicepassword1",
		"new_password":     "alicepassword2",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change password status = %d: %s", resp.StatusCode, body)
	}

	// Logout -> allowed
	resp, _ = alice.postJSON("/api/logout", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", resp.StatusCode)
	}

	// Forgot password: unknown email (denied), disabled email (denied), valid email (allowed)
	resp, _ = anon.postJSON("/api/forgot_password", map[string]any{"email": "nobody@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password unknown status = %d", resp.StatusCode)
	}
	resp, _ = anon.postJSON("/api/forgot_password", map[string]any{"email": "locked@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password disabled status = %d", resp.StatusCode)
	}
	resp, _ = anon.postJSON("/api/forgot_password", map[string]any{"email": "alice@example.fi"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot_password valid status = %d", resp.StatusCode)
	}

	// Reset password: bad token (denied), valid token (allowed)
	resp, _ = anon.postJSON("/api/reset_password", map[string]any{
		"token":    "invalid-reset-token",
		"password": "alicepassword3",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("reset_password bad token status = %d", resp.StatusCode)
	}
	resetToken := extractTokenFromEmail(t, env.mailer.last(t))
	resp, body = anon.postJSON("/api/reset_password", map[string]any{
		"token":    resetToken,
		"password": "alicepassword3",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset_password status = %d: %s", resp.StatusCode, body)
	}

	// Admin provisioning, resend activation, disable, enable, delete
	admin := env.newClient()
	admin.login("admin", "adminpass1234")

	resp, body = admin.postJSON("/api/signup", map[string]any{
		"username": "bobuser",
		"email":    "bob@example.fi",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin signup status = %d: %s", resp.StatusCode, body)
	}
	now = now.Add(defaultEmailCooldown + time.Second)
	resp, body = admin.postJSON("/api/resend_activation", map[string]any{"username": "bobuser"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resend_activation status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/update_user_disabled", map[string]any{"username": "alice", "disabled": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable user status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/update_user_disabled", map[string]any{"username": "alice", "disabled": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable user status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/delete_user", map[string]any{"username": "bobuser"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete_user status = %d: %s", resp.StatusCode, body)
	}

	logs := env.listAuditLogs(t, nil)
	hasEvent := func(userID string, cat AuditCategory, act AuditAction, status AuditStatus, assetSubstr, msgSubstr string) bool {
		for _, entry := range logs {
			if entry.UserID == userID &&
				entry.Category == cat &&
				entry.Action == act &&
				entry.Status == status &&
				(assetSubstr == "" || strings.Contains(entry.AssetID, assetSubstr)) &&
				(msgSubstr == "" || strings.Contains(entry.Message, msgSubstr)) {
				if entry.IPAddress == "" || entry.Timestamp.IsZero() {
					t.Errorf("audit log entry missing IP or timestamp: %+v", entry)
				}
				return true
			}
		}
		return false
	}

	checks := []struct {
		name   string
		userID string
		cat    AuditCategory
		act    AuditAction
		status AuditStatus
		asset  string
		msg    string
	}{
		{"self signup", "alice", AuditCategoryUser, AuditActionCreate, AuditStatusAllowed, "alice", "registered"},
		{"duplicate signup", "alice", AuditCategoryUser, AuditActionCreate, AuditStatusDenied, "alice", "already exists"},
		{"pending login denied", "alice", AuditCategoryUser, AuditActionLogin, AuditStatusDenied, "alice", "not activated"},
		{"activation allowed", "alice", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "alice", "Activated"},
		{"wrong password login", "alice", AuditCategoryUser, AuditActionLogin, AuditStatusDenied, "alice", "invalid credentials"},
		{"disabled login denied", "disableduser", AuditCategoryUser, AuditActionLogin, AuditStatusDenied, "disableduser", "disabled"},
		{"login allowed", "alice", AuditCategoryUser, AuditActionLogin, AuditStatusAllowed, "alice", "logged in"},
		{"update self allowed", "alice", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "alice", "Updated user details"},
		{"update other denied", "alice", AuditCategoryUser, AuditActionUpdate, AuditStatusDenied, "admin", "insufficient permissions"},
		{"unauthorized delete_user", "alice", AuditCategoryUser, AuditActionDelete, AuditStatusDenied, "/api/delete_user", "Unauthorized"},
		{"password change denied", "alice", AuditCategoryUser, AuditActionUpdate, AuditStatusDenied, "alice", "invalid current password"},
		{"password change allowed", "alice", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "alice", "Changed password"},
		{"logout allowed", "alice", AuditCategoryUser, AuditActionLogout, AuditStatusAllowed, "alice", "logged out"},
		{"forgot unknown denied", "", AuditCategoryUser, AuditActionUpdate, AuditStatusDenied, "nobody@example.fi", "unknown email"},
		{"forgot disabled denied", "disableduser", AuditCategoryUser, AuditActionUpdate, AuditStatusDenied, "disableduser", "disabled"},
		{"forgot valid allowed", "alice", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "alice", "password reset email"},
		{"reset password allowed", "alice", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "alice", "Reset password"},
		{"admin provision user", "admin", AuditCategoryUser, AuditActionCreate, AuditStatusAllowed, "bobuser", "Provisioned user"},
		{"resend activation", "admin", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "bobuser", "Resent activation"},
		{"disable user", "admin", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "alice", "Disabled user"},
		{"enable user", "admin", AuditCategoryUser, AuditActionUpdate, AuditStatusAllowed, "alice", "Enabled user"},
		{"delete user", "admin", AuditCategoryUser, AuditActionDelete, AuditStatusAllowed, "bobuser", "Deleted user"},
	}
	for _, tc := range checks {
		if !hasEvent(tc.userID, tc.cat, tc.act, tc.status, tc.asset, tc.msg) {
			t.Errorf("missing expected audit event %q (user=%q cat=%q act=%q status=%q asset=%q msg=%q)", tc.name, tc.userID, tc.cat, tc.act, tc.status, tc.asset, tc.msg)
		}
	}
}

func TestAuditLogCourtsBookingsSettingsAndLogo(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@example.fi", Level: "admin"}, "adminpass1234")
	env.seedUser(User{
		Username:      "matti",
		Name:          "Matti",
		Email:         "matti@example.fi",
		StreetAddress: "Katu 1",
		PostalCode:    "53100",
		PhoneNumber:   "0401111111",
	}, "mattipass1234")

	admin := env.newClient()
	admin.login("admin", "adminpass1234")

	// 1. Court categories: create, reorder (move), delete
	resp, body := admin.postJSON("/api/update_settings", map[string]any{
		"groups": []string{"Indoor", "Outdoor"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create groups status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"groups": []string{"Outdoor", "Indoor"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reorder groups status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"groups": []string{"Indoor"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete group status = %d: %s", resp.StatusCode, body)
	}

	// 2. Org settings: help text, open registration, customization
	resp, body = admin.postJSON("/api/update_settings", map[string]any{"help_text": "Welcome!"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update help_text status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/update_settings", map[string]any{"open_registration": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update open_registration status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/update_settings", map[string]any{
		"system_name":   "My Club",
		"primary_color": "#112233",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update customization status = %d: %s", resp.StatusCode, body)
	}

	// 3. Logo upload & delete
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	part, err := mw.CreateFormFile("logo", "logo.svg")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4"/></svg>`)); err != nil {
		t.Fatalf("write svg: %v", err)
	}
	_ = mw.Close()
	resp, body = admin.do(http.MethodPost, "/api/upload_logo", &mpBuf, mw.FormDataContentType())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upload_logo status = %d: %s", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/delete_logo", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete_logo status = %d: %s", resp.StatusCode, body)
	}

	// 4. Court create, update, delete
	resp, body = admin.postJSON("/api/save_court", map[string]any{
		"_id":                 "new",
		"name":                "Court A",
		"booking_text":        "",
		"max_booking_length":  2,
		"max_bookings":        3,
		"cancellation_period": 12,
		"week_days_open":      420,
		"week_days_close":     1320,
		"saturday_open":       420,
		"saturday_close":      1320,
		"sunday_open":         420,
		"sunday_close":        1320,
		"group":               "Indoor",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create court status = %d: %s", resp.StatusCode, body)
	}
	var createdCourt struct {
		ID string `json:"_id"`
	}
	if err := json.Unmarshal([]byte(body), &createdCourt); err != nil {
		t.Fatalf("unmarshal created court: %v", err)
	}

	resp, body = admin.postJSON("/api/save_court", map[string]any{
		"_id":                 createdCourt.ID,
		"name":                "Court A Updated",
		"booking_text":        "Bring shoes",
		"max_booking_length":  2,
		"max_bookings":        3,
		"cancellation_period": 12,
		"week_days_open":      420,
		"week_days_close":     1320,
		"saturday_open":       420,
		"saturday_close":      1320,
		"sunday_open":         420,
		"sunday_close":        1320,
		"group":               "Indoor",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update court status = %d: %s", resp.StatusCode, body)
	}

	// 5. Booking create (allowed), conflict (denied), payment update (allowed), cancel (allowed)
	matti := env.newClient()
	matti.login("matti", "mattipass1234")
	futureDate := time.Now().In(env.loc).AddDate(0, 0, 5).Format("2006-01-02")

	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id":   createdCourt.ID,
		"date":       futureDate,
		"time_begin": 600,
		"time_end":   660,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("book_court status = %d: %s", resp.StatusCode, body)
	}

	// Duplicate slot booking -> denied
	resp, _ = matti.postJSON("/api/book_court", map[string]any{
		"court_id":   createdCourt.ID,
		"date":       futureDate,
		"time_begin": 600,
		"time_end":   660,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("conflict booking status = %d, want 400", resp.StatusCode)
	}

	var booked Booking
	if err := env.db.Collection("bookings").FindOne(context.Background(), bson.M{"username": "matti"}).Decode(&booked); err != nil {
		t.Fatalf("find booked: %v", err)
	}

	resp, body = admin.postJSON("/api/set_booking_payment", map[string]any{
		"_id":          booked.ID.Hex(),
		"payment_type": "mobilepay",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set_booking_payment status = %d: %s", resp.StatusCode, body)
	}

	resp, body = matti.postJSON("/api/cancel_booking", map[string]any{
		"_id": booked.ID.Hex(),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel_booking status = %d: %s", resp.StatusCode, body)
	}

	resp, body = admin.postJSON("/api/delete_court", map[string]any{"_id": createdCourt.ID})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete_court status = %d: %s", resp.StatusCode, body)
	}

	logs := env.listAuditLogs(t, nil)
	has := func(cat AuditCategory, act AuditAction, status AuditStatus, asset, msgSubstr string) bool {
		for _, entry := range logs {
			if entry.Category == cat &&
				entry.Action == act &&
				entry.Status == status &&
				(asset == "" || entry.AssetID == asset) &&
				(msgSubstr == "" || strings.Contains(entry.Message, msgSubstr)) {
				return true
			}
		}
		return false
	}

	if !has(AuditCategoryCourtCategory, AuditActionCreate, AuditStatusAllowed, "Indoor", "Created court category") {
		t.Errorf("missing court_category create audit log")
	}
	if !has(AuditCategoryCourtCategory, AuditActionMove, AuditStatusAllowed, "groups", "Reordered court categories") {
		t.Errorf("missing court_category move audit log")
	}
	if !has(AuditCategoryCourtCategory, AuditActionDelete, AuditStatusAllowed, "Outdoor", "Deleted court category") {
		t.Errorf("missing court_category delete audit log")
	}
	if !has(AuditCategoryOrg, AuditActionUpdate, AuditStatusAllowed, "help_text", "Updated help text") {
		t.Errorf("missing help_text org update audit log")
	}
	if !has(AuditCategoryOrg, AuditActionUpdate, AuditStatusAllowed, "open_registration", "Disabled open registration") {
		t.Errorf("missing open_registration org update audit log")
	}
	if !has(AuditCategoryOrg, AuditActionUpdate, AuditStatusAllowed, "settings", "primary_color, system_name") {
		t.Errorf("missing customization org update audit log")
	}
	if !has(AuditCategoryOrg, AuditActionUpdate, AuditStatusAllowed, "logo", "Uploaded organization logo") {
		t.Errorf("missing logo upload audit log")
	}
	if !has(AuditCategoryOrg, AuditActionDelete, AuditStatusAllowed, "logo", "Deleted organization logo") {
		t.Errorf("missing logo delete audit log")
	}
	if !has(AuditCategoryCourt, AuditActionCreate, AuditStatusAllowed, createdCourt.ID, "Created court") {
		t.Errorf("missing court create audit log")
	}
	if !has(AuditCategoryCourt, AuditActionUpdate, AuditStatusAllowed, createdCourt.ID, "Updated court") {
		t.Errorf("missing court update audit log")
	}
	if !has(AuditCategoryCourt, AuditActionDelete, AuditStatusAllowed, createdCourt.ID, "Deleted court") {
		t.Errorf("missing court delete audit log")
	}
	if !has(AuditCategoryBooking, AuditActionCreate, AuditStatusAllowed, booked.ID.Hex(), "Booked court") {
		t.Errorf("missing booking create audit log")
	}
	if !has(AuditCategoryBooking, AuditActionCreate, AuditStatusDenied, createdCourt.ID, "already booked") {
		t.Errorf("missing booking denied audit log")
	}
	if !has(AuditCategoryBooking, AuditActionUpdate, AuditStatusAllowed, booked.ID.Hex(), "mobilepay") {
		t.Errorf("missing booking payment update audit log")
	}
	if !has(AuditCategoryBooking, AuditActionDelete, AuditStatusAllowed, booked.ID.Hex(), "Cancelled booking") {
		t.Errorf("missing booking cancel audit log")
	}
}

func TestAuditLogsPaginationFiltersAndCSV(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Email: "admin@example.fi", Level: "admin"}, "adminpass1234")
	env.seedUser(User{Username: "matti", Name: "Matti", Email: "matti@example.fi", Level: "user"}, "mattipass1234")

	// Auth checks: unauthenticated & regular user must be rejected with 401
	anon := env.newClient()
	if resp, _ := anon.get("/api/audit_logs"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon GET /api/audit_logs = %d, want 401", resp.StatusCode)
	}
	if resp, _ := anon.get("/api/audit_logs_csv"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon GET /api/audit_logs_csv = %d, want 401", resp.StatusCode)
	}

	matti := env.newClient()
	matti.login("matti", "mattipass1234")
	if resp, _ := matti.get("/api/audit_logs"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("user GET /api/audit_logs = %d, want 401", resp.StatusCode)
	}
	if resp, _ := matti.get("/api/audit_logs_csv"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("user GET /api/audit_logs_csv = %d, want 401", resp.StatusCode)
	}

	admin := env.newClient()
	admin.login("admin", "adminpass1234")

	// Clear login audit entries so seeded records are exact and predictable.
	if _, err := env.db.Collection(auditLogCollectionName).DeleteMany(context.Background(), bson.M{}); err != nil {
		t.Fatalf("clear audit_log: %v", err)
	}

	baseTime := time.Date(2026, 5, 10, 10, 0, 0, 0, env.loc).UTC()
	seeded := []AuditLogEntry{
		{
			Timestamp: baseTime,
			UserAgent: "TestAgent/1.0",
			IPAddress: "192.0.2.1",
			UserID:    "matti",
			Category:  AuditCategoryUser,
			Action:    AuditActionLogin,
			AssetID:   "matti",
			Status:    AuditStatusAllowed,
			Message:   "Event 1",
		},
		{
			Timestamp: baseTime.Add(15 * time.Minute),
			UserAgent: "TestAgent/1.0",
			IPAddress: "192.0.2.1",
			UserID:    "matti",
			Category:  AuditCategoryBooking,
			Action:    AuditActionCreate,
			AssetID:   "booking-1",
			Status:    AuditStatusAllowed,
			Message:   "Event 2",
		},
		{
			Timestamp: baseTime.Add(30 * time.Minute),
			UserAgent: "TestAgent/2.0",
			IPAddress: "192.0.2.2",
			UserID:    "admin",
			Category:  AuditCategoryCourt,
			Action:    AuditActionUpdate,
			AssetID:   "court-1",
			Status:    AuditStatusAllowed,
			Message:   "Event 3",
		},
		{
			Timestamp: baseTime.Add(30 * time.Minute), // same timestamp to test _id tie-breaker
			UserAgent: "TestAgent/2.0",
			IPAddress: "192.0.2.2",
			UserID:    "matti",
			Category:  AuditCategoryBooking,
			Action:    AuditActionDelete,
			AssetID:   "booking-1",
			Status:    AuditStatusDenied,
			Message:   "Event 4",
		},
		{
			Timestamp: baseTime.Add(2 * time.Hour),
			UserAgent: "TestAgent/3.0",
			IPAddress: "192.0.2.3",
			UserID:    "admin",
			Category:  AuditCategoryOrg,
			Action:    AuditActionUpdate,
			AssetID:   "help_text",
			Status:    AuditStatusAllowed,
			Message:   "Event 5",
		},
	}
	for i := range seeded {
		seeded[i] = env.seedAuditLog(seeded[i])
	}

	// Cursor pagination (default desc, limit=2 -> 3 pages: [5,4], [3,2], [1])
	resp, body := admin.get("/api/audit_logs?limit=2")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/audit_logs page1 status = %d: %s", resp.StatusCode, body)
	}
	var page1 AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &page1); err != nil {
		t.Fatalf("unmarshal page1: %v", err)
	}
	if len(page1.Logs) != 2 || !page1.HasNext || page1.HasPrev || page1.Links.Next == "" {
		t.Fatalf("unexpected page1 metadata: %+v", page1)
	}
	if page1.Logs[0].Message != "Event 5" || page1.Logs[1].Message != "Event 4" {
		t.Fatalf("unexpected page1 items: %q, %q", page1.Logs[0].Message, page1.Logs[1].Message)
	}
	if linkHdr := resp.Header.Get("Link"); !strings.Contains(linkHdr, `rel="next"`) {
		t.Fatalf("expected Link header with rel=next, got %q", linkHdr)
	}

	// Follow next link -> page 2
	resp, body = admin.get(page1.Links.Next)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET page2 status = %d: %s", resp.StatusCode, body)
	}
	var page2 AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &page2); err != nil {
		t.Fatalf("unmarshal page2: %v", err)
	}
	if len(page2.Logs) != 2 || !page2.HasNext || !page2.HasPrev || page2.Links.Next == "" || page2.Links.Prev == "" {
		t.Fatalf("unexpected page2 metadata: %+v", page2)
	}
	if page2.Logs[0].Message != "Event 3" || page2.Logs[1].Message != "Event 2" {
		t.Fatalf("unexpected page2 items: %q, %q", page2.Logs[0].Message, page2.Logs[1].Message)
	}

	// Follow next link -> page 3 (last page)
	resp, body = admin.get(page2.Links.Next)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET page3 status = %d: %s", resp.StatusCode, body)
	}
	var page3 AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &page3); err != nil {
		t.Fatalf("unmarshal page3: %v", err)
	}
	if len(page3.Logs) != 1 || page3.HasNext || !page3.HasPrev || page3.Links.Prev == "" {
		t.Fatalf("unexpected page3 metadata: %+v", page3)
	}
	if page3.Logs[0].Message != "Event 1" {
		t.Fatalf("unexpected page3 item: %q", page3.Logs[0].Message)
	}

	// Navigate backward via prev link -> back to page 2
	resp, body = admin.get(page3.Links.Prev)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET prev->page2 status = %d: %s", resp.StatusCode, body)
	}
	var backPage2 AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &backPage2); err != nil {
		t.Fatalf("unmarshal backPage2: %v", err)
	}
	if len(backPage2.Logs) != 2 || backPage2.Logs[0].Message != "Event 3" || backPage2.Logs[1].Message != "Event 2" {
		t.Fatalf("unexpected backPage2 items: %+v", backPage2.Logs)
	}

	// Ascending sort
	resp, body = admin.get("/api/audit_logs?sort_desc=false&limit=2")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET asc status = %d: %s", resp.StatusCode, body)
	}
	var ascPage1 AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &ascPage1); err != nil {
		t.Fatalf("unmarshal ascPage1: %v", err)
	}
	if len(ascPage1.Logs) != 2 || ascPage1.Logs[0].Message != "Event 1" || ascPage1.Logs[1].Message != "Event 2" {
		t.Fatalf("unexpected ascPage1 items: %+v", ascPage1.Logs)
	}
	if !strings.Contains(ascPage1.Links.Next, "sort_desc=false") {
		t.Fatalf("expected sort_desc=false in next link, got %q", ascPage1.Links.Next)
	}

	// Filter by datetime range (minute precision) + user_id
	resp, body = admin.get("/api/audit_logs?date_begin=2026-05-10T10:10&date_end=2026-05-10T10:35&user_id=matti")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered GET status = %d: %s", resp.StatusCode, body)
	}
	var filtered AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &filtered); err != nil {
		t.Fatalf("unmarshal filtered: %v", err)
	}
	if len(filtered.Logs) != 2 || filtered.Logs[0].Message != "Event 4" || filtered.Logs[1].Message != "Event 2" {
		t.Fatalf("unexpected filtered logs: %+v", filtered.Logs)
	}

	// Filter by category, action, status
	resp, body = admin.get("/api/audit_logs?category=booking&action=delete&status=denied")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("category/action/status filtered GET = %d: %s", resp.StatusCode, body)
	}
	var catFiltered AuditLogsPageResponse
	if err := json.Unmarshal([]byte(body), &catFiltered); err != nil {
		t.Fatalf("unmarshal catFiltered: %v", err)
	}
	if len(catFiltered.Logs) != 1 || catFiltered.Logs[0].Message != "Event 4" {
		t.Fatalf("unexpected catFiltered logs: %+v", catFiltered.Logs)
	}

	// Validation errors
	for _, badURL := range []string{
		"/api/audit_logs?date_begin=not-a-date",
		"/api/audit_logs?date_end=not-a-date",
		"/api/audit_logs?date_begin=2026-05-11&date_end=2026-05-10",
		"/api/audit_logs?category=unknown",
		"/api/audit_logs?action=unknown",
		"/api/audit_logs?status=unknown",
		"/api/audit_logs?sort_desc=maybe",
		"/api/audit_logs?after=bad-cursor",
		"/api/audit_logs?limit=0",
		"/api/audit_logs_csv?category=unknown",
	} {
		resp, _ = admin.get(badURL)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("GET %s status = %d, want 400", badURL, resp.StatusCode)
		}
	}

	// CSV export matching filtering criteria
	resp, csvBody := admin.get("/api/audit_logs_csv?date_begin=2026-05-10T10:10&date_end=2026-05-10T10:35&user_id=matti")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/audit_logs_csv status = %d: %s", resp.StatusCode, csvBody)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("Content-Type = %q, want text/csv", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "audit_logs.csv") {
		t.Fatalf("Content-Disposition = %q, want audit_logs.csv", cd)
	}

	records, err := csv.NewReader(strings.NewReader(csvBody)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("CSV row count = %d, want 3 (header + 2 rows):\n%s", len(records), csvBody)
	}
	if records[0][0] != "timestamp" || records[0][1] != "user_id" || records[0][6] != "message" {
		t.Fatalf("unexpected CSV header: %v", records[0])
	}
	if records[1][1] != "matti" || records[1][5] != "denied" || records[1][6] != "Event 4" {
		t.Fatalf("unexpected CSV row 1: %v", records[1])
	}
	if records[2][1] != "matti" || records[2][5] != "allowed" || records[2][6] != "Event 2" {
		t.Fatalf("unexpected CSV row 2: %v", records[2])
	}
}
