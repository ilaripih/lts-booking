package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestUserProfileUpdateAndUniqueRestrictedFields(t *testing.T) {
	env := newTestEnv(t)
	env.seedSettings(Settings{
		OpenRegistration: true,
		UserDetails: []CustomUserDetail{
			{Name: "Jäsenyystyyppi", Type: 1, Options: []string{"Aikuisjäsen", "Juniorijäsen"}},
			{Name: "Jäsennumero", Type: 0, Unique: true, Dependency: &UserDetailDependency{Name: "Jäsenyystyyppi", Value: "Aikuisjäsen"}},
			{Name: "Avainkortti", Type: 0, Unique: true, Restricted: true},
		},
	})
	env.seedUser(User{
		Username: "admin", Name: "Admin", Email: "admin@lts.fi",
		StreetAddress: "Katu 1", PostalCode: "53100", PhoneNumber: "0401000000", Level: "admin",
	}, "admin123")
	env.seedUser(User{
		Username: "matti", Name: "Matti", Email: "matti@example.fi",
		StreetAddress: "Tie 1", PostalCode: "53100", PhoneNumber: "0401111111",
		Custom: []CustomField{
			{Name: "Jäsenyystyyppi", Value: "Aikuisjäsen"},
			{Name: "Jäsennumero", Value: "LTS-101"},
			{Name: "Avainkortti", Value: "KEY-101"},
		},
	}, "password123")
	env.seedUser(User{
		Username: "liisa", Name: "Liisa", Email: "liisa@example.fi",
		StreetAddress: "Tie 2", PostalCode: "53100", PhoneNumber: "0402222222",
		Custom: []CustomField{
			{Name: "Jäsenyystyyppi", Value: "Aikuisjäsen"},
			{Name: "Jäsennumero", Value: "LTS-102"},
		},
	}, "password123")

	matti := env.newClient()
	matti.login("matti", "password123")

	// Non-admin cannot update another user.
	resp, body := matti.postJSON("/api/update_user_data", map[string]any{
		"username":       "liisa",
		"name":           "Hacked",
		"email":          "h@example.fi",
		"street_address": "X",
		"postal_code":    "00100",
		"phone_number":   "040",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin updating other user = (%d, %s), want 403", resp.StatusCode, body)
	}

	// Non-admin cannot set restricted custom field.
	resp, body = matti.postJSON("/api/update_user_data", map[string]any{
		"name":           "Matti",
		"email":          "matti@example.fi",
		"street_address": "Tie 1",
		"postal_code":    "53100",
		"phone_number":   "0401111111",
		"custom": []map[string]any{
			{"name": "Avainkortti", "value": "KEY-999"},
		},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin setting restricted field = (%d, %s), want 403", resp.StatusCode, body)
	}

	// Duplicate unique field rejected AND session must NOT be overwritten on failure.
	resp, body = matti.postJSON("/api/update_user_data", map[string]any{
		"name":           "ShouldNotPersistInSession",
		"email":          "matti@example.fi",
		"street_address": "Tie 1",
		"postal_code":    "53100",
		"phone_number":   "0401111111",
		"custom": []map[string]any{
			{"name": "Jäsennumero", "value": "LTS-102"},
		},
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "value_not_unique" {
		t.Fatalf("duplicate unique field = (%d, %q), want (400, value_not_unique)", resp.StatusCode, body)
	}
	resp, body = matti.postJSON("/api/session", map[string]any{})
	var sess map[string]any
	_ = json.Unmarshal([]byte(body), &sess)
	if sess["name"] != "Matti" {
		t.Fatalf("session was corrupted on failed update: got name=%v, want Matti", sess["name"])
	}

	// Regular user updates own profile: restricted Avainkortti must be preserved automatically!
	resp, body = matti.postJSON("/api/update_user_data", map[string]any{
		"name":           "Matti Updated",
		"email":          "matti.new@example.fi",
		"street_address": "Uusi tie 3",
		"postal_code":    "53100",
		"phone_number":   "0409999999",
		"custom": []map[string]any{
			{"name": "Jäsenyystyyppi", "value": "Aikuisjäsen"},
			{"name": "Jäsennumero", "value": "LTS-101"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("matti update own profile = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = matti.postJSON("/api/user_details", map[string]any{})
	var mattiUser User
	_ = json.Unmarshal([]byte(body), &mattiUser)
	foundKey := false
	for _, cf := range mattiUser.Custom {
		if cf.Name == "Avainkortti" && cf.Value == "KEY-101" {
			foundKey = true
		}
	}
	if !foundKey {
		t.Fatalf("expected restricted field Avainkortti=KEY-101 preserved, got %+v", mattiUser.Custom)
	}

	// Regression test: admin updating matti with matti's own unique value (LTS-101) MUST succeed
	// and MUST NOT overwrite admin's own session!
	admin := env.newClient()
	admin.login("admin", "admin123")
	resp, body = admin.postJSON("/api/update_user_data", map[string]any{
		"username":       "matti",
		"name":           "Matti AdminEdited",
		"email":          "matti.new@example.fi",
		"street_address": "Uusi tie 3",
		"postal_code":    "53100",
		"phone_number":   "0409999999",
		"custom": []map[string]any{
			{"name": "Jäsenyystyyppi", "value": "Aikuisjäsen"},
			{"name": "Jäsennumero", "value": "LTS-101"},
			{"name": "Avainkortti", "value": "KEY-101"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin updating matti with same unique value failed = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/session", map[string]any{})
	sess = nil
	_ = json.Unmarshal([]byte(body), &sess)
	if sess["name"] != "Admin" {
		t.Fatalf("admin session name overwritten: got %v, want Admin", sess["name"])
	}

	// Updating non-existent user returns 404.
	resp, _ = admin.postJSON("/api/update_user_data", map[string]any{
		"username":       "ghost",
		"name":           "Ghost",
		"email":          "g@e.fi",
		"street_address": "X",
		"postal_code":    "00100",
		"phone_number":   "040",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("update missing user status = %d, want 404", resp.StatusCode)
	}

	// Invalid field types return 400.
	resp, _ = admin.postJSON("/api/update_user_data", map[string]any{
		"name": "A", "email": "b", "street_address": "c", "postal_code": "d", "phone_number": "e",
		"custom": "not-array",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad custom array status = %d, want 400", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/update_user_data", map[string]any{
		"name": 123, "email": "b", "street_address": "c", "postal_code": "d", "phone_number": "e",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad name type status = %d, want 400", resp.StatusCode)
	}
}

func TestUserPasswordManagement(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	// Existing shorter password (< 12 chars) must continue to work for login and current_password verification.
	env.seedUser(User{Username: "matti", Name: "Matti"}, "oldpass123")

	matti := env.newClient()
	matti.login("matti", "oldpass123")

	// Too short password (< 12 chars) rejected.
	resp, body := matti.postJSON("/api/update_user_password", map[string]any{
		"current_password": "oldpass123",
		"new_password":     "elevenchars",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "short_password" {
		t.Fatalf("short password = (%d, %q)", resp.StatusCode, body)
	}

	// Password longer than 72 bytes (bcrypt limit) rejected.
	resp, body = matti.postJSON("/api/update_user_password", map[string]any{
		"current_password": "oldpass123",
		"new_password":     strings.Repeat("a", 73),
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "password_too_long" {
		t.Fatalf("too long password = (%d, %q)", resp.StatusCode, body)
	}

	// Missing current password rejected.
	resp, _ = matti.postJSON("/api/update_user_password", map[string]any{
		"new_password": "newstrongpass12",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing current_password = %d, want 400", resp.StatusCode)
	}

	// Wrong current password rejected.
	resp, body = matti.postJSON("/api/update_user_password", map[string]any{
		"current_password": "wrongpass",
		"new_password":     "newstrongpass12",
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
		t.Fatalf("wrong current_password = (%d, %q)", resp.StatusCode, body)
	}

	// Successful self password change from short legacy password to 12-char password.
	resp, body = matti.postJSON("/api/update_user_password", map[string]any{
		"current_password": "oldpass123",
		"new_password":     "twelvechars!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("self password update = (%d, %s)", resp.StatusCode, body)
	}
	checkClient := env.newClient()
	checkClient.login("matti", "twelvechars!")

	// Admin resets another user's password without current_password (must also be >= 12 chars).
	admin := env.newClient()
	admin.login("admin", "admin123")
	resp, body = admin.postJSON("/api/update_user_password", map[string]any{
		"username":     "matti",
		"new_password": "shortreset",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "short_password" {
		t.Fatalf("admin short reset = (%d, %q)", resp.StatusCode, body)
	}

	resp, body = admin.postJSON("/api/update_user_password", map[string]any{
		"username":     "matti",
		"new_password": "adminreset123",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin password reset = (%d, %s)", resp.StatusCode, body)
	}
	checkClient2 := env.newClient()
	checkClient2.login("matti", "adminreset123")

	// Admin resetting unknown user returns 404.
	resp, _ = admin.postJSON("/api/update_user_password", map[string]any{
		"username":     "nobody",
		"new_password": "adminreset123",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("admin reset missing user = %d, want 404", resp.StatusCode)
	}
}

func TestUsersAdminCRUDAndCSVExport(t *testing.T) {
	env := newTestEnv(t)
	env.seedSettings(Settings{
		OpenRegistration: true,
		UserDetails: []CustomUserDetail{
			{Name: "Jäsenyystyyppi", Type: 1, Options: []string{"Aikuisjäsen", "Juniorijäsen"}},
			{Name: "Jäsennumero", Type: 0, Unique: true},
			{Name: "Avainkortti", Type: 0, Unique: true, Restricted: true},
		},
	})
	env.seedUser(User{
		Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin",
		Custom: []CustomField{
			{Name: "Jäsenyystyyppi", Value: "Aikuisjäsen"},
			{Name: "Jäsennumero", Value: "LTS-001"},
			{Name: "Avainkortti", Value: "KEY-001"},
		},
	}, "admin123")
	env.seedUser(User{
		Username: "liisa", Name: "Liisa", Email: "liisa@example.fi",
		StreetAddress: "Valtakatu 1", PostalCode: "53100", PhoneNumber: "0501234567",
		// Intentionally missing middle custom field "Jäsennumero" to test CSV column alignment!
		Custom: []CustomField{
			{Name: "Jäsenyystyyppi", Value: "Juniorijäsen"},
			{Name: "Avainkortti", Value: "KEY-102"},
		},
	}, "password123")
	env.seedUser(User{
		Username: "vanha", Name: "Vanha", Email: "vanha@example.fi", Disabled: true,
	}, "password123")

	admin := env.newClient()
	admin.login("admin", "admin123")
	liisa := env.newClient()
	liisa.login("liisa", "password123")

	// Non-admin user_details for other user -> 403.
	resp, _ := liisa.postJSON("/api/user_details", map[string]any{"username": "admin"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("liisa reading admin details status = %d, want 403", resp.StatusCode)
	}
	// Admin user_details for liisa -> 200.
	resp, body := admin.postJSON("/api/user_details", map[string]any{"username": "liisa"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Liisa") {
		t.Fatalf("admin reading liisa details = (%d, %s)", resp.StatusCode, body)
	}
	// Missing user details -> 404.
	resp, _ = admin.postJSON("/api/user_details", map[string]any{"username": "ghost"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing user details status = %d, want 404", resp.StatusCode)
	}

	// /api/user and /api/users
	resp, body = admin.postJSON("/api/user", map[string]any{"username": "liisa"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "liisa@example.fi") {
		t.Fatalf("/api/user = (%d, %s)", resp.StatusCode, body)
	}
	resp, _ = admin.postJSON("/api/user", map[string]any{"username": "ghost"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("/api/user ghost status = %d, want 404", resp.StatusCode)
	}
	resp, body = admin.postJSON("/api/users", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/users status = %d", resp.StatusCode)
	}
	var users []User
	if err := json.Unmarshal([]byte(body), &users); err != nil {
		t.Fatalf("decode users: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected 3 users, got %d", len(users))
	}

	// CSV export: excludes disabled user "vanha" AND keeps Liisa's columns properly aligned!
	resp, body = admin.get("/api/users_csv")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/users_csv status = %d: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/csv" {
		t.Fatalf("CSV Content-Type = %q, want text/csv", ct)
	}
	r := csv.NewReader(strings.NewReader(body))
	r.Comma = ';'
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	// Header + 2 enabled users (admin, liisa); vanha excluded.
	if len(rows) != 3 {
		t.Fatalf("expected 3 CSV rows (header + 2 active users), got %d: %v", len(rows), rows)
	}
	var liisaRow []string
	for _, row := range rows[1:] {
		if row[0] == "liisa" {
			liisaRow = row
		}
		if row[0] == "vanha" {
			t.Fatal("disabled user vanha should not appear in CSV")
		}
	}
	if liisaRow == nil {
		t.Fatal("liisa row missing from CSV")
	}
	// Columns: 0..6 standard, 7=Jäsenyystyyppi, 8=Jäsennumero (empty!), 9=Avainkortti (KEY-102).
	if len(liisaRow) != 10 || liisaRow[7] != "Juniorijäsen" || liisaRow[8] != "" || liisaRow[9] != "KEY-102" {
		t.Fatalf("misaligned CSV row for liisa: %#v", liisaRow)
	}

	// Toggle user disabled status.
	resp, _ = admin.postJSON("/api/update_user_disabled", map[string]any{"username": "liisa", "disabled": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable liisa status = %d", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/update_user_disabled", map[string]any{"username": "ghost", "disabled": true})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disable ghost status = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/update_user_disabled", map[string]any{"username": "liisa", "disabled": "not-bool"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("disable bad bool status = %d, want 400", resp.StatusCode)
	}

	// Delete user.
	resp, _ = admin.postJSON("/api/delete_user", map[string]any{"username": "vanha"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete vanha status = %d", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/delete_user", map[string]any{"username": "vanha"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete missing user status = %d, want 400", resp.StatusCode)
	}
}

func TestUsersCursorPagination(t *testing.T) {
	env := newTestEnv(t)

	baseTime := time.Date(2026, time.January, 1, 10, 0, 0, 0, time.UTC)
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin", CreatedAt: baseTime}, "admin123")
	// Seed users with equal names and equal created_at timestamps to exercise tie-breaking across page boundaries.
	env.seedUser(User{Username: "anna", Name: "Matti", CreatedAt: baseTime.Add(2 * time.Hour)}, "password123")
	env.seedUser(User{Username: "kalle", Name: "Matti", CreatedAt: baseTime.Add(2 * time.Hour)}, "password123")
	env.seedUser(User{Username: "liisa", Name: "Liisa", CreatedAt: baseTime.Add(3 * time.Hour)}, "password123")
	env.seedUser(User{Username: "mikko", Name: "Matti", CreatedAt: baseTime.Add(2 * time.Hour), Disabled: true}, "password123")
	env.seedUser(User{Username: "zoe", Name: "Zoe", CreatedAt: baseTime.Add(1 * time.Hour)}, "password123")

	admin := env.newClient()
	admin.login("admin", "admin123")
	anna := env.newClient()
	anna.login("anna", "password123")

	// Non-admin is rejected.
	resp, _ := anna.get("/api/users")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin GET /api/users = %d, want 401", resp.StatusCode)
	}

	fetchPage := func(path string) (testResponse, UsersPageResponse) {
		t.Helper()
		resp, body := admin.get(path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = (%d, %s)", path, resp.StatusCode, body)
		}
		var page UsersPageResponse
		if err := json.Unmarshal([]byte(body), &page); err != nil {
			t.Fatalf("decode users page from %s: %v", path, err)
		}
		return resp, page
	}

	usernames := func(p UsersPageResponse) []string {
		out := make([]string, len(p.Users))
		for i, u := range p.Users {
			out[i] = u.Username
		}
		return out
	}

	assertNames := func(label string, got, want []string) {
		t.Helper()
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: got %v, want %v", label, got, want)
		}
	}

	// 1. Default sort (username asc), limit=2 -> [admin, anna], [kalle, liisa], [mikko, zoe].
	r1, p1 := fetchPage("/api/users?limit=2")
	assertNames("username asc p1", usernames(p1), []string{"admin", "anna"})
	if !p1.HasNext || p1.HasPrev || p1.Links.Next == "" || p1.Links.Prev != "" {
		t.Fatalf("username asc p1 meta: %+v", p1)
	}
	if lh := r1.Header.Get("Link"); !strings.Contains(lh, `rel="next"`) || strings.Contains(lh, `rel="prev"`) {
		t.Fatalf("p1 Link header = %q", lh)
	}

	r2, p2 := fetchPage(p1.Links.Next)
	assertNames("username asc p2", usernames(p2), []string{"kalle", "liisa"})
	if !p2.HasNext || !p2.HasPrev || p2.Links.Next == "" || p2.Links.Prev == "" {
		t.Fatalf("username asc p2 meta: %+v", p2)
	}
	if lh := r2.Header.Get("Link"); !strings.Contains(lh, `rel="prev"`) || !strings.Contains(lh, `rel="next"`) {
		t.Fatalf("p2 Link header = %q", lh)
	}

	_, p3 := fetchPage(p2.Links.Next)
	assertNames("username asc p3", usernames(p3), []string{"mikko", "zoe"})
	if p3.HasNext || !p3.HasPrev || p3.Links.Next != "" || p3.Links.Prev == "" {
		t.Fatalf("username asc p3 meta: %+v", p3)
	}

	// Navigate backward via prev cursor links.
	_, p2Back := fetchPage(p3.Links.Prev)
	assertNames("username asc back p2", usernames(p2Back), []string{"kalle", "liisa"})
	_, p1Back := fetchPage(p2Back.Links.Prev)
	assertNames("username asc back p1", usernames(p1Back), []string{"admin", "anna"})
	if p1Back.HasPrev || !p1Back.HasNext {
		t.Fatalf("username asc back p1 meta: %+v", p1Back)
	}

	// 2. Filter include_disabled=false preserves filter across links and omits mikko.
	_, d1 := fetchPage("/api/users?include_disabled=false&limit=3")
	assertNames("enabled p1", usernames(d1), []string{"admin", "anna", "kalle"})
	if !strings.Contains(d1.Links.Next, "include_disabled=false") {
		t.Fatalf("next link missing include_disabled=false: %s", d1.Links.Next)
	}
	_, d2 := fetchPage(d1.Links.Next)
	assertNames("enabled p2", usernames(d2), []string{"liisa", "zoe"})
	if d2.HasNext || !d2.HasPrev {
		t.Fatalf("enabled p2 meta: %+v", d2)
	}

	// 3. Sort by name asc with equal-name tie-breaking across page boundary:
	// [Admin(admin), Liisa(liisa), Matti(anna)] | [Matti(kalle), Matti(mikko), Zoe(zoe)].
	_, n1 := fetchPage("/api/users?sort_by=name&limit=3")
	assertNames("name asc p1", usernames(n1), []string{"admin", "liisa", "anna"})
	_, n2 := fetchPage(n1.Links.Next)
	assertNames("name asc p2", usernames(n2), []string{"kalle", "mikko", "zoe"})
	if n2.HasNext || !n2.HasPrev {
		t.Fatalf("name asc p2 meta: %+v", n2)
	}
	_, n1Back := fetchPage(n2.Links.Prev)
	assertNames("name asc back p1", usernames(n1Back), []string{"admin", "liisa", "anna"})

	// 4. Sort by created_at desc with equal-timestamp tie-breaking across page boundary:
	// [liisa(+3h), mikko(+2h)] | [kalle(+2h), anna(+2h)] | [zoe(+1h), admin(+0h)].
	_, c1 := fetchPage("/api/users?sort_by=created_at&sort_desc=true&limit=2")
	assertNames("created_at desc p1", usernames(c1), []string{"liisa", "mikko"})
	_, c2 := fetchPage(c1.Links.Next)
	assertNames("created_at desc p2", usernames(c2), []string{"kalle", "anna"})
	_, c3 := fetchPage(c2.Links.Next)
	assertNames("created_at desc p3", usernames(c3), []string{"zoe", "admin"})
	if c3.HasNext || !c3.HasPrev {
		t.Fatalf("created_at desc p3 meta: %+v", c3)
	}
	_, c2Back := fetchPage(c3.Links.Prev)
	assertNames("created_at desc back p2", usernames(c2Back), []string{"kalle", "anna"})
	_, c1Back := fetchPage(c2Back.Links.Prev)
	assertNames("created_at desc back p1", usernames(c1Back), []string{"liisa", "mikko"})

	// 5. Validation errors (bad limit, sort_by, sort_desc, include_disabled, mismatched sort cursor).
	badQueries := []string{
		"limit=0",
		"limit=101",
		"sort_by=password",
		"sort_desc=maybe",
		"include_disabled=maybe",
		"after=" + url.QueryEscape(p1.NextCursor) + "&before=" + url.QueryEscape(p1.NextCursor),
		"after=!!!bad!!!",
		"sort_by=name&after=" + url.QueryEscape(p1.NextCursor), // cursor generated for username sort
	}
	for _, q := range badQueries {
		resp, body := admin.get("/api/users?" + q)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("GET /api/users?%s = (%d, %q), want 400", q, resp.StatusCode, body)
		}
	}
}

func TestUsersCursorPaginationIndexPlan(t *testing.T) {
	env := newTestEnv(t)

	baseTime := time.Date(2026, time.January, 1, 10, 0, 0, 0, time.UTC)
	for i := range 40 {
		env.seedUser(User{
			Username:  fmt.Sprintf("user%02d", i),
			Name:      fmt.Sprintf("User %02d", i),
			CreatedAt: baseTime.Add(time.Duration(i) * time.Hour),
		}, "password123")
	}

	assertIndexPlan := func(name string, q *usersQuerySpec, c userCursor, dir int, wantIndex string) {
		t.Helper()
		filter := buildUserCursorFilter(q, c, dir)
		cmd := bson.D{
			{Key: "explain", Value: bson.D{
				{Key: "find", Value: "users"},
				{Key: "filter", Value: filter},
				{Key: "sort", Value: q.buildSort(dir)},
				{Key: "limit", Value: 11},
			}},
			{Key: "verbosity", Value: "executionStats"},
		}

		var explainResult struct {
			ExecutionStats struct {
				NReturned         int64  `bson:"nReturned"`
				TotalKeysExamined int64  `bson:"totalKeysExamined"`
				ExecutionStages   bson.M `bson:"executionStages"`
			} `bson:"executionStats"`
		}
		if err := env.db.RunCommand(context.Background(), cmd).Decode(&explainResult); err != nil {
			t.Fatalf("%s: explain command failed: %v", name, err)
		}

		raw, err := json.Marshal(explainResult.ExecutionStats.ExecutionStages)
		if err != nil {
			t.Fatalf("%s: marshal executionStages: %v", name, err)
		}
		stagesJSON := string(raw)
		if strings.Contains(stagesJSON, `"stage":"SORT"`) {
			t.Fatalf("%s: expected index-ordered scan without blocking SORT stage, got: %s", name, stagesJSON)
		}
		if strings.Contains(stagesJSON, `"stage":"SKIP"`) {
			t.Fatalf("%s: expected cursor pagination without SKIP stage, got: %s", name, stagesJSON)
		}
		if !strings.Contains(stagesJSON, `"indexName":"`+wantIndex+`"`) {
			t.Fatalf("%s: expected IXSCAN on %s index, got: %s", name, wantIndex, stagesJSON)
		}
		if explainResult.ExecutionStats.NReturned != 11 || explainResult.ExecutionStats.TotalKeysExamined > 12 {
			t.Fatalf("%s: expected 11 returned / <= 12 keys examined, got returned=%d keys=%d",
				name, explainResult.ExecutionStats.NReturned, explainResult.ExecutionStats.TotalKeysExamined)
		}
	}

	assertIndexPlan(
		"username asc",
		&usersQuerySpec{find: bson.M{}, sortBy: "username"},
		userCursor{SortBy: "username", Username: "user10"},
		1,
		"username_1",
	)
	assertIndexPlan(
		"name asc",
		&usersQuerySpec{find: bson.M{}, sortBy: "name"},
		userCursor{SortBy: "name", Name: "User 10", Username: "user10"},
		1,
		"name_1_username_1",
	)
	assertIndexPlan(
		"created_at desc",
		&usersQuerySpec{find: bson.M{}, sortBy: "created_at", sortDesc: true},
		userCursor{SortBy: "created_at", CreatedAtMS: baseTime.Add(25 * time.Hour).UnixMilli(), Username: "user25"},
		-1,
		"created_at_-1_username_-1",
	)
}

func TestCloseOwnAccount(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, time.May, 20, 12, 0, 0, 0, env.loc) // Wednesday 12:00
	env.srv.now = func() time.Time { return now }

	env.seedSettings(Settings{OpenRegistration: true})
	env.seedUser(User{
		Username: "matti", Name: "Matti", Email: "matti@example.fi",
		StreetAddress: "Tie 1", PostalCode: "53100", PhoneNumber: "0401111111",
	}, "password1234")
	env.seedUser(User{
		Username: "liisa", Name: "Liisa", Email: "liisa@example.fi",
		StreetAddress: "Tie 2", PostalCode: "53100", PhoneNumber: "0402222222",
	}, "password1234")

	court1 := env.seedCourt(Court{
		Name: "Kentta 1", MaxBookingLength: 4, CancellationPeriod: 24,
		WeekDaysOpen: 480, WeekDaysClose: 1320,
	})
	court2 := env.seedCourt(Court{
		Name: "Kentta 2", MaxBookingLength: 4, CancellationPeriod: 24,
		WeekDaysOpen: 480, WeekDaysClose: 1320,
	})
	linkedCourt := env.seedCourt(Court{
		Name: "Hallit 1-2", MaxBookingLength: 4, CancellationPeriod: 24,
		WeekDaysOpen: 480, WeekDaysClose: 1320,
		Targets: []bson.ObjectID{court1.ID, court2.ID},
	})

	// Past booking (must be preserved for history & statistics).
	pastBooking := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID,
		Begin: now.Add(-48 * time.Hour), End: now.Add(-47 * time.Hour), WeekDay: -1,
	})
	// Ongoing booking (started in the past, ends in the future -> must be preserved).
	ongoingBooking := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID,
		Begin: now.Add(-30 * time.Minute), End: now.Add(30 * time.Minute), WeekDay: -1,
	})
	// Future one-off booking inside cancellation window (must still be canceled).
	futureSoonBooking := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID,
		Begin: now.Add(2 * time.Hour), End: now.Add(3 * time.Hour), WeekDay: -1,
	})
	// Future linked-court booking + children (parent and children must all be deleted).
	futureParent := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: linkedCourt.ID,
		Begin: now.Add(26 * time.Hour), End: now.Add(27 * time.Hour), WeekDay: -1,
	})
	futureChild1 := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID, Parent: &futureParent.ID,
		Begin: now.Add(26 * time.Hour), End: now.Add(27 * time.Hour), WeekDay: -1,
	})
	futureChild2 := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court2.ID, Parent: &futureParent.ID,
		Begin: now.Add(26 * time.Hour), End: now.Add(27 * time.Hour), WeekDay: -1,
	})
	// Another user's future booking (must remain untouched).
	liisaBooking := env.seedBooking(Booking{
		Username: "liisa", Title: "Liisa", CourtID: court1.ID,
		Begin: now.Add(48 * time.Hour), End: now.Add(49 * time.Hour), WeekDay: -1,
	})

	// 1. Unauthenticated request is rejected and audited.
	anon := env.newClient()
	resp, _ := anon.postJSON("/api/close_account", map[string]any{"current_password": "password1234"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated close_account = %d, want 401", resp.StatusCode)
	}

	// Log in on two separate clients to verify all sessions are revoked.
	matti1 := env.newClient()
	matti1.login("matti", "password1234")
	matti2 := env.newClient()
	matti2.login("matti", "password1234")

	// Also create a pending auth token for matti to verify token cleanup.
	if _, err := env.srv.createAuthToken(context.Background(), "matti", tokenPurposePasswordReset, time.Hour); err != nil {
		t.Fatalf("createAuthToken: %v", err)
	}

	// 2. Parameter validation errors.
	resp, body := matti1.postJSON("/api/close_account", map[string]any{})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "missing_parameter" {
		t.Fatalf("missing current_password = (%d, %q), want (400, missing_parameter)", resp.StatusCode, body)
	}
	resp, body = matti1.postJSON("/api/close_account", map[string]any{"current_password": ""})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "missing_parameter" {
		t.Fatalf("empty current_password = (%d, %q), want (400, missing_parameter)", resp.StatusCode, body)
	}
	resp, body = matti1.postJSON("/api/close_account", map[string]any{"current_password": 12345})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_parameter" {
		t.Fatalf("non-string current_password = (%d, %q), want (400, invalid_parameter)", resp.StatusCode, body)
	}

	// 3. Wrong password is rejected and keeps user & bookings intact.
	resp, body = matti1.postJSON("/api/close_account", map[string]any{"current_password": "wrongpassword"})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
		t.Fatalf("wrong current_password = (%d, %q), want (401, invalid_current_password)", resp.StatusCode, body)
	}
	if _, err := env.srv.getUser(context.Background(), "matti"); err != nil {
		t.Fatalf("matti should still exist after failed close: %v", err)
	}

	// 4. Correct password closes the account.
	resp, body = matti1.postJSON("/api/close_account", map[string]any{"current_password": "password1234"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("close_account = (%d, %q), want 200", resp.StatusCode, body)
	}

	// User document deleted.
	if _, err := env.srv.getUser(context.Background(), "matti"); err == nil {
		t.Fatalf("expected matti user document to be deleted")
	}

	// All sessions and auth tokens removed, both clients logged out.
	sessCount, err := env.db.Collection("sessions").CountDocuments(context.Background(), bson.M{"username": "matti"})
	if err != nil || sessCount != 0 {
		t.Fatalf("expected 0 remaining sessions for matti, got %d (err=%v)", sessCount, err)
	}
	tokCount, err := env.db.Collection("auth_tokens").CountDocuments(context.Background(), bson.M{"username": "matti"})
	if err != nil || tokCount != 0 {
		t.Fatalf("expected 0 remaining auth tokens for matti, got %d (err=%v)", tokCount, err)
	}
	for label, client := range map[string]*testClient{"client1": matti1, "client2": matti2} {
		resp, body = client.postJSON("/api/session", map[string]any{})
		if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "{}" {
			t.Fatalf("%s session after close = (%d, %q), want (200, {})", label, resp.StatusCode, body)
		}
	}

	// Login with old credentials now fails.
	resp, _ = matti1.postJSON("/api/login", map[string]any{"username": "matti", "password": "password1234"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login after account closure = %d, want 401", resp.StatusCode)
	}

	// Verify booking states.
	bookingExists := func(id bson.ObjectID) bool {
		t.Helper()
		count, err := env.db.Collection("bookings").CountDocuments(context.Background(), bson.M{"_id": id})
		if err != nil {
			t.Fatalf("CountDocuments: %v", err)
		}
		return count == 1
	}
	if !bookingExists(pastBooking.ID) {
		t.Errorf("past booking should be preserved")
	}
	if !bookingExists(ongoingBooking.ID) {
		t.Errorf("ongoing booking should be preserved")
	}
	if bookingExists(futureSoonBooking.ID) {
		t.Errorf("future booking within cancellation period should be deleted")
	}
	if bookingExists(futureParent.ID) || bookingExists(futureChild1.ID) || bookingExists(futureChild2.ID) {
		t.Errorf("future linked-court parent and child bookings should all be deleted")
	}
	if !bookingExists(liisaBooking.ID) {
		t.Errorf("other user's booking should be untouched")
	}

	// Verify audit logs recorded: unauthenticated denied, wrong-password denied, 2 canceled bookings, allowed account close.
	cur, err := env.db.Collection(auditLogCollectionName).Find(context.Background(), bson.M{})
	if err != nil {
		t.Fatalf("find audit logs: %v", err)
	}
	var logs []AuditLogEntry
	if err := cur.All(context.Background(), &logs); err != nil {
		t.Fatalf("decode audit logs: %v", err)
	}
	var sawAnonDenied, sawPwdDenied, sawClosedAllowed bool
	canceledBookingAudits := 0
	for _, entry := range logs {
		if entry.Category == AuditCategoryUser && entry.Action == AuditActionDelete && entry.Status == AuditStatusDenied && entry.AssetID == "/api/close_account" {
			sawAnonDenied = true
		}
		if entry.Category == AuditCategoryUser && entry.Action == AuditActionDelete && entry.Status == AuditStatusDenied && entry.UserID == "matti" && strings.Contains(entry.Message, "invalid current password") {
			sawPwdDenied = true
		}
		if entry.Category == AuditCategoryUser && entry.Action == AuditActionDelete && entry.Status == AuditStatusAllowed && entry.UserID == "matti" && strings.Contains(entry.Message, "Closed own account") {
			sawClosedAllowed = true
		}
		if entry.Category == AuditCategoryBooking && entry.Action == AuditActionDelete && entry.Status == AuditStatusAllowed && entry.UserID == "matti" && strings.Contains(entry.Message, "account closure") {
			canceledBookingAudits++
		}
	}
	if !sawAnonDenied || !sawPwdDenied || !sawClosedAllowed || canceledBookingAudits != 2 {
		t.Fatalf("unexpected audit entries: anonDenied=%v pwdDenied=%v closedAllowed=%v canceledBookingAudits=%d",
			sawAnonDenied, sawPwdDenied, sawClosedAllowed, canceledBookingAudits)
	}

	// Admin viewing preserved past booking sees user_deleted=true, while existing user's booking has user_deleted=false,
	// and fetching the deleted user directly returns clean "not_found".
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "adminpass123")
	admin := env.newClient()
	admin.login("admin", "adminpass123")

	resp, body = admin.postJSON("/api/booking", map[string]any{"_id": pastBooking.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin /api/booking for deleted user's past booking = (%d, %q), want 200", resp.StatusCode, body)
	}
	var fetchedPast Booking
	if err := json.Unmarshal([]byte(body), &fetchedPast); err != nil {
		t.Fatalf("unmarshal past booking: %v", err)
	}
	if !fetchedPast.UserDeleted {
		t.Errorf("expected user_deleted=true for deleted user's booking, got %+v", fetchedPast)
	}

	resp, body = admin.postJSON("/api/booking", map[string]any{"_id": liisaBooking.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin /api/booking for existing user's booking = (%d, %q), want 200", resp.StatusCode, body)
	}
	var fetchedLiisa Booking
	if err := json.Unmarshal([]byte(body), &fetchedLiisa); err != nil {
		t.Fatalf("unmarshal liisa booking: %v", err)
	}
	if fetchedLiisa.UserDeleted {
		t.Errorf("expected user_deleted=false for existing user's booking, got %+v", fetchedLiisa)
	}

	resp, body = admin.postJSON("/api/user", map[string]any{"username": "matti"})
	if resp.StatusCode != http.StatusNotFound || strings.TrimSpace(body) != "not_found" {
		t.Fatalf("admin /api/user for deleted user = (%d, %q), want (404, not_found)", resp.StatusCode, body)
	}
}

func TestCloseOwnAccountAdminAndRecurringBookings(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, time.May, 20, 12, 0, 0, 0, env.loc) // Wednesday 12:00
	env.srv.now = func() time.Time { return now }

	env.seedUser(User{
		Username: "admin1", Name: "Admin One", Email: "a1@lts.fi",
		StreetAddress: "Katu 1", PostalCode: "53100", PhoneNumber: "0401000001", Level: "admin",
	}, "adminpass123")
	// Disabled and pending admins must NOT count as active admins.
	env.seedUser(User{
		Username: "admin_disabled", Name: "Disabled Admin", Email: "ad@lts.fi",
		Level: "admin", Disabled: true,
	}, "adminpass123")
	env.seedUser(User{
		Username: "admin_pending", Name: "Pending Admin", Email: "ap@lts.fi",
		Level: "admin", PendingActivation: true,
	}, "adminpass123")

	admin1 := env.newClient()
	admin1.login("admin1", "adminpass123")

	// 1. Sole active admin cannot close their own account.
	resp, body := admin1.postJSON("/api/close_account", map[string]any{"current_password": "adminpass123"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "last_admin_cannot_close" {
		t.Fatalf("sole active admin close_account = (%d, %q), want (400, last_admin_cannot_close)", resp.StatusCode, body)
	}
	if _, err := env.srv.getUser(context.Background(), "admin1"); err != nil {
		t.Fatalf("sole active admin should still exist: %v", err)
	}

	// 2. Add a second active admin -> now admin1 CAN close their own account.
	env.seedUser(User{
		Username: "admin2", Name: "Admin Two", Email: "a2@lts.fi",
		StreetAddress: "Katu 2", PostalCode: "53100", PhoneNumber: "0401000002", Level: "admin",
	}, "adminpass123")

	court1 := env.seedCourt(Court{Name: "Kentta 1", WeekDaysOpen: 480, WeekDaysClose: 1320})
	court2 := env.seedCourt(Court{Name: "Kentta 2", WeekDaysOpen: 480, WeekDaysClose: 1320})
	linked := env.seedCourt(Court{Name: "Hallit", WeekDaysOpen: 480, WeekDaysClose: 1320, Targets: []bson.ObjectID{court1.ID, court2.ID}})

	// Active weekly booking on Wednesdays at 18:00 (started 2 weeks ago; today's 18:00 is still in future -> expires yesterday 23:59:59).
	wedLaterParent := env.seedBooking(Booking{
		Username: "admin1", Title: "Weekly Wed Eve", CourtID: linked.ID,
		Begin:   time.Date(2026, time.May, 6, 18, 0, 0, 0, env.loc),
		End:     time.Date(2026, time.May, 6, 19, 0, 0, 0, env.loc),
		WeekDay: int(time.Wednesday),
	})
	wedLaterChild := env.seedBooking(Booking{
		Username: "admin1", Title: "Weekly Wed Eve", CourtID: court1.ID, Parent: &wedLaterParent.ID,
		Begin:   time.Date(2026, time.May, 6, 18, 0, 0, 0, env.loc),
		End:     time.Date(2026, time.May, 6, 19, 0, 0, 0, env.loc),
		WeekDay: int(time.Wednesday),
	})

	// Active weekly booking on Wednesdays at 09:00 (started 2 weeks ago; today's 09:00 already passed -> expires today 23:59:59).
	wedEarlier := env.seedBooking(Booking{
		Username: "admin1", Title: "Weekly Wed Morn", CourtID: court2.ID,
		Begin:   time.Date(2026, time.May, 6, 9, 0, 0, 0, env.loc),
		End:     time.Date(2026, time.May, 6, 10, 0, 0, 0, env.loc),
		WeekDay: int(time.Wednesday),
	})

	// Future-starting weekly booking (starts next week -> should be completely deleted along with child).
	futureWeeklyParent := env.seedBooking(Booking{
		Username: "admin1", Title: "Future Weekly", CourtID: linked.ID,
		Begin:   time.Date(2026, time.May, 27, 15, 0, 0, 0, env.loc),
		End:     time.Date(2026, time.May, 27, 16, 0, 0, 0, env.loc),
		WeekDay: int(time.Wednesday),
	})
	futureWeeklyChild := env.seedBooking(Booking{
		Username: "admin1", Title: "Future Weekly", CourtID: court1.ID, Parent: &futureWeeklyParent.ID,
		Begin:   time.Date(2026, time.May, 27, 15, 0, 0, 0, env.loc),
		End:     time.Date(2026, time.May, 27, 16, 0, 0, 0, env.loc),
		WeekDay: int(time.Wednesday),
	})

	// Already-expired weekly booking (must remain untouched).
	pastExp := time.Date(2026, time.May, 10, 23, 59, 59, 0, env.loc)
	expiredWeekly := env.seedBooking(Booking{
		Username: "admin1", Title: "Old Weekly", CourtID: court1.ID,
		Begin:     time.Date(2026, time.April, 1, 10, 0, 0, 0, env.loc),
		End:       time.Date(2026, time.April, 1, 11, 0, 0, 0, env.loc),
		ExpiresAt: &pastExp,
		WeekDay:   int(time.Wednesday),
	})

	resp, body = admin1.postJSON("/api/close_account", map[string]any{"current_password": "adminpass123"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin1 close_account with second active admin = (%d, %q), want 200", resp.StatusCode, body)
	}

	// Verify recurring bookings handling.
	fetchBooking := func(id bson.ObjectID) (*Booking, bool) {
		t.Helper()
		var b Booking
		err := env.db.Collection("bookings").FindOne(context.Background(), bson.M{"_id": id}).Decode(&b)
		if err != nil {
			return nil, false
		}
		return &b, true
	}

	if _, ok := fetchBooking(futureWeeklyParent.ID); ok {
		t.Errorf("future-starting recurring booking parent should be deleted")
	}
	if _, ok := fetchBooking(futureWeeklyChild.ID); ok {
		t.Errorf("future-starting recurring booking child should be deleted")
	}

	wantYesterdayEnd := time.Date(2026, time.May, 19, 23, 59, 59, 0, env.loc)
	for label, id := range map[string]bson.ObjectID{"parent": wedLaterParent.ID, "child": wedLaterChild.ID} {
		b, ok := fetchBooking(id)
		if !ok || b.ExpiresAt == nil || !b.ExpiresAt.Equal(wantYesterdayEnd) {
			t.Errorf("wedLater %s expires_at = %v (found=%v), want %v", label, b, ok, wantYesterdayEnd)
		}
	}

	wantTodayEnd := time.Date(2026, time.May, 20, 23, 59, 59, 0, env.loc)
	if b, ok := fetchBooking(wedEarlier.ID); !ok || b.ExpiresAt == nil || !b.ExpiresAt.Equal(wantTodayEnd) {
		t.Errorf("wedEarlier expires_at = %v (found=%v), want %v", b, ok, wantTodayEnd)
	}

	if b, ok := fetchBooking(expiredWeekly.ID); !ok || b.ExpiresAt == nil || !b.ExpiresAt.Equal(pastExp) {
		t.Errorf("expiredWeekly should remain untouched: %v (found=%v)", b, ok)
	}

	// 3. Remaining admin2 is now the last active admin and cannot close own account.
	admin2 := env.newClient()
	admin2.login("admin2", "adminpass123")
	resp, body = admin2.postJSON("/api/close_account", map[string]any{"current_password": "adminpass123"})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "last_admin_cannot_close" {
		t.Fatalf("admin2 close_account as remaining last admin = (%d, %q), want (400, last_admin_cannot_close)", resp.StatusCode, body)
	}
}

func TestAdminDeleteUserCancelsFutureBookings(t *testing.T) {
	env := newTestEnv(t)
	now := time.Date(2026, time.May, 20, 12, 0, 0, 0, env.loc) // Wednesday 12:00
	env.srv.now = func() time.Time { return now }

	env.seedUser(User{
		Username: "admin", Name: "Admin", Email: "admin@lts.fi", Level: "admin",
	}, "adminpass123")
	env.seedUser(User{
		Username: "matti", Name: "Matti", Email: "matti@example.fi",
	}, "password1234")
	env.seedUser(User{
		Username: "liisa", Name: "Liisa", Email: "liisa@example.fi",
	}, "password1234")

	court1 := env.seedCourt(Court{Name: "Kentta 1", WeekDaysOpen: 480, WeekDaysClose: 1320})
	court2 := env.seedCourt(Court{Name: "Kentta 2", WeekDaysOpen: 480, WeekDaysClose: 1320})
	linked := env.seedCourt(Court{
		Name: "Hallit", WeekDaysOpen: 480, WeekDaysClose: 1320,
		Targets: []bson.ObjectID{court1.ID, court2.ID},
	})

	pastBooking := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID,
		Begin: now.Add(-24 * time.Hour), End: now.Add(-23 * time.Hour), WeekDay: -1,
	})
	ongoingBooking := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID,
		Begin: now.Add(-15 * time.Minute), End: now.Add(45 * time.Minute), WeekDay: -1,
	})
	futureParent := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: linked.ID,
		Begin: now.Add(4 * time.Hour), End: now.Add(5 * time.Hour), WeekDay: -1,
	})
	futureChild := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID, Parent: &futureParent.ID,
		Begin: now.Add(4 * time.Hour), End: now.Add(5 * time.Hour), WeekDay: -1,
	})
	activeWeekly := env.seedBooking(Booking{
		Username: "matti", Title: "Matti Weekly", CourtID: court2.ID,
		Begin:   time.Date(2026, time.May, 6, 18, 0, 0, 0, env.loc),
		End:     time.Date(2026, time.May, 6, 19, 0, 0, 0, env.loc),
		WeekDay: int(time.Wednesday),
	})
	liisaFuture := env.seedBooking(Booking{
		Username: "liisa", Title: "Liisa", CourtID: court1.ID,
		Begin: now.Add(24 * time.Hour), End: now.Add(25 * time.Hour), WeekDay: -1,
	})

	admin := env.newClient()
	admin.login("admin", "adminpass123")

	resp, body := admin.postJSON("/api/delete_user", map[string]any{"username": "matti"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin delete_user = (%d, %q), want 200", resp.StatusCode, body)
	}

	fetchBooking := func(id bson.ObjectID) (*Booking, bool) {
		t.Helper()
		var b Booking
		if err := env.db.Collection("bookings").FindOne(context.Background(), bson.M{"_id": id}).Decode(&b); err != nil {
			return nil, false
		}
		return &b, true
	}

	if _, ok := fetchBooking(pastBooking.ID); !ok {
		t.Errorf("past booking should be preserved")
	}
	if _, ok := fetchBooking(ongoingBooking.ID); !ok {
		t.Errorf("ongoing booking should be preserved")
	}
	if _, ok := fetchBooking(futureParent.ID); ok {
		t.Errorf("future one-off parent booking should be deleted")
	}
	if _, ok := fetchBooking(futureChild.ID); ok {
		t.Errorf("future one-off child booking should be deleted")
	}
	wantYesterdayEnd := time.Date(2026, time.May, 19, 23, 59, 59, 0, env.loc)
	if b, ok := fetchBooking(activeWeekly.ID); !ok || b.ExpiresAt == nil || !b.ExpiresAt.Equal(wantYesterdayEnd) {
		t.Errorf("activeWeekly expires_at = %v (found=%v), want %v", b, ok, wantYesterdayEnd)
	}
	if _, ok := fetchBooking(liisaFuture.ID); !ok {
		t.Errorf("other user's future booking should remain untouched")
	}

	// Verify audit logs attribute the cancellations and user deletion to admin with "for user \"matti\"".
	cur, err := env.db.Collection(auditLogCollectionName).Find(context.Background(), bson.M{})
	if err != nil {
		t.Fatalf("find audit logs: %v", err)
	}
	var logs []AuditLogEntry
	if err := cur.All(context.Background(), &logs); err != nil {
		t.Fatalf("decode audit logs: %v", err)
	}
	var sawUserDelete, sawOneOffCancel, sawWeeklyExpire bool
	for _, entry := range logs {
		if entry.UserID == "admin" && entry.Category == AuditCategoryUser && entry.Action == AuditActionDelete && entry.AssetID == "matti" && strings.Contains(entry.Message, "canceled 2 upcoming booking(s)") {
			sawUserDelete = true
		}
		if entry.UserID == "admin" && entry.Category == AuditCategoryBooking && entry.Action == AuditActionDelete && entry.AssetID == futureParent.ID.Hex() && strings.Contains(entry.Message, `due to user deletion for user "matti"`) {
			sawOneOffCancel = true
		}
		if entry.UserID == "admin" && entry.Category == AuditCategoryBooking && entry.Action == AuditActionUpdate && entry.AssetID == activeWeekly.ID.Hex() && strings.Contains(entry.Message, `due to user deletion for user "matti"`) {
			sawWeeklyExpire = true
		}
	}
	if !sawUserDelete || !sawOneOffCancel || !sawWeeklyExpire {
		t.Fatalf("missing expected audit entries: userDelete=%v oneOffCancel=%v weeklyExpire=%v",
			sawUserDelete, sawOneOffCancel, sawWeeklyExpire)
	}
}
