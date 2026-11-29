package main

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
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
	env.seedUser(User{Username: "matti", Name: "Matti"}, "oldpass123")

	matti := env.newClient()
	matti.login("matti", "oldpass123")

	// Too short password rejected.
	resp, body := matti.postJSON("/api/update_user_password", map[string]any{
		"current_password": "oldpass123",
		"new_password":     "123",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "short_password" {
		t.Fatalf("short password = (%d, %q)", resp.StatusCode, body)
	}

	// Missing current password rejected.
	resp, _ = matti.postJSON("/api/update_user_password", map[string]any{
		"new_password": "newpass123",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing current_password = %d, want 400", resp.StatusCode)
	}

	// Wrong current password rejected.
	resp, body = matti.postJSON("/api/update_user_password", map[string]any{
		"current_password": "wrongpass",
		"new_password":     "newpass123",
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "invalid_current_password" {
		t.Fatalf("wrong current_password = (%d, %q)", resp.StatusCode, body)
	}

	// Successful self password change.
	resp, body = matti.postJSON("/api/update_user_password", map[string]any{
		"current_password": "oldpass123",
		"new_password":     "newpass123",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("self password update = (%d, %s)", resp.StatusCode, body)
	}
	checkClient := env.newClient()
	checkClient.login("matti", "newpass123")

	// Admin resets another user's password without current_password.
	admin := env.newClient()
	admin.login("admin", "admin123")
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
