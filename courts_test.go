package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestCourtsCRUD(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	env.seedUser(User{Username: "matti", Name: "Matti", Level: "user"}, "password123")

	anon := env.newClient()
	user := env.newClient()
	user.login("matti", "password123")
	admin := env.newClient()
	admin.login("admin", "admin123")

	// Unauthenticated visitor is denied by default (public_calendar = false).
	resp, _ := anon.postJSON("/api/courts", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon courts status = %d, want 401", resp.StatusCode)
	}

	// Empty courts list returns [] for authenticated user.
	resp, body := user.postJSON("/api/courts", map[string]any{})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "[]" {
		t.Fatalf("empty courts = (%d, %q), want (200, [])", resp.StatusCode, body)
	}

	// Create first court.
	basePayload := func(id, name, group string) map[string]any {
		return map[string]any{
			"_id":                 id,
			"name":                name,
			"booking_text":        "Info for " + name,
			"max_booking_length":  2,
			"max_bookings":        4,
			"cancellation_period": 12,
			"week_days_open":      420,
			"week_days_close":     1320,
			"saturday_open":       480,
			"saturday_close":      1260,
			"sunday_open":         540,
			"sunday_close":        1200,
			"group":               group,
			"hour_precision":      true,
		}
	}

	resp, body = admin.postJSON("/api/save_court", basePayload("new", "Kenttä B", "Sisäkentät"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create court B = (%d, %s)", resp.StatusCode, body)
	}
	var createRes map[string]string
	if err := json.Unmarshal([]byte(body), &createRes); err != nil {
		t.Fatalf("decode save_court: %v", err)
	}
	courtBID := createRes["_id"]

	// Duplicate court name returns 400 already_exists.
	resp, body = admin.postJSON("/api/save_court", basePayload("new", "Kenttä B", "Sisäkentät"))
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "already_exists" {
		t.Fatalf("duplicate court = (%d, %q), want (400, already_exists)", resp.StatusCode, body)
	}

	// Create second court in same group and third court targeting first court.
	resp, body = admin.postJSON("/api/save_court", basePayload("new", "Kenttä A", "Sisäkentät"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create court A = (%d, %s)", resp.StatusCode, body)
	}
	var resA map[string]string
	_ = json.Unmarshal([]byte(body), &resA)
	courtAID := resA["_id"]

	hallPayload := basePayload("new", "Halli", "A-Ryhmä")
	hallPayload["targets"] = []string{courtAID, courtBID}
	resp, body = admin.postJSON("/api/save_court", hallPayload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create hall = (%d, %s)", resp.StatusCode, body)
	}

	// List courts is sorted by group then name.
	resp, body = user.postJSON("/api/courts", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list courts status = %d", resp.StatusCode)
	}
	var courts []Court
	if err := json.Unmarshal([]byte(body), &courts); err != nil {
		t.Fatalf("decode courts: %v", err)
	}
	if len(courts) != 3 || courts[0].Name != "Halli" || courts[1].Name != "Kenttä A" || courts[2].Name != "Kenttä B" {
		t.Fatalf("unexpected court order: %+v", courts)
	}
	if len(courts[0].Targets) != 2 {
		t.Fatalf("expected 2 targets on Halli, got %+v", courts[0].Targets)
	}

	// Fetch single court.
	resp, body = user.postJSON("/api/court", map[string]any{"_id": courtAID})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get court status = %d: %s", resp.StatusCode, body)
	}
	var gotCourt Court
	if err := json.Unmarshal([]byte(body), &gotCourt); err != nil {
		t.Fatalf("decode court: %v", err)
	}
	if gotCourt.Name != "Kenttä A" || !gotCourt.HourPrecision {
		t.Fatalf("unexpected court: %+v", gotCourt)
	}

	// Invalid / non-existent court lookups return 404.
	for _, id := range []any{"not-hex", bson.NewObjectID().Hex(), 12345} {
		resp, _ = user.postJSON("/api/court", map[string]any{"_id": id})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("get court(%v) status = %d, want 404", id, resp.StatusCode)
		}
	}

	// Update existing court.
	upd := basePayload(courtAID, "Kenttä A Updated", "Sisäkentät")
	resp, body = admin.postJSON("/api/save_court", upd)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update court status = %d: %s", resp.StatusCode, body)
	}

	// Update existing court to duplicate name returns 400 already_exists.
	updDup := basePayload(courtAID, "Kenttä B", "Sisäkentät")
	resp, body = admin.postJSON("/api/save_court", updDup)
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "already_exists" {
		t.Fatalf("update duplicate court = (%d, %q)", resp.StatusCode, body)
	}

	// Update invalid/non-existent court ID returns 404.
	for _, badID := range []string{"bad-hex", bson.NewObjectID().Hex()} {
		resp, _ = admin.postJSON("/api/save_court", basePayload(badID, "X", "G"))
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("update court(%s) status = %d, want 404", badID, resp.StatusCode)
		}
	}

	// Invalid target IDs / types on save_court.
	badTarget := basePayload("new", "BadTarget", "G")
	badTarget["targets"] = []string{"not-valid-hex"}
	resp, _ = admin.postJSON("/api/save_court", badTarget)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("invalid target hex status = %d, want 404", resp.StatusCode)
	}
	badTarget["targets"] = "not-array"
	resp, _ = admin.postJSON("/api/save_court", badTarget)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid target type status = %d, want 400", resp.StatusCode)
	}
	badTarget["targets"] = []any{123}
	resp, _ = admin.postJSON("/api/save_court", badTarget)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-string target element status = %d, want 400", resp.StatusCode)
	}

	// Invalid required field types on save_court return 400.
	for _, field := range []string{
		"_id", "name", "booking_text", "max_booking_length",
		"week_days_open", "week_days_close", "saturday_open", "saturday_close",
		"sunday_open", "sunday_close",
	} {
		p := basePayload("new", "TypeCheck", "G")
		if field == "_id" || field == "name" || field == "booking_text" {
			p[field] = 999
		} else {
			p[field] = "not-a-number"
		}
		resp, _ = admin.postJSON("/api/save_court", p)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad type for %s status = %d, want 400", field, resp.StatusCode)
		}
	}

	// Delete court, then deleting again returns 400.
	resp, body = admin.postJSON("/api/delete_court", map[string]any{"_id": courtBID})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete court status = %d: %s", resp.StatusCode, body)
	}
	resp, _ = admin.postJSON("/api/delete_court", map[string]any{"_id": courtBID})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete missing court status = %d, want 400", resp.StatusCode)
	}
	for _, badID := range []any{"bad-hex", 123} {
		resp, _ = admin.postJSON("/api/delete_court", map[string]any{"_id": badID})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("delete bad court(%v) status = %d, want 404", badID, resp.StatusCode)
		}
	}
}
