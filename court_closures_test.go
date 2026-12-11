package main

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestCourtClosuresCRUDAndValidation(t *testing.T) {
	env := newTestEnv(t)
	nowTime := time.Date(2026, 6, 10, 12, 0, 0, 0, env.loc)
	env.srv.now = func() time.Time { return nowTime }

	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	env.seedUser(User{
		Username:      "matti",
		Name:          "Matti",
		Email:         "matti@example.com",
		StreetAddress: "Tie 1",
		PostalCode:    "53100",
		PhoneNumber:   "040123",
		Level:         "user",
	}, "password123")

	c1 := env.seedCourt(Court{
		Name:             "Kenttä 1",
		MaxBookingLength: 2,
		MaxBookings:      4,
		WeekDaysOpen:     480,
		WeekDaysClose:    1200,
		SaturdayOpen:     480,
		SaturdayClose:    1200,
		SundayOpen:       480,
		SundayClose:      1200,
		Group:            "Ulkokentät",
	})
	c2 := env.seedCourt(Court{
		Name:             "Kenttä 2",
		MaxBookingLength: 2,
		MaxBookings:      4,
		WeekDaysOpen:     480,
		WeekDaysClose:    1200,
		SaturdayOpen:     480,
		SaturdayClose:    1200,
		SundayOpen:       480,
		SundayClose:      1200,
		Group:            "Ulkokentät",
	})

	anon := env.newClient()
	user := env.newClient()
	user.login("matti", "password123")
	admin := env.newClient()
	admin.login("admin", "admin123")

	// Unauthenticated visitor is blocked by default (public_calendar = false).
	resp, _ := anon.postJSON("/api/court_closures", map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon closures status = %d, want 401", resp.StatusCode)
	}

	// Empty list works for authenticated users.
	resp, body := user.postJSON("/api/court_closures", map[string]any{})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "[]" {
		t.Fatalf("empty closures = (%d, %q), want (200, [])", resp.StatusCode, body)
	}

	// Non-admin cannot save, query conflicts, or delete closures.
	resp, _ = user.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": "2026-06-10",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin save_court_closure = %d, want 401", resp.StatusCode)
	}
	resp, _ = user.postJSON("/api/court_closure_conflicts", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": "2026-06-10",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin court_closure_conflicts = %d, want 401", resp.StatusCode)
	}
	resp, _ = user.postJSON("/api/delete_court_closure", map[string]any{
		"_id": bson.NewObjectID().Hex(),
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin delete_court_closure = %d, want 401", resp.StatusCode)
	}

	// Reject past start_date on create.
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
		"start_date": "2026-06-09",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_closure_start_date" {
		t.Fatalf("past start_date = (%d, %q), want (400, invalid_closure_start_date)", resp.StatusCode, body)
	}

	// Reject end_date < start_date.
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": "2026-06-15",
		"end_date":   "2026-06-14",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_date_range" {
		t.Fatalf("end < start = (%d, %q), want (400, invalid_date_range)", resp.StatusCode, body)
	}

	// Reject empty court_ids, unknown court ID, bad date format.
	for _, payload := range []map[string]any{
		{"court_ids": []string{}, "start_date": "2026-06-10"},
		{"court_ids": "not-array", "start_date": "2026-06-10"},
		{"court_ids": []any{123}, "start_date": "2026-06-10"},
		{"court_ids": []string{"not-hex"}, "start_date": "2026-06-10"},
		{"court_ids": []string{c1.ID.Hex()}, "start_date": "2026-6-10"},
		{"court_ids": []string{c1.ID.Hex()}, "start_date": "2026-06-10", "end_date": 123},
		{"court_ids": []string{c1.ID.Hex()}, "start_date": "2026-06-10", "end_date": "bad"},
		{"court_ids": []string{c1.ID.Hex()}, "start_date": "2026-06-10", "cancel_booking_ids": "bad"},
	} {
		resp, _ = admin.postJSON("/api/save_court_closure", payload)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid payload %+v status = %d, want 400", payload, resp.StatusCode)
		}
	}

	resp, _ = admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{bson.NewObjectID().Hex()},
		"start_date": "2026-06-10",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown court_id status = %d, want 404", resp.StatusCode)
	}

	// Create open-ended future multi-court closure in one request (deduplicating court_ids).
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex(), c1.ID.Hex()},
		"start_date": "2026-06-15",
		"end_date":   nil,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create future closure = (%d, %s)", resp.StatusCode, body)
	}
	var futureClosure CourtClosure
	if err := json.Unmarshal([]byte(body), &futureClosure); err != nil {
		t.Fatalf("decode future closure: %v", err)
	}
	if len(futureClosure.CourtIDs) != 2 || futureClosure.StartDate != "2026-06-15" || futureClosure.EndDate != nil {
		t.Fatalf("unexpected future closure: %+v", futureClosure)
	}

	// Future closure CAN change start_date to another non-past date and set end_date.
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"_id":        futureClosure.ID.Hex(),
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
		"start_date": "2026-06-12",
		"end_date":   "2026-06-20",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update future closure = (%d, %s)", resp.StatusCode, body)
	}
	var updatedFuture CourtClosure
	_ = json.Unmarshal([]byte(body), &updatedFuture)
	if updatedFuture.StartDate != "2026-06-12" || updatedFuture.EndDate == nil || *updatedFuture.EndDate != "2026-06-20" {
		t.Fatalf("unexpected updated future closure: %+v", updatedFuture)
	}

	// Future closure CANNOT change start_date to a past date.
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"_id":        futureClosure.ID.Hex(),
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
		"start_date": "2026-06-09",
		"end_date":   "2026-06-20",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "invalid_closure_start_date" {
		t.Fatalf("future closure past start_date = (%d, %q), want (400, invalid_closure_start_date)", resp.StatusCode, body)
	}

	// Date-range filtering on POST /api/court_closures.
	resp, body = user.postJSON("/api/court_closures", map[string]any{
		"date_begin": "2026-06-10",
		"date_end":   "2026-06-11",
	})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "[]" {
		t.Fatalf("non-overlapping query = (%d, %q), want []", resp.StatusCode, body)
	}
	resp, body = user.postJSON("/api/court_closures", map[string]any{
		"date_begin": "2026-06-15",
		"date_end":   "2026-06-15",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overlapping query status = %d", resp.StatusCode)
	}
	var found []CourtClosure
	_ = json.Unmarshal([]byte(body), &found)
	if len(found) != 1 || found[0].ID != futureClosure.ID {
		t.Fatalf("overlapping query = %+v, want 1 closure", found)
	}

	// Invalid date filter parameters on /api/court_closures.
	resp, _ = user.postJSON("/api/court_closures", map[string]any{"date_begin": "2026-06-15"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing date_end status = %d, want 400", resp.StatusCode)
	}
	resp, _ = user.postJSON("/api/court_closures", map[string]any{"date_begin": "2026-06-20", "date_end": "2026-06-15"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("reversed range status = %d, want 400", resp.StatusCode)
	}

	// Advance time to 2026-06-15 so the closure is now active (start_date 2026-06-12 <= today).
	nowTime = time.Date(2026, 6, 15, 12, 0, 0, 0, env.loc)

	// Cannot modify start_date once closure is already in effect.
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"_id":        futureClosure.ID.Hex(),
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
		"start_date": "2026-06-16",
		"end_date":   "2026-06-20",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "closure_already_started" {
		t.Fatalf("change active start_date = (%d, %q), want (400, closure_already_started)", resp.StatusCode, body)
	}

	// CAN clear end_date or set end_date to yesterday (>= start_date) while keeping start_date unchanged.
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"_id":        futureClosure.ID.Hex(),
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
		"start_date": "2026-06-12",
		"end_date":   "",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear end_date on active closure = (%d, %s)", resp.StatusCode, body)
	}
	var clearedEnd CourtClosure
	_ = json.Unmarshal([]byte(body), &clearedEnd)
	if clearedEnd.EndDate != nil {
		t.Fatalf("expected nil end_date, got %v", *clearedEnd.EndDate)
	}

	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"_id":        futureClosure.ID.Hex(),
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
		"start_date": "2026-06-12",
		"end_date":   "2026-06-14",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set past end_date >= start_date on active closure = (%d, %s)", resp.StatusCode, body)
	}

	// Delete court c2 removes c2 from multi-court closure; deleting c1 removes the now-empty closure cleanly.
	resp, body = admin.postJSON("/api/delete_court", map[string]any{"_id": c2.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete c2 = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = user.postJSON("/api/court_closures", map[string]any{})
	_ = json.Unmarshal([]byte(body), &found)
	if len(found) != 1 || len(found[0].CourtIDs) != 1 || found[0].CourtIDs[0] != c1.ID {
		t.Fatalf("after deleting c2, closures = %+v, want only c1", found)
	}

	resp, body = admin.postJSON("/api/delete_court", map[string]any{"_id": c1.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete c1 = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = user.postJSON("/api/court_closures", map[string]any{})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "[]" {
		t.Fatalf("after deleting c1, closures = (%d, %q), want []", resp.StatusCode, body)
	}

	// Create and explicitly delete a closure.
	c3 := env.seedCourt(Court{Name: "Kenttä 3", WeekDaysOpen: 480, WeekDaysClose: 1200})
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{c3.ID.Hex()},
		"start_date": "2026-06-15",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create closure on c3 = (%d, %s)", resp.StatusCode, body)
	}
	var c3Closure CourtClosure
	_ = json.Unmarshal([]byte(body), &c3Closure)

	resp, body = admin.postJSON("/api/delete_court_closure", map[string]any{"_id": c3Closure.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete closure = (%d, %s)", resp.StatusCode, body)
	}
	resp, _ = admin.postJSON("/api/delete_court_closure", map[string]any{"_id": c3Closure.ID.Hex()})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("delete missing closure = %d, want 404", resp.StatusCode)
	}
}

func TestCourtClosureBlocksBookingsAndLinkedCourts(t *testing.T) {
	env := newTestEnv(t)
	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	env.seedUser(User{
		Username:      "matti",
		Name:          "Matti",
		Email:         "matti@example.com",
		StreetAddress: "Tie 1",
		PostalCode:    "53100",
		PhoneNumber:   "040123",
		Level:         "user",
	}, "password123")

	c1 := env.seedCourt(Court{
		Name:             "Kenttä 1",
		MaxBookingLength: 2,
		MaxBookings:      4,
		WeekDaysOpen:     480,
		WeekDaysClose:    1200,
		SaturdayOpen:     480,
		SaturdayClose:    1200,
		SundayOpen:       480,
		SundayClose:      1200,
	})
	c2 := env.seedCourt(Court{
		Name:             "Kenttä 2",
		MaxBookingLength: 2,
		MaxBookings:      4,
		WeekDaysOpen:     480,
		WeekDaysClose:    1200,
		SaturdayOpen:     480,
		SaturdayClose:    1200,
		SundayOpen:       480,
		SundayClose:      1200,
	})
	hall := env.seedCourt(Court{
		Name:             "Koko halli",
		MaxBookingLength: 2,
		MaxBookings:      4,
		WeekDaysOpen:     480,
		WeekDaysClose:    1200,
		SaturdayOpen:     480,
		SaturdayClose:    1200,
		SundayOpen:       480,
		SundayClose:      1200,
		Targets:          []bson.ObjectID{c1.ID, c2.ID},
	})

	admin := env.newClient()
	admin.login("admin", "admin123")
	user := env.newClient()
	user.login("matti", "password123")

	futureDate := func(days int) string {
		return time.Now().In(env.loc).AddDate(0, 0, days).Format(dateOnlyLayout)
	}
	closedDate := futureDate(3)
	openDate := futureDate(6)

	resp, body := admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": closedDate,
		"end_date":   futureDate(4),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create closure = (%d, %s)", resp.StatusCode, body)
	}

	// Direct booking on closed court is rejected for both user and admin.
	for _, client := range []*testClient{user, admin} {
		resp, body = client.postJSON("/api/book_court", map[string]any{
			"court_id":   c1.ID.Hex(),
			"date":       closedDate,
			"time_begin": 600,
			"time_end":   660,
			"recurring":  false,
		})
		if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_closed" {
			t.Fatalf("booking closed court = (%d, %q), want (400, court_closed)", resp.StatusCode, body)
		}
	}

	// Linked court targeting closed court is also rejected.
	resp, body = user.postJSON("/api/book_court", map[string]any{
		"court_id":   hall.ID.Hex(),
		"date":       closedDate,
		"time_begin": 600,
		"time_end":   660,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_closed" {
		t.Fatalf("booking linked hall = (%d, %q), want (400, court_closed)", resp.StatusCode, body)
	}

	// Unclosed sibling court c2 and openDate on c1 succeed.
	resp, body = user.postJSON("/api/book_court", map[string]any{
		"court_id":   c2.ID.Hex(),
		"date":       closedDate,
		"time_begin": 600,
		"time_end":   660,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("booking open sibling court = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = user.postJSON("/api/book_court", map[string]any{
		"court_id":   c1.ID.Hex(),
		"date":       openDate,
		"time_begin": 600,
		"time_end":   660,
		"recurring":  false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("booking c1 after closure end = (%d, %s)", resp.StatusCode, body)
	}
}

func TestCourtClosureConflictsAndCancellation(t *testing.T) {
	env := newTestEnv(t)
	nowTime := time.Date(2026, 6, 1, 8, 0, 0, 0, env.loc) // Monday 2026-06-01
	env.srv.now = func() time.Time { return nowTime }

	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	env.seedUser(User{Username: "matti", Name: "Matti", Level: "user"}, "password123")

	c1 := env.seedCourt(Court{
		Name:          "Kenttä 1",
		WeekDaysOpen:  480,
		WeekDaysClose: 1200,
		SaturdayOpen:  480,
		SaturdayClose: 1200,
		SundayOpen:    480,
		SundayClose:   1200,
	})
	c2 := env.seedCourt(Court{
		Name:          "Kenttä 2",
		WeekDaysOpen:  480,
		WeekDaysClose: 1200,
		SaturdayOpen:  480,
		SaturdayClose: 1200,
		SundayOpen:    480,
		SundayClose:   1200,
	})
	hall := env.seedCourt(Court{
		Name:          "Koko halli",
		WeekDaysOpen:  480,
		WeekDaysClose: 1200,
		SaturdayOpen:  480,
		SaturdayClose: 1200,
		SundayOpen:    480,
		SundayClose:   1200,
		Targets:       []bson.ObjectID{c1.ID, c2.ID},
	})

	mkTime := func(y int, m time.Month, d, h, min int) time.Time {
		return time.Date(y, m, d, h, min, 0, 0, env.loc)
	}

	// 1. One-off booking on c1 on 2026-06-03 (conflicts with 2026-06-02..2026-06-10).
	oneOffConflict := env.seedBooking(Booking{
		Username:  "matti",
		Title:     "Matti",
		CourtID:   c1.ID,
		Begin:     mkTime(2026, 6, 3, 10, 0),
		End:       mkTime(2026, 6, 3, 11, 0),
		CreatedAt: nowTime,
		WeekDay:   -1,
	})

	// 2. Unchecked one-off booking on c1 on 2026-06-04 (should remain untouched).
	oneOffKept := env.seedBooking(Booking{
		Username:  "matti",
		Title:     "Matti Kept",
		CourtID:   c1.ID,
		Begin:     mkTime(2026, 6, 4, 10, 0),
		End:       mkTime(2026, 6, 4, 11, 0),
		CreatedAt: nowTime,
		WeekDay:   -1,
	})

	// 3. Linked court booking on hall (with child on c1 & c2) on 2026-06-05 -> should appear ONCE as parent.
	hallBooking := env.seedBooking(Booking{
		Username:  "admin",
		Title:     "Turnaus",
		CourtID:   hall.ID,
		Begin:     mkTime(2026, 6, 5, 12, 0),
		End:       mkTime(2026, 6, 5, 14, 0),
		CreatedAt: nowTime,
		WeekDay:   -1,
	})
	env.seedBooking(Booking{
		Username:  "admin",
		Title:     "Turnaus",
		CourtID:   c1.ID,
		Begin:     mkTime(2026, 6, 5, 12, 0),
		End:       mkTime(2026, 6, 5, 14, 0),
		CreatedAt: nowTime,
		WeekDay:   -1,
		Parent:    &hallBooking.ID,
	})
	env.seedBooking(Booking{
		Username:  "admin",
		Title:     "Turnaus",
		CourtID:   c2.ID,
		Begin:     mkTime(2026, 6, 5, 12, 0),
		End:       mkTime(2026, 6, 5, 14, 0),
		CreatedAt: nowTime,
		WeekDay:   -1,
		Parent:    &hallBooking.ID,
	})

	// 4. Weekly recurring booking on c1 every Wednesday (started 2026-05-20).
	// Within 2026-06-02..2026-06-10, Wednesdays are 2026-06-03 and 2026-06-10 (2 occurrences).
	weeklyExisting := env.seedBooking(Booking{
		Username:  "admin",
		Title:     "Juniorit",
		CourtID:   c1.ID,
		Begin:     mkTime(2026, 5, 20, 18, 0),
		End:       mkTime(2026, 5, 20, 19, 0),
		CreatedAt: nowTime,
		WeekDay:   int(time.Wednesday),
	})

	// 5. Weekly recurring booking starting AFTER 2026-06-20 (no conflict with 2026-06-02..2026-06-10,
	//    but conflicts with an open-ended closure starting 2026-06-15).
	weeklyFuture := env.seedBooking(Booking{
		Username:  "admin",
		Title:     "Kesäryhmä",
		CourtID:   c1.ID,
		Begin:     mkTime(2026, 6, 22, 18, 0),
		End:       mkTime(2026, 6, 22, 19, 0),
		CreatedAt: nowTime,
		WeekDay:   int(time.Monday),
	})

	admin := env.newClient()
	admin.login("admin", "admin123")

	// Query conflicts for bounded closure 2026-06-02..2026-06-10 on c1.
	resp, body := admin.postJSON("/api/court_closure_conflicts", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": "2026-06-02",
		"end_date":   "2026-06-10",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("conflicts bounded = (%d, %s)", resp.StatusCode, body)
	}
	var conflicts []Booking
	if err := json.Unmarshal([]byte(body), &conflicts); err != nil {
		t.Fatalf("decode conflicts: %v", err)
	}
	if len(conflicts) != 4 {
		t.Fatalf("expected 4 conflicting bookings (oneOffConflict, oneOffKept, hallBooking parent, weeklyExisting), got %d: %+v", len(conflicts), conflicts)
	}

	// Save bounded closure canceling oneOffConflict, hallBooking, and weeklyExisting (leaving oneOffKept).
	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":          []string{c1.ID.Hex()},
		"start_date":         "2026-06-02",
		"end_date":           "2026-06-10",
		"cancel_booking_ids": []string{oneOffConflict.ID.Hex(), hallBooking.ID.Hex(), weeklyExisting.ID.Hex()},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save bounded closure with cancellations = (%d, %s)", resp.StatusCode, body)
	}

	ctx := context.Background()
	bookingsCol := env.db.Collection("bookings")

	// oneOffConflict and hallBooking (+ its children) must be deleted.
	if cnt, _ := bookingsCol.CountDocuments(ctx, bson.M{"_id": oneOffConflict.ID}); cnt != 0 {
		t.Fatal("expected oneOffConflict to be deleted")
	}
	if cnt, _ := bookingsCol.CountDocuments(ctx, bson.M{"$or": []bson.M{{"_id": hallBooking.ID}, {"parent": hallBooking.ID}}}); cnt != 0 {
		t.Fatalf("expected hallBooking and children to be deleted, found %d", cnt)
	}
	// oneOffKept must still exist.
	if cnt, _ := bookingsCol.CountDocuments(ctx, bson.M{"_id": oneOffKept.ID}); cnt != 1 {
		t.Fatal("expected oneOffKept to remain untouched")
	}
	// weeklyExisting must still exist with 2 occurrence cancellations (June 3 and June 10).
	var gotWeekly Booking
	if err := bookingsCol.FindOne(ctx, bson.M{"_id": weeklyExisting.ID}).Decode(&gotWeekly); err != nil {
		t.Fatalf("expected weeklyExisting to remain with cancellations: %v", err)
	}
	if len(gotWeekly.Cancellations) != 2 {
		t.Fatalf("expected 2 cancellations on weeklyExisting, got %d: %+v", len(gotWeekly.Cancellations), gotWeekly.Cancellations)
	}

	// Re-querying bounded conflicts should now return ONLY oneOffKept!
	resp, body = admin.postJSON("/api/court_closure_conflicts", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": "2026-06-02",
		"end_date":   "2026-06-10",
	})
	_ = json.Unmarshal([]byte(body), &conflicts)
	if len(conflicts) != 1 || conflicts[0].ID != oneOffKept.ID {
		t.Fatalf("expected only oneOffKept left in conflicts, got %+v", conflicts)
	}

	// Now test open-ended closure starting 2026-06-15:
	// Both weeklyExisting (started May 20 -> should get expires_at = 2026-06-14 23:59:59)
	// and weeklyFuture (starts June 22 -> should be deleted) conflict!
	resp, body = admin.postJSON("/api/court_closure_conflicts", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": "2026-06-15",
		"end_date":   nil,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("conflicts open-ended = (%d, %s)", resp.StatusCode, body)
	}
	_ = json.Unmarshal([]byte(body), &conflicts)
	if len(conflicts) != 2 {
		t.Fatalf("expected 2 conflicts for open-ended closure, got %d: %+v", len(conflicts), conflicts)
	}

	resp, body = admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":          []string{c1.ID.Hex()},
		"start_date":         "2026-06-15",
		"end_date":           nil,
		"cancel_booking_ids": []string{weeklyExisting.ID.Hex(), weeklyFuture.ID.Hex()},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save open-ended closure with cancellations = (%d, %s)", resp.StatusCode, body)
	}

	// weeklyFuture (starts >= start_date) must be deleted.
	if cnt, _ := bookingsCol.CountDocuments(ctx, bson.M{"_id": weeklyFuture.ID}); cnt != 0 {
		t.Fatal("expected weeklyFuture to be deleted")
	}
	// weeklyExisting (started < start_date) must have expires_at set to 2026-06-14 23:59:59 Helsinki.
	if err := bookingsCol.FindOne(ctx, bson.M{"_id": weeklyExisting.ID}).Decode(&gotWeekly); err != nil {
		t.Fatalf("fetch weeklyExisting: %v", err)
	}
	if gotWeekly.ExpiresAt == nil || gotWeekly.ExpiresAt.In(env.loc).Format(dateOnlyLayout) != "2026-06-14" {
		t.Fatalf("expected weeklyExisting expires_at on 2026-06-14, got %v", gotWeekly.ExpiresAt)
	}

	// Re-querying open-ended conflicts should now return empty!
	resp, body = admin.postJSON("/api/court_closure_conflicts", map[string]any{
		"court_ids":  []string{c1.ID.Hex()},
		"start_date": "2026-06-15",
		"end_date":   nil,
	})
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "[]" {
		t.Fatalf("expected 0 open-ended conflicts after cancellation, got (%d, %q)", resp.StatusCode, body)
	}
}

func TestStatisticsExcludesClosedCourtDays(t *testing.T) {
	env := newTestEnv(t)
	nowTime := time.Date(2026, 6, 1, 8, 0, 0, 0, env.loc)
	env.srv.now = func() time.Time { return nowTime }

	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	env.seedUser(User{Username: "matti", Name: "Matti", Level: "user"}, "password123")

	// Open 10:00-14:00 (4 hours/day) every day.
	c1 := env.seedCourt(Court{
		Name:          "Kenttä 1",
		WeekDaysOpen:  600,
		WeekDaysClose: 840,
		SaturdayOpen:  600,
		SaturdayClose: 840,
		SundayOpen:    600,
		SundayClose:   840,
	})
	c2 := env.seedCourt(Court{
		Name:          "Kenttä 2",
		WeekDaysOpen:  600,
		WeekDaysClose: 840,
		SaturdayOpen:  600,
		SaturdayClose: 840,
		SundayOpen:    600,
		SundayClose:   840,
	})

	// Close BOTH courts on 2026-06-02 (Tue) and 2026-06-03 (Wed).
	// Across Mon June 1 .. Thu June 4 (4 days):
	// - Open days = 2 (June 1, June 4)
	// - Available hours = 2 open days * 2 courts * 4h = 16h
	admin := env.newClient()
	admin.login("admin", "admin123")
	resp, body := admin.postJSON("/api/save_court_closure", map[string]any{
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
		"start_date": "2026-06-02",
		"end_date":   "2026-06-03",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create closure = (%d, %s)", resp.StatusCode, body)
	}

	// Add 1 one-off booking (2h) on June 1 on c1.
	env.seedBooking(Booking{
		Username:  "matti",
		Title:     "Matti",
		CourtID:   c1.ID,
		Begin:     time.Date(2026, 6, 1, 10, 0, 0, 0, env.loc),
		End:       time.Date(2026, 6, 1, 12, 0, 0, 0, env.loc),
		CreatedAt: nowTime,
		WeekDay:   -1,
	})
	// Add a weekly recurring booking on Tuesdays (June 2 is closed -> must be skipped!).
	customTrue := true
	env.seedBooking(Booking{
		Username:    "admin",
		Title:       "Valmennus",
		CustomTitle: &customTrue,
		CourtID:     c1.ID,
		Begin:       time.Date(2026, 5, 26, 10, 0, 0, 0, env.loc),
		End:         time.Date(2026, 5, 26, 12, 0, 0, 0, env.loc),
		CreatedAt:   nowTime,
		WeekDay:     int(time.Tuesday),
	})

	resp, body = admin.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-01",
		"date_end":   "2026-06-04",
		"court_ids":  []string{c1.ID.Hex(), c2.ID.Hex()},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("statistics = (%d, %s)", resp.StatusCode, body)
	}

	var stats StatisticsResponse
	if err := json.Unmarshal([]byte(body), &stats); err != nil {
		t.Fatalf("decode statistics: %v", err)
	}

	if stats.Summary.TotalDays != 4 {
		t.Fatalf("total_days = %d, want 4", stats.Summary.TotalDays)
	}
	if stats.Summary.OpenDays != 2 {
		t.Fatalf("open_days = %d, want 2", stats.Summary.OpenDays)
	}
	if math.Abs(stats.Summary.AvailableHours-16.0) > 1e-6 {
		t.Fatalf("available_hours = %v, want 16", stats.Summary.AvailableHours)
	}
	if stats.Summary.TotalBookings != 1 || stats.Summary.OrgBookings != 0 {
		t.Fatalf("bookings = (%d total, %d org), want (1, 0) since closed-day recurring booking skipped", stats.Summary.TotalBookings, stats.Summary.OrgBookings)
	}
	if math.Abs(stats.Summary.UtilizationRate-12.5) > 1e-6 {
		t.Fatalf("utilization_rate = %v, want 12.5 (2h / 16h)", stats.Summary.UtilizationRate)
	}
}
