package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func nextWeekdayDate(loc *time.Location, target time.Weekday, minDaysAhead int) string {
	d := time.Now().In(loc).AddDate(0, 0, minDaysAhead)
	for d.Weekday() != target {
		d = d.AddDate(0, 0, 1)
	}
	return d.Format("2006-01-02")
}

func TestBookingFlowConstraintsLinkedAndRecurring(t *testing.T) {
	env := newTestEnv(t)

	env.seedSettings(Settings{
		OpenRegistration: true,
		UserDetails: []CustomUserDetail{
			{Name: "Jäsenyystyyppi", Type: 1, Options: []string{"Aikuisjäsen", "Juniorijäsen"}},
			{Name: "Jäsennumero", Type: 0, Dependency: &UserDetailDependency{Name: "Jäsenyystyyppi", Value: "Aikuisjäsen"}},
		},
	})

	env.seedUser(User{
		Username: "admin", Name: "Ylläpitäjä", Email: "admin@lts.fi",
		StreetAddress: "Katu 1", PostalCode: "53100", PhoneNumber: "0401000000", Level: "admin",
	}, "admin123")
	env.seedUser(User{
		Username: "matti", Name: "Matti Meikäläinen", Email: "matti@example.fi",
		StreetAddress: "Tie 1", PostalCode: "53100", PhoneNumber: "0401234567",
		Custom: []CustomField{
			{Name: "Jäsenyystyyppi", Value: "Aikuisjäsen"},
			{Name: "Jäsennumero", Value: "LTS-101"},
		},
	}, "password123")
	env.seedUser(User{
		Username: "pekka", Name: "Pekka", Email: "pekka@example.fi",
		StreetAddress: "", PostalCode: "", PhoneNumber: "",
	}, "password123")
	env.seedUser(User{
		Username: "incomplete_custom", Name: "Custom", Email: "c@example.fi",
		StreetAddress: "Tie 2", PostalCode: "53100", PhoneNumber: "0400000000",
		Custom: []CustomField{
			{Name: "Jäsenyystyyppi", Value: "Aikuisjäsen"},
			// Missing dependent Jäsennumero!
		},
	}, "password123")

	court1 := env.seedCourt(Court{
		Name: "Kenttä 1", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 2, CancellationPeriod: 12,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 480, SaturdayClose: 1260,
		SundayOpen: 540, SundayClose: 1200,
	})
	court2 := env.seedCourt(Court{
		Name: "Kenttä 2", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 2, CancellationPeriod: 12,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 480, SaturdayClose: 1260,
		SundayOpen: 540, SundayClose: 1200,
	})
	hall := env.seedCourt(Court{
		Name: "Koko halli", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 2, CancellationPeriod: 24,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 480, SaturdayClose: 1260,
		SundayOpen: 540, SundayClose: 1200,
		Targets: []bson.ObjectID{court1.ID, court2.ID},
	})

	matti := env.newClient()
	matti.login("matti", "password123")
	pekka := env.newClient()
	pekka.login("pekka", "password123")
	incCustom := env.newClient()
	incCustom.login("incomplete_custom", "password123")
	admin := env.newClient()
	admin.login("admin", "admin123")

	wedDate := nextWeekdayDate(env.loc, time.Wednesday, 3)
	satDate := nextWeekdayDate(env.loc, time.Saturday, 3)
	sunDate := nextWeekdayDate(env.loc, time.Sunday, 3)

	// Users with incomplete profile or missing dependent custom field cannot book.
	resp, body := pekka.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": wedDate, "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "missing_user_details" {
		t.Fatalf("incomplete user book = (%d, %q)", resp.StatusCode, body)
	}
	resp, body = incCustom.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": wedDate, "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusUnauthorized || strings.TrimSpace(body) != "missing_user_details" {
		t.Fatalf("incomplete custom user book = (%d, %q)", resp.StatusCode, body)
	}

	// Regression test: zero-duration booking (begin == end) rejected.
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": wedDate, "time_begin": 600, "time_end": 600, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_unavailable" {
		t.Fatalf("zero duration book = (%d, %q)", resp.StatusCode, body)
	}

	// Past date booking rejected.
	pastDate := time.Now().In(env.loc).AddDate(0, 0, -2).Format("2006-01-02")
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": pastDate, "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_unavailable" {
		t.Fatalf("past date book = (%d, %q)", resp.StatusCode, body)
	}

	// Outside opening hours on Sunday rejected.
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": sunDate, "time_begin": 480, "time_end": 540, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_unavailable" {
		t.Fatalf("outside Sunday hours book = (%d, %q)", resp.StatusCode, body)
	}

	// Exceeding max_booking_length (3h > 2h) rejected for regular user.
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": wedDate, "time_begin": 600, "time_end": 780, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "max_booking_length_exceeded" {
		t.Fatalf("max_booking_length = (%d, %q)", resp.StatusCode, body)
	}

	// Valid bookings on Wednesday and Saturday (hits MaxBookings = 2 on court1).
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": wedDate, "time_begin": 600, "time_end": 660,
		"recurring": false, "extra_info": "Kaksinpeli",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid wed booking = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": satDate, "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid sat booking = (%d, %s)", resp.StatusCode, body)
	}

	// Overlapping booking rejected.
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": wedDate, "time_begin": 630, "time_end": 690, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_already_booked" {
		t.Fatalf("overlapping booking = (%d, %q)", resp.StatusCode, body)
	}

	// 3rd future booking on court1 hits max_bookings_exceeded.
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": sunDate, "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "max_bookings_exceeded" {
		t.Fatalf("max_bookings = (%d, %q)", resp.StatusCode, body)
	}

	// Booking Hall at overlapping time with court1 is blocked!
	resp, body = admin.postJSON("/api/book_court", map[string]any{
		"court_id": hall.ID.Hex(), "date": wedDate, "time_begin": 600, "time_end": 660,
		"recurring": false, "title": "Turnaus",
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_already_booked" {
		t.Fatalf("hall overlap with court1 = (%d, %q)", resp.StatusCode, body)
	}

	// Booking Hall at free time succeeds and creates parent + 2 child bookings (blocking court1 & court2).
	resp, body = admin.postJSON("/api/book_court", map[string]any{
		"court_id": hall.ID.Hex(), "date": wedDate, "time_begin": 720, "time_end": 900, // 3h allowed for admin!
		"recurring": false, "title": "Seuran turnaus",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin hall booking = (%d, %s)", resp.StatusCode, body)
	}

	// court2 is now blocked at 12:00-15:00 by the child booking from Hall.
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court2.ID.Hex(), "date": wedDate, "time_begin": 720, "time_end": 780, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_already_booked" {
		t.Fatalf("court2 blocked by hall = (%d, %q)", resp.StatusCode, body)
	}

	// Admin creates weekly recurring booking on court2.
	resp, body = admin.postJSON("/api/book_court", map[string]any{
		"court_id": court2.ID.Hex(), "date": wedDate, "time_begin": 1080, "time_end": 1140,
		"recurring": true, "title": "Juniorivalmennus",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin recurring booking = (%d, %s)", resp.StatusCode, body)
	}

	// Next week's Wednesday at 18:00-19:00 is blocked by the recurring booking!
	nextWedDate := nextWeekdayDate(env.loc, time.Wednesday, 10)
	resp, body = matti.postJSON("/api/book_court", map[string]any{
		"court_id": court2.ID.Hex(), "date": nextWedDate, "time_begin": 1080, "time_end": 1140, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(body) != "court_already_booked" {
		t.Fatalf("recurring overlap next week = (%d, %q)", resp.StatusCode, body)
	}

	// Invalid court_id and date errors.
	resp, _ = admin.postJSON("/api/book_court", map[string]any{
		"court_id": "invalid-hex", "date": wedDate, "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bad court_id = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/book_court", map[string]any{
		"court_id": bson.NewObjectID().Hex(), "date": wedDate, "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing court_id = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": "bad-date", "time_begin": 600, "time_end": 660, "recurring": false,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad date = %d, want 400", resp.StatusCode)
	}
}

func TestBookingsQueriesPaymentAndCancellation(t *testing.T) {
	env := newTestEnv(t)

	env.seedUser(User{Username: "admin", Name: "Admin", Level: "admin"}, "admin123")
	env.seedUser(User{Username: "matti", Name: "Matti", Email: "m@e.fi", StreetAddress: "T", PostalCode: "53100", PhoneNumber: "040"}, "password123")
	env.seedUser(User{Username: "liisa", Name: "Liisa", Email: "l@e.fi", StreetAddress: "T", PostalCode: "53100", PhoneNumber: "040"}, "password123")

	court1 := env.seedCourt(Court{
		Name: "Kenttä 1", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 5, CancellationPeriod: 12,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 420, SaturdayClose: 1320,
		SundayOpen: 420, SundayClose: 1320,
	})
	court2 := env.seedCourt(Court{
		Name: "Kenttä 2", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 5, CancellationPeriod: 12,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 420, SaturdayClose: 1320,
		SundayOpen: 420, SundayClose: 1320,
	})
	hall := env.seedCourt(Court{
		Name: "Halli", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 5, CancellationPeriod: 12,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 420, SaturdayClose: 1320,
		SundayOpen: 420, SundayClose: 1320,
		Targets: []bson.ObjectID{court1.ID, court2.ID},
	})

	futureDate := time.Now().In(env.loc).AddDate(0, 0, 5)
	futureDateStr := futureDate.Format("2006-01-02")
	nextWeekDateStr := futureDate.AddDate(0, 0, 7).Format("2006-01-02")

	bMatti := env.seedBooking(Booking{
		Username: "matti", Title: "Matti", CourtID: court1.ID,
		Begin:   time.Date(futureDate.Year(), futureDate.Month(), futureDate.Day(), 10, 0, 0, 0, env.loc),
		End:     time.Date(futureDate.Year(), futureDate.Month(), futureDate.Day(), 11, 0, 0, 0, env.loc),
		WeekDay: -1, ExtraInfo: "Matti peli",
	})
	bTooSoon := env.seedBooking(Booking{
		Username: "matti", Title: "Matti Soon", CourtID: court1.ID,
		Begin:   time.Now().In(env.loc).Add(2 * time.Hour),
		End:     time.Now().In(env.loc).Add(3 * time.Hour),
		WeekDay: -1,
	})
	bHallParent := env.seedBooking(Booking{
		Username: "admin", Title: "Turnaus", CourtID: hall.ID,
		Begin:   time.Date(futureDate.Year(), futureDate.Month(), futureDate.Day(), 12, 0, 0, 0, env.loc),
		End:     time.Date(futureDate.Year(), futureDate.Month(), futureDate.Day(), 13, 0, 0, 0, env.loc),
		WeekDay: -1,
	})
	env.seedBooking(Booking{
		Username: "admin", Title: "Turnaus", CourtID: court1.ID,
		Begin:   bHallParent.Begin,
		End:     bHallParent.End,
		WeekDay: -1, Parent: &bHallParent.ID,
	})
	bWeekly := env.seedBooking(Booking{
		Username: "admin", Title: "Vakio", CourtID: court2.ID,
		Begin:   time.Date(futureDate.Year(), futureDate.Month(), futureDate.Day(), 18, 0, 0, 0, env.loc),
		End:     time.Date(futureDate.Year(), futureDate.Month(), futureDate.Day(), 19, 0, 0, 0, env.loc),
		WeekDay: int(futureDate.Weekday()),
	})

	matti := env.newClient()
	matti.login("matti", "password123")
	liisa := env.newClient()
	liisa.login("liisa", "password123")
	admin := env.newClient()
	admin.login("admin", "admin123")

	// /api/booking permissions: owner OK, other user 404, admin OK, bad ID 404.
	resp, body := matti.postJSON("/api/booking", map[string]any{"_id": bMatti.ID.Hex()})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Matti peli") {
		t.Fatalf("matti get own booking = (%d, %s)", resp.StatusCode, body)
	}
	resp, _ = liisa.postJSON("/api/booking", map[string]any{"_id": bMatti.ID.Hex()})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("liisa get matti booking = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/booking", map[string]any{"_id": bMatti.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin get matti booking = %d, want 200", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/booking", map[string]any{"_id": "bad-hex"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bad booking id = %d, want 404", resp.StatusCode)
	}

	// /api/bookings: non-admin sees own username, other users' usernames stripped.
	resp, body = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "recurring": true, "sort_desc": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("matti bookings = (%d, %s)", resp.StatusCode, body)
	}
	var list []Booking
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("decode bookings: %v", err)
	}
	if len(list) != 4 {
		t.Fatalf("expected 4 bookings on futureDate, got %d", len(list))
	}
	for _, b := range list {
		if b.ID == bMatti.ID && b.Username != "matti" {
			t.Fatalf("expected own username visible, got %q", b.Username)
		}
		if b.ID == bHallParent.ID && b.Username != "" {
			t.Fatalf("expected other user's username stripped, got %q", b.Username)
		}
	}

	// Non-admin specifying username filter is rejected with 401.
	resp, _ = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "username": "admin",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin username filter = %d, want 401", resp.StatusCode)
	}

	// Admin filtering by username, court_id, booking_type (one-off / weekly).
	resp, body = admin.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr,
		"username": "matti", "court_id": court1.ID.Hex(), "booking_type": "one-off",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin filtered one-off = (%d, %s)", resp.StatusCode, body)
	}
	list = nil
	_ = json.Unmarshal([]byte(body), &list)
	if len(list) != 1 || list[0].ID != bMatti.ID {
		t.Fatalf("expected 1 matti booking, got %+v", list)
	}

	resp, body = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "my_bookings": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("my_bookings = (%d, %s)", resp.StatusCode, body)
	}
	list = nil
	_ = json.Unmarshal([]byte(body), &list)
	if len(list) != 1 {
		t.Fatalf("expected 1 my_bookings entry, got %d", len(list))
	}

	resp, body = admin.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "booking_type": "weekly",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("weekly bookings = (%d, %s)", resp.StatusCode, body)
	}
	list = nil
	_ = json.Unmarshal([]byte(body), &list)
	if len(list) != 1 || list[0].ID != bWeekly.ID {
		t.Fatalf("expected 1 weekly booking, got %+v", list)
	}

	// Invalid bookings query parameters.
	resp, _ = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": "bad", "date_end": futureDateStr,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad date_begin = %d, want 400", resp.StatusCode)
	}
	resp, _ = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": "bad",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad date_end = %d, want 400", resp.StatusCode)
	}
	resp, _ = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "booking_type": "monthly",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid booking_type = %d, want 400", resp.StatusCode)
	}
	resp, _ = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "court_id": "bad-hex",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("invalid court_id filter = %d, want 404", resp.StatusCode)
	}

	// Set payment type & expiry on weekly booking, then mark not_paid.
	resp, body = admin.postJSON("/api/set_booking_payment", map[string]any{
		"_id": bWeekly.ID.Hex(), "payment_type": "mobilepay", "expires_at": nextWeekDateStr,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set_booking_payment paid = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/booking", map[string]any{"_id": bWeekly.ID.Hex()})
	var updatedWeekly Booking
	_ = json.Unmarshal([]byte(body), &updatedWeekly)
	if updatedWeekly.PaymentType != "mobilepay" || updatedWeekly.PaidAt == nil || updatedWeekly.ExpiresAt == nil {
		t.Fatalf("expected payment_type, paid_at, expires_at set: %+v", updatedWeekly)
	}

	resp, body = admin.postJSON("/api/set_booking_payment", map[string]any{
		"_id": bWeekly.ID.Hex(), "payment_type": "not_paid",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set_booking_payment not_paid = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/booking", map[string]any{"_id": bWeekly.ID.Hex()})
	updatedWeekly = Booking{}
	_ = json.Unmarshal([]byte(body), &updatedWeekly)
	if updatedWeekly.PaymentType != "" || updatedWeekly.PaidAt != nil {
		t.Fatalf("expected payment cleared: %+v", updatedWeekly)
	}

	// set_booking_payment error cases.
	resp, _ = admin.postJSON("/api/set_booking_payment", map[string]any{
		"_id": "bad-hex", "payment_type": "cash",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("set_booking_payment bad hex = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/set_booking_payment", map[string]any{
		"_id": bson.NewObjectID().Hex(), "payment_type": "cash",
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("set_booking_payment missing = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/set_booking_payment", map[string]any{
		"_id": bWeekly.ID.Hex(), "payment_type": "cash", "expires_at": "invalid-date",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("set_booking_payment bad expires_at = %d, want 400", resp.StatusCode)
	}

	// Admin cancels single occurrence of weekly booking on nextWeekDateStr.
	resp, body = admin.postJSON("/api/cancel_booking", map[string]any{
		"_id": bWeekly.ID.Hex(), "date": nextWeekDateStr,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel single occurrence = (%d, %s)", resp.StatusCode, body)
	}
	// Weekly booking should NOT appear on nextWeekDateStr when querying with recurring=true.
	resp, body = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": nextWeekDateStr, "date_end": nextWeekDateStr, "recurring": true,
	})
	list = nil
	_ = json.Unmarshal([]byte(body), &list)
	if len(list) != 0 {
		t.Fatalf("expected cancelled weekly occurrence omitted, got %+v", list)
	}

	// Admin single-occurrence cancel error cases.
	resp, _ = admin.postJSON("/api/cancel_booking", map[string]any{
		"_id": bson.NewObjectID().Hex(), "date": nextWeekDateStr,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cancel missing occurrence = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/cancel_booking", map[string]any{
		"_id": bWeekly.ID.Hex(), "date": "bad-date",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cancel bad date = %d, want 400", resp.StatusCode)
	}

	// Regular user cannot cancel booking inside cancellation period or another user's booking.
	resp, _ = matti.postJSON("/api/cancel_booking", map[string]any{"_id": bTooSoon.ID.Hex()})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cancel inside cancellation period = %d, want 400", resp.StatusCode)
	}
	resp, _ = liisa.postJSON("/api/cancel_booking", map[string]any{"_id": bMatti.ID.Hex()})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("liisa cancel matti booking = %d, want 400", resp.StatusCode)
	}

	// Regular user cancels own future booking outside cancellation period -> OK.
	resp, body = matti.postJSON("/api/cancel_booking", map[string]any{"_id": bMatti.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("matti cancel future booking = (%d, %s)", resp.StatusCode, body)
	}

	// Admin cancels hall parent booking -> removes parent AND child!
	resp, body = admin.postJSON("/api/cancel_booking", map[string]any{"_id": bHallParent.ID.Hex()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin cancel hall booking = (%d, %s)", resp.StatusCode, body)
	}
	resp, body = admin.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "court_id": court1.ID.Hex(),
	})
	list = nil
	_ = json.Unmarshal([]byte(body), &list)
	if len(list) != 0 {
		t.Fatalf("expected child booking deleted with parent, still found %+v", list)
	}

	// Cancel invalid / missing booking IDs.
	resp, _ = admin.postJSON("/api/cancel_booking", map[string]any{"_id": "bad-hex"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cancel bad hex = %d, want 404", resp.StatusCode)
	}
	resp, _ = admin.postJSON("/api/cancel_booking", map[string]any{"_id": bson.NewObjectID().Hex()})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cancel missing booking = %d, want 404", resp.StatusCode)
	}
}

func TestBookingsPrivacyForNonAdmins(t *testing.T) {
	env := newTestEnv(t)

	env.seedUser(User{
		Username: "admin", Name: "Ylläpitäjä", Email: "admin@lts.fi",
		StreetAddress: "Katu 1", PostalCode: "53100", PhoneNumber: "0401000000", Level: "admin",
	}, "admin123")
	env.seedUser(User{
		Username: "matti", Name: "Matti Meikäläinen", Email: "matti@example.fi",
		StreetAddress: "Tie 1", PostalCode: "53100", PhoneNumber: "0401234567",
	}, "password123")
	env.seedUser(User{
		Username: "liisa", Name: "Liisa Virtanen", Email: "liisa@example.fi",
		StreetAddress: "Tie 2", PostalCode: "53100", PhoneNumber: "0407654321",
	}, "password123")

	court1 := env.seedCourt(Court{
		Name: "Kenttä 1", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 10, CancellationPeriod: 12,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 420, SaturdayClose: 1320,
		SundayOpen: 420, SundayClose: 1320,
	})
	court2 := env.seedCourt(Court{
		Name: "Kenttä 2", Group: "Sisäkentät",
		MaxBookingLength: 2, MaxBookings: 10, CancellationPeriod: 12,
		WeekDaysOpen: 420, WeekDaysClose: 1320,
		SaturdayOpen: 420, SaturdayClose: 1320,
		SundayOpen: 420, SundayClose: 1320,
	})

	anon := env.newClient()
	matti := env.newClient()
	matti.login("matti", "password123")
	liisa := env.newClient()
	liisa.login("liisa", "password123")
	admin := env.newClient()
	admin.login("admin", "admin123")

	day := time.Now().In(env.loc).AddDate(0, 0, 4)
	dateStr := day.Format("2006-01-02")

	// 1. Regular user books via API (even if they try to pass a custom title, it is ignored).
	resp, body := matti.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": dateStr, "time_begin": 480, "time_end": 540,
		"recurring": false, "title": "Spoofed Public Event",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("matti book = (%d, %s)", resp.StatusCode, body)
	}

	// 2. Another regular user books via API.
	resp, body = liisa.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": dateStr, "time_begin": 540, "time_end": 600,
		"recurring": false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("liisa book = (%d, %s)", resp.StatusCode, body)
	}

	// 3. Admin books with a custom title via API -> public.
	resp, body = admin.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": dateStr, "time_begin": 600, "time_end": 660,
		"recurring": false, "title": "Alakylä Open",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin custom title book = (%d, %s)", resp.StatusCode, body)
	}

	// 4. Admin books without a custom title (whitespace-only) via API -> uses admin name, hidden from non-admins.
	resp, body = admin.postJSON("/api/book_court", map[string]any{
		"court_id": court1.ID.Hex(), "date": dateStr, "time_begin": 660, "time_end": 720,
		"recurring": false, "title": "   ",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin personal book = (%d, %s)", resp.StatusCode, body)
	}

	// 5. Legacy bookings (CustomTitle == nil, as in pre-existing DB documents).
	legacyUserBooking := env.seedBooking(Booking{
		Username: "liisa", Title: "Liisa Virtanen", CourtID: court2.ID,
		Begin:   time.Date(day.Year(), day.Month(), day.Day(), 8, 0, 0, 0, env.loc),
		End:     time.Date(day.Year(), day.Month(), day.Day(), 9, 0, 0, 0, env.loc),
		WeekDay: -1,
	})
	legacyAdminCustom := env.seedBooking(Booking{
		Username: "admin", Title: "LTS nelinpeli", CourtID: court2.ID,
		Begin:   time.Date(day.Year(), day.Month(), day.Day(), 9, 0, 0, 0, env.loc),
		End:     time.Date(day.Year(), day.Month(), day.Day(), 10, 0, 0, 0, env.loc),
		WeekDay: -1,
	})
	legacyAdminPersonal := env.seedBooking(Booking{
		Username: "admin", Title: "Ylläpitäjä", CourtID: court2.ID,
		Begin:   time.Date(day.Year(), day.Month(), day.Day(), 10, 0, 0, 0, env.loc),
		End:     time.Date(day.Year(), day.Month(), day.Day(), 11, 0, 0, 0, env.loc),
		WeekDay: -1,
	})
	legacyDeletedUser := env.seedBooking(Booking{
		Username: "ghost", Title: "Poistettu Käyttäjä", CourtID: court2.ID,
		Begin:   time.Date(day.Year(), day.Month(), day.Day(), 11, 0, 0, 0, env.loc),
		End:     time.Date(day.Year(), day.Month(), day.Day(), 12, 0, 0, 0, env.loc),
		WeekDay: -1,
	})

	fetchBySlot := func(c *testClient) map[string]Booking {
		t.Helper()
		resp, body := c.postJSON("/api/bookings", map[string]any{
			"date_begin": dateStr, "date_end": dateStr, "recurring": true,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("get bookings = (%d, %s)", resp.StatusCode, body)
		}
		var list []Booking
		if err := json.Unmarshal([]byte(body), &list); err != nil {
			t.Fatalf("unmarshal bookings: %v", err)
		}
		byKey := make(map[string]Booking, len(list))
		for _, b := range list {
			key := b.CourtID.Hex() + "@" + b.Begin.In(env.loc).Format("15:04")
			byKey[key] = b
		}
		return byKey
	}

	c1MattiKey := court1.ID.Hex() + "@08:00"
	c1LiisaKey := court1.ID.Hex() + "@09:00"
	c1CustomKey := court1.ID.Hex() + "@10:00"
	c1AdminPersonalKey := court1.ID.Hex() + "@11:00"
	c2LegacyUserKey := legacyUserBooking.CourtID.Hex() + "@08:00"
	c2LegacyCustomKey := legacyAdminCustom.CourtID.Hex() + "@09:00"
	c2LegacyAdminPersonalKey := legacyAdminPersonal.CourtID.Hex() + "@10:00"
	c2LegacyDeletedKey := legacyDeletedUser.CourtID.Hex() + "@11:00"

	// Admin sees every username and every title.
	adminView := fetchBySlot(admin)
	if len(adminView) != 8 {
		t.Fatalf("adminView count = %d, want 8", len(adminView))
	}
	wantAdmin := map[string][2]string{
		c1MattiKey:               {"matti", "Matti Meikäläinen"},
		c1LiisaKey:               {"liisa", "Liisa Virtanen"},
		c1CustomKey:              {"admin", "Alakylä Open"},
		c1AdminPersonalKey:       {"admin", "Ylläpitäjä"},
		c2LegacyUserKey:          {"liisa", "Liisa Virtanen"},
		c2LegacyCustomKey:        {"admin", "LTS nelinpeli"},
		c2LegacyAdminPersonalKey: {"admin", "Ylläpitäjä"},
		c2LegacyDeletedKey:       {"ghost", "Poistettu Käyttäjä"},
	}
	for k, want := range wantAdmin {
		got := adminView[k]
		if got.Username != want[0] || got.Title != want[1] {
			t.Errorf("admin[%s] = (%q, %q), want (%q, %q)", k, got.Username, got.Title, want[0], want[1])
		}
	}

	// Regular user (matti) sees own booking + public custom titles; other users' names are hidden.
	mattiView := fetchBySlot(matti)
	wantMatti := map[string][2]string{
		c1MattiKey:               {"matti", "Matti Meikäläinen"},
		c1LiisaKey:               {"", ""},
		c1CustomKey:              {"", "Alakylä Open"},
		c1AdminPersonalKey:       {"", ""},
		c2LegacyUserKey:          {"", ""},
		c2LegacyCustomKey:        {"", "LTS nelinpeli"},
		c2LegacyAdminPersonalKey: {"", ""},
		c2LegacyDeletedKey:       {"", ""},
	}
	for k, want := range wantMatti {
		got := mattiView[k]
		if got.Username != want[0] || got.Title != want[1] {
			t.Errorf("matti[%s] = (%q, %q), want (%q, %q)", k, got.Username, got.Title, want[0], want[1])
		}
	}

	// Anonymous visitor is denied by default when public_calendar is false.
	resp, _ = anon.postJSON("/api/bookings", map[string]any{
		"date_begin": dateStr, "date_end": dateStr, "recurring": true,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon bookings when private = %d, want 401", resp.StatusCode)
	}

	// When public_calendar is enabled, anonymous visitor sees only public custom titles; all personal names and usernames are hidden.
	if _, err := env.db.Collection("settings").InsertOne(context.Background(), bson.M{
		"_id":             bson.NewObjectID(),
		"public_calendar": true,
	}); err != nil {
		t.Fatalf("enable public_calendar: %v", err)
	}
	anonView := fetchBySlot(anon)
	wantAnon := map[string][2]string{
		c1MattiKey:               {"", ""},
		c1LiisaKey:               {"", ""},
		c1CustomKey:              {"", "Alakylä Open"},
		c1AdminPersonalKey:       {"", ""},
		c2LegacyUserKey:          {"", ""},
		c2LegacyCustomKey:        {"", "LTS nelinpeli"},
		c2LegacyAdminPersonalKey: {"", ""},
		c2LegacyDeletedKey:       {"", ""},
	}
	for k, want := range wantAnon {
		got := anonView[k]
		if got.Username != want[0] || got.Title != want[1] {
			t.Errorf("anon[%s] = (%q, %q), want (%q, %q)", k, got.Username, got.Title, want[0], want[1])
		}
	}
}

func TestBookingsCursorPagination(t *testing.T) {
	env := newTestEnv(t)

	env.seedUser(User{Username: "admin", Name: "Ylläpitäjä", Level: "admin"}, "admin123")
	env.seedUser(User{Username: "matti", Name: "Matti Meikäläinen", Level: "user"}, "password123")
	env.seedUser(User{Username: "liisa", Name: "Liisa Virtanen", Level: "user"}, "password123")

	court1 := env.seedCourt(Court{Name: "Kenttä 1"})
	court2 := env.seedCourt(Court{Name: "Kenttä 2"})

	mkTime := func(day, hour int) time.Time {
		return time.Date(2026, time.May, day, hour, 0, 0, 0, env.loc)
	}
	boolPtr := func(v bool) *bool { return &v }

	// Deterministic ObjectIDs so tie-breaking on identical begin timestamps is predictable.
	idA, _ := bson.ObjectIDFromHex("660000000000000000000001")
	idB, _ := bson.ObjectIDFromHex("660000000000000000000002")
	idC, _ := bson.ObjectIDFromHex("660000000000000000000003")
	idD, _ := bson.ObjectIDFromHex("660000000000000000000004")
	idE, _ := bson.ObjectIDFromHex("660000000000000000000005")
	idF, _ := bson.ObjectIDFromHex("660000000000000000000006")
	idWeekly, _ := bson.ObjectIDFromHex("660000000000000000000007")

	// Seed 6 one-off bookings where 3 share the exact same begin timestamp (day 2, 12:00)
	// so cursor boundaries split across equal-begin ties.
	// Descending (begin, _id) order: F, E, D, C, B, A.
	paidAt := mkTime(2, 11)
	env.seedBooking(Booking{
		ID: idA, Username: "matti", Title: "Matti Meikäläinen", CustomTitle: boolPtr(false),
		CourtID: court1.ID, Begin: mkTime(1, 10), End: mkTime(1, 11), WeekDay: -1,
	})
	env.seedBooking(Booking{
		ID: idB, Username: "liisa", Title: "Liisa Virtanen", CustomTitle: boolPtr(false),
		CourtID: court1.ID, Begin: mkTime(2, 12), End: mkTime(2, 13), WeekDay: -1,
	})
	env.seedBooking(Booking{
		ID: idC, Username: "matti", Title: "Matti Meikäläinen", CustomTitle: boolPtr(false),
		CourtID: court2.ID, Begin: mkTime(2, 12), End: mkTime(2, 13), WeekDay: -1,
		PaidAt: &paidAt, PaymentType: "cash",
	})
	env.seedBooking(Booking{
		ID: idD, Username: "admin", Title: "Juniorivalmennus", CustomTitle: boolPtr(true),
		CourtID: court1.ID, Begin: mkTime(2, 12), End: mkTime(2, 13), WeekDay: -1,
	})
	env.seedBooking(Booking{
		ID: idE, Username: "liisa", Title: "Liisa Virtanen", CustomTitle: boolPtr(false),
		CourtID: court2.ID, Begin: mkTime(3, 14), End: mkTime(3, 15), WeekDay: -1,
	})
	env.seedBooking(Booking{
		ID: idF, Username: "matti", Title: "Matti Meikäläinen", CustomTitle: boolPtr(false),
		CourtID: court1.ID, Begin: mkTime(4, 16), End: mkTime(4, 17), WeekDay: -1,
	})
	// Weekly booking in range should be excluded when booking_type=one-off.
	env.seedBooking(Booking{
		ID: idWeekly, Username: "admin", Title: "Vakiovuoro", CustomTitle: boolPtr(true),
		CourtID: court1.ID, Begin: mkTime(2, 18), End: mkTime(2, 19), WeekDay: int(time.Saturday),
	})

	admin := env.newClient()
	admin.login("admin", "admin123")
	matti := env.newClient()
	matti.login("matti", "password123")

	fetchPage := func(c *testClient, path string) (testResponse, BookingsPageResponse) {
		t.Helper()
		resp, body := c.get(path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = (%d, %s)", path, resp.StatusCode, body)
		}
		var page BookingsPageResponse
		if err := json.Unmarshal([]byte(body), &page); err != nil {
			t.Fatalf("decode page from %s: %v", path, err)
		}
		return resp, page
	}

	pageIDs := func(p BookingsPageResponse) []bson.ObjectID {
		ids := make([]bson.ObjectID, len(p.Bookings))
		for i, b := range p.Bookings {
			ids[i] = b.ID
		}
		return ids
	}

	assertIDs := func(label string, got, want []bson.ObjectID) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: len=%d (%v), want len=%d (%v)", label, len(got), got, len(want), want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s[%d] = %s, want %s (full got=%v)", label, i, got[i].Hex(), want[i].Hex(), got)
			}
		}
	}

	// Descending pagination with limit=2 across exact multiple (6 items -> 3 pages: [F,E], [D,C], [B,A]).
	// Notice page 2 ends at C (day 2 12:00) and page 3 starts at B (day 2 12:00) — exact tie boundary!
	startDesc := "/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&booking_type=one-off&sort_desc=true&limit=2"
	r1, p1 := fetchPage(admin, startDesc)
	assertIDs("desc page 1", pageIDs(p1), []bson.ObjectID{idF, idE})
	if !p1.HasNext || p1.HasPrev || p1.Links.Next == "" || p1.Links.Prev != "" {
		t.Fatalf("desc page 1 meta unexpected: %+v", p1)
	}
	if linkHdr := r1.Header.Get("Link"); !strings.Contains(linkHdr, `rel="next"`) || strings.Contains(linkHdr, `rel="prev"`) {
		t.Fatalf("desc page 1 Link header = %q", linkHdr)
	}

	r2, p2 := fetchPage(admin, p1.Links.Next)
	assertIDs("desc page 2", pageIDs(p2), []bson.ObjectID{idD, idC})
	if !p2.HasNext || !p2.HasPrev || p2.Links.Next == "" || p2.Links.Prev == "" {
		t.Fatalf("desc page 2 meta unexpected: %+v", p2)
	}
	if linkHdr := r2.Header.Get("Link"); !strings.Contains(linkHdr, `rel="prev"`) || !strings.Contains(linkHdr, `rel="next"`) {
		t.Fatalf("desc page 2 Link header = %q", linkHdr)
	}
	// Admin fields (paid_at, payment_type) are preserved.
	if p2.Bookings[1].PaymentType != "cash" || p2.Bookings[1].PaidAt == nil {
		t.Fatalf("expected admin payment fields on idC, got %+v", p2.Bookings[1])
	}

	r3, p3 := fetchPage(admin, p2.Links.Next)
	assertIDs("desc page 3", pageIDs(p3), []bson.ObjectID{idB, idA})
	if p3.HasNext || !p3.HasPrev || p3.Links.Next != "" || p3.Links.Prev == "" {
		t.Fatalf("desc page 3 meta unexpected: %+v", p3)
	}
	if linkHdr := r3.Header.Get("Link"); !strings.Contains(linkHdr, `rel="prev"`) || strings.Contains(linkHdr, `rel="next"`) {
		t.Fatalf("desc page 3 Link header = %q", linkHdr)
	}

	// Traverse backward using cursor prev links: page 3 -> page 2 -> page 1.
	_, p2Back := fetchPage(admin, p3.Links.Prev)
	assertIDs("desc back page 2", pageIDs(p2Back), []bson.ObjectID{idD, idC})
	if !p2Back.HasNext || !p2Back.HasPrev {
		t.Fatalf("desc back page 2 meta unexpected: %+v", p2Back)
	}

	_, p1Back := fetchPage(admin, p2Back.Links.Prev)
	assertIDs("desc back page 1", pageIDs(p1Back), []bson.ObjectID{idF, idE})
	if !p1Back.HasNext || p1Back.HasPrev || p1Back.Links.Prev != "" {
		t.Fatalf("desc back page 1 meta unexpected: %+v", p1Back)
	}

	// Ascending pagination with limit=4 -> page 1: [A,B,C,D], page 2: [E,F], then back -> [A,B,C,D].
	startAsc := "/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&booking_type=one-off&limit=4"
	_, a1 := fetchPage(admin, startAsc)
	assertIDs("asc page 1", pageIDs(a1), []bson.ObjectID{idA, idB, idC, idD})
	if !a1.HasNext || a1.HasPrev {
		t.Fatalf("asc page 1 meta unexpected: %+v", a1)
	}

	_, a2 := fetchPage(admin, a1.Links.Next)
	assertIDs("asc page 2", pageIDs(a2), []bson.ObjectID{idE, idF})
	if a2.HasNext || !a2.HasPrev {
		t.Fatalf("asc page 2 meta unexpected: %+v", a2)
	}

	_, a1Back := fetchPage(admin, a2.Links.Prev)
	assertIDs("asc back page 1", pageIDs(a1Back), []bson.ObjectID{idA, idB, idC, idD})
	if !a1Back.HasNext || a1Back.HasPrev {
		t.Fatalf("asc back page 1 meta unexpected: %+v", a1Back)
	}

	// Empty date range returns empty list and no Link header.
	rEmpty, pEmpty := fetchPage(admin, "/api/bookings?date_begin=2026-06-01&date_end=2026-06-05&booking_type=one-off")
	if len(pEmpty.Bookings) != 0 || pEmpty.HasNext || pEmpty.HasPrev || pEmpty.Limit != defaultPageSize {
		t.Fatalf("empty range unexpected: %+v", pEmpty)
	}
	if linkHdr := rEmpty.Header.Get("Link"); linkHdr != "" {
		t.Fatalf("expected empty Link header, got %q", linkHdr)
	}

	// Filter preservation across links (court_id + username).
	filteredURL := "/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&booking_type=one-off&sort_desc=true&limit=1&username=matti&court_id=" + court1.ID.Hex()
	_, f1 := fetchPage(admin, filteredURL)
	assertIDs("filtered page 1", pageIDs(f1), []bson.ObjectID{idF})
	if !f1.HasNext || !strings.Contains(f1.Links.Next, "username=matti") || !strings.Contains(f1.Links.Next, "court_id="+court1.ID.Hex()) {
		t.Fatalf("filtered next link missing filters: %+v", f1)
	}
	_, f2 := fetchPage(admin, f1.Links.Next)
	assertIDs("filtered page 2", pageIDs(f2), []bson.ObjectID{idA})
	if f2.HasNext || !f2.HasPrev {
		t.Fatalf("filtered page 2 meta unexpected: %+v", f2)
	}

	// Paid / unpaid filtering (including both explicit paid_at: null and omitted paid_at) and link preservation.
	if _, err := env.db.Collection("bookings").UpdateOne(
		context.Background(),
		bson.M{"_id": idA},
		bson.M{"$unset": bson.M{"paid_at": ""}},
	); err != nil {
		t.Fatalf("unset paid_at on idA: %v", err)
	}
	_, paidPage := fetchPage(admin, "/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&booking_type=one-off&sort_desc=true&paid=true")
	assertIDs("paid=true", pageIDs(paidPage), []bson.ObjectID{idC})
	if paidPage.HasNext || paidPage.HasPrev {
		t.Fatalf("paid=true meta unexpected: %+v", paidPage)
	}

	_, unpaid1 := fetchPage(admin, "/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&booking_type=one-off&sort_desc=true&limit=3&paid=false")
	assertIDs("paid=false page 1", pageIDs(unpaid1), []bson.ObjectID{idF, idE, idD})
	if !unpaid1.HasNext || unpaid1.HasPrev || !strings.Contains(unpaid1.Links.Next, "paid=false") {
		t.Fatalf("paid=false page 1 meta unexpected: %+v", unpaid1)
	}
	_, unpaid2 := fetchPage(admin, unpaid1.Links.Next)
	assertIDs("paid=false page 2", pageIDs(unpaid2), []bson.ObjectID{idB, idA})
	if unpaid2.HasNext || !unpaid2.HasPrev || !strings.Contains(unpaid2.Links.Prev, "paid=false") {
		t.Fatalf("paid=false page 2 meta unexpected: %+v", unpaid2)
	}

	// Combined filters: court_id + username + paid.
	_, combinedPaid := fetchPage(admin, "/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&booking_type=one-off&username=matti&paid=true&court_id="+court2.ID.Hex())
	assertIDs("combined paid=true", pageIDs(combinedPaid), []bson.ObjectID{idC})
	_, combinedUnpaid := fetchPage(admin, "/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&booking_type=one-off&username=matti&paid=false&court_id="+court1.ID.Hex())
	assertIDs("combined paid=false", pageIDs(combinedUnpaid), []bson.ObjectID{idA, idF})

	// POST /api/bookings also honors paid filter for admins.
	postResp, postBody := admin.postJSON("/api/bookings", map[string]any{
		"date_begin": "2026-05-01", "date_end": "2026-05-05", "booking_type": "one-off", "paid": true,
	})
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/bookings paid=true = (%d, %s)", postResp.StatusCode, postBody)
	}
	var postPaidList []Booking
	if err := json.Unmarshal([]byte(postBody), &postPaidList); err != nil {
		t.Fatalf("decode POST paid=true bookings: %v", err)
	}
	if len(postPaidList) != 1 || postPaidList[0].ID != idC {
		t.Fatalf("POST paid=true expected [idC], got %+v", postPaidList)
	}

	// Optional date range + exclude_children + my_bookings pagination (used by My Bookings and User Details).
	idChild, _ := bson.ObjectIDFromHex("660000000000000000000008")
	env.seedBooking(Booking{
		ID: idChild, Username: "matti", Title: "Matti Meikäläinen", CustomTitle: boolPtr(false),
		CourtID: court2.ID, Begin: mkTime(4, 16), End: mkTime(4, 17), WeekDay: -1, Parent: &idF,
	})
	_, u1 := fetchPage(matti, "/api/bookings?my_bookings=true&booking_type=one-off&exclude_children=true&sort_desc=true&limit=2")
	assertIDs("my_bookings page 1", pageIDs(u1), []bson.ObjectID{idF, idC})
	if !u1.HasNext || u1.HasPrev || !strings.Contains(u1.Links.Next, "my_bookings=true") || !strings.Contains(u1.Links.Next, "exclude_children=true") || strings.Contains(u1.Links.Next, "date_begin") {
		t.Fatalf("my_bookings page 1 meta unexpected: %+v", u1)
	}
	_, u2 := fetchPage(matti, u1.Links.Next)
	assertIDs("my_bookings page 2", pageIDs(u2), []bson.ObjectID{idA})
	if u2.HasNext || !u2.HasPrev {
		t.Fatalf("my_bookings page 2 meta unexpected: %+v", u2)
	}
	_, u1Back := fetchPage(matti, u2.Links.Prev)
	assertIDs("my_bookings back page 1", pageIDs(u1Back), []bson.ObjectID{idF, idC})
	if !u1Back.HasNext || u1Back.HasPrev {
		t.Fatalf("my_bookings back page 1 meta unexpected: %+v", u1Back)
	}

	// Admin querying all bookings of a specific user without date bounds, excluding child rows.
	_, userAll1 := fetchPage(admin, "/api/bookings?username=matti&exclude_children=true&sort_desc=true&limit=2")
	assertIDs("user bookings page 1", pageIDs(userAll1), []bson.ObjectID{idF, idC})
	_, userAll2 := fetchPage(admin, userAll1.Links.Next)
	assertIDs("user bookings page 2", pageIDs(userAll2), []bson.ObjectID{idA})

	// Non-admin redaction & username / paid / anonymous my_bookings restriction.
	_, nonAdminPage := fetchPage(matti, "/api/bookings?date_begin=2026-05-02&date_end=2026-05-02&booking_type=one-off&sort_desc=true&limit=10")
	assertIDs("non-admin day 2", pageIDs(nonAdminPage), []bson.ObjectID{idD, idC, idB})
	if nonAdminPage.Bookings[0].Title != "Juniorivalmennus" || nonAdminPage.Bookings[0].Username != "" {
		t.Fatalf("expected custom title visible & username stripped on idD, got %+v", nonAdminPage.Bookings[0])
	}
	if nonAdminPage.Bookings[1].Title != "Matti Meikäläinen" || nonAdminPage.Bookings[1].Username != "matti" {
		t.Fatalf("expected own booking visible on idC, got %+v", nonAdminPage.Bookings[1])
	}
	if nonAdminPage.Bookings[2].Title != "" || nonAdminPage.Bookings[2].Username != "" {
		t.Fatalf("expected other user redacted on idB, got %+v", nonAdminPage.Bookings[2])
	}

	resp, _ := matti.get("/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&username=liisa")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin username filter = %d, want 401", resp.StatusCode)
	}
	resp, _ = matti.get("/api/bookings?date_begin=2026-05-01&date_end=2026-05-05&paid=true")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin paid filter = %d, want 401", resp.StatusCode)
	}
	resp, _ = matti.postJSON("/api/bookings", map[string]any{
		"date_begin": "2026-05-01", "date_end": "2026-05-05", "paid": false,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin POST paid filter = %d, want 401", resp.StatusCode)
	}
	anon := env.newClient()
	resp, _ = anon.get("/api/bookings?my_bookings=true")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous my_bookings = %d, want 401", resp.StatusCode)
	}

	// Validation error cases.
	badRequests := []struct {
		name   string
		query  string
		status int
	}{
		{"invalid limit zero", "date_begin=2026-05-01&date_end=2026-05-05&limit=0", http.StatusBadRequest},
		{"invalid limit too large", "date_begin=2026-05-01&date_end=2026-05-05&limit=101", http.StatusBadRequest},
		{"invalid limit non-numeric", "date_begin=2026-05-01&date_end=2026-05-05&limit=abc", http.StatusBadRequest},
		{"both after and before", "date_begin=2026-05-01&date_end=2026-05-05&after=" + url.QueryEscape(p1.NextCursor) + "&before=" + url.QueryEscape(p1.NextCursor), http.StatusBadRequest},
		{"malformed base64 cursor", "date_begin=2026-05-01&date_end=2026-05-05&after=!!!notbase64!!!", http.StatusBadRequest},
		{"malformed json cursor", "date_begin=2026-05-01&date_end=2026-05-05&after=bm90LWpzb24", http.StatusBadRequest},
		{"bad objectid in cursor", "date_begin=2026-05-01&date_end=2026-05-05&before=eyJiIjoxLCJpIjoiYmFkIn0", http.StatusBadRequest},
		{"missing date_end", "date_begin=2026-05-01", http.StatusBadRequest},
		{"missing date_begin", "date_end=2026-05-05", http.StatusBadRequest},
		{"recurring without date range", "recurring=true", http.StatusBadRequest},
		{"invalid paid value", "date_begin=2026-05-01&date_end=2026-05-05&paid=maybe", http.StatusBadRequest},
		{"empty paid value", "date_begin=2026-05-01&date_end=2026-05-05&paid=", http.StatusBadRequest},
	}
	for _, tc := range badRequests {
		resp, body := admin.get("/api/bookings?" + tc.query)
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status = %d (body=%q), want %d", tc.name, resp.StatusCode, body, tc.status)
		}
	}
}

func TestBookingsCursorPaginationIndexPlan(t *testing.T) {
	env := newTestEnv(t)
	court := env.seedCourt(Court{Name: "Kenttä 1"})

	for i := range 40 {
		begin := time.Date(2026, time.July, 1, 8, 0, 0, 0, env.loc).Add(time.Duration(i) * time.Hour)
		env.seedBooking(Booking{
			Username: "matti",
			Title:    "Matti",
			CourtID:  court.ID,
			Begin:    begin,
			End:      begin.Add(time.Hour),
			WeekDay:  -1,
		})
	}

	assertIndexPlan := func(name string, filter bson.M, sort bson.D, wantIndex string) {
		t.Helper()
		cmd := bson.D{
			{Key: "explain", Value: bson.D{
				{Key: "find", Value: "bookings"},
				{Key: "filter", Value: filter},
				{Key: "sort", Value: sort},
				{Key: "limit", Value: 11},
			}},
			{Key: "verbosity", Value: "executionStats"},
		}

		var explainResult struct {
			ExecutionStats struct {
				NReturned         int64  `bson:"nReturned"`
				TotalKeysExamined int64  `bson:"totalKeysExamined"`
				TotalDocsExamined int64  `bson:"totalDocsExamined"`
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

	// 1. All Bookings date-range query uses begin_-1__id_-1.
	qRange := &bookingsQuerySpec{
		find: bson.M{
			"begin":   bson.M{"$gte": time.Date(2026, time.July, 1, 0, 0, 0, 0, env.loc), "$lte": time.Date(2026, time.July, 10, 23, 59, 59, 0, env.loc)},
			"end":     bson.M{"$lte": time.Date(2026, time.July, 10, 23, 59, 59, 0, env.loc)},
			"weekday": bson.M{"$in": []any{nil, false, -1}},
		},
		hasDateRange: true,
		rangeBegin:   time.Date(2026, time.July, 1, 0, 0, 0, 0, env.loc),
		rangeEnd:     time.Date(2026, time.July, 10, 23, 59, 59, 0, env.loc),
	}
	cursor := decodedBookingCursor{
		begin: time.Date(2026, time.July, 2, 0, 0, 0, 0, env.loc),
		id:    bson.NewObjectID(),
	}
	assertIndexPlan(
		"date-range desc",
		buildCursorFilter(qRange, cursor, -1),
		bson.D{{Key: "begin", Value: -1}, {Key: "_id", Value: -1}},
		"begin_-1__id_-1",
	)

	// 2. User-scoped query without date bounds (My Bookings / User Details) uses username_1_begin_-1__id_-1.
	qUser := &bookingsQuerySpec{
		find: bson.M{
			"username": "matti",
			"parent":   nil,
			"weekday":  bson.M{"$in": []any{nil, false, -1}},
		},
	}
	assertIndexPlan(
		"user-scoped desc",
		buildCursorFilter(qUser, cursor, -1),
		bson.D{{Key: "begin", Value: -1}, {Key: "_id", Value: -1}},
		"username_1_begin_-1__id_-1",
	)
	assertIndexPlan(
		"user-scoped asc",
		buildCursorFilter(qUser, cursor, 1),
		bson.D{{Key: "begin", Value: 1}, {Key: "_id", Value: 1}},
		"username_1_begin_-1__id_-1",
	)

	// 3. Court-filtered All Bookings query uses court_id_1_begin_-1__id_-1.
	qCourt := &bookingsQuerySpec{
		find: bson.M{
			"court_id": court.ID,
			"begin":    bson.M{"$gte": time.Date(2026, time.July, 1, 0, 0, 0, 0, env.loc), "$lte": time.Date(2026, time.July, 10, 23, 59, 59, 0, env.loc)},
			"end":      bson.M{"$lte": time.Date(2026, time.July, 10, 23, 59, 59, 0, env.loc)},
			"weekday":  bson.M{"$in": []any{nil, false, -1}},
		},
		hasDateRange: true,
		rangeBegin:   time.Date(2026, time.July, 1, 0, 0, 0, 0, env.loc),
		rangeEnd:     time.Date(2026, time.July, 10, 23, 59, 59, 0, env.loc),
	}
	assertIndexPlan(
		"court-scoped desc",
		buildCursorFilter(qCourt, cursor, -1),
		bson.D{{Key: "begin", Value: -1}, {Key: "_id", Value: -1}},
		"court_id_1_begin_-1__id_-1",
	)
	assertIndexPlan(
		"court-scoped asc",
		buildCursorFilter(qCourt, cursor, 1),
		bson.D{{Key: "begin", Value: 1}, {Key: "_id", Value: 1}},
		"court_id_1_begin_-1__id_-1",
	)
}
