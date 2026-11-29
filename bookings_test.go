package main

import (
	"encoding/json"
	"net/http"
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

	anon := env.newClient()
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
	resp, _ = anon.postJSON("/api/bookings", map[string]any{
		"date_begin": "bad", "date_end": futureDateStr,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad date_begin = %d, want 400", resp.StatusCode)
	}
	resp, _ = anon.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": "bad",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad date_end = %d, want 400", resp.StatusCode)
	}
	resp, _ = anon.postJSON("/api/bookings", map[string]any{
		"date_begin": futureDateStr, "date_end": futureDateStr, "booking_type": "monthly",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid booking_type = %d, want 400", resp.StatusCode)
	}
	resp, _ = anon.postJSON("/api/bookings", map[string]any{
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
	resp, body = anon.postJSON("/api/bookings", map[string]any{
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
