package main

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func almostEqual(a, b float64) bool {
	return math.Abs(a-b) < 1e-6
}

func TestStatisticsAuthorizationAndValidation(t *testing.T) {
	e := newTestEnv(t)

	e.seedUser(User{
		Username: "admin", Name: "Admin User", Email: "admin@lts.fi",
		Level: "admin",
	}, "adminpass")
	e.seedUser(User{
		Username: "alice", Name: "Alice Player", Email: "alice@lts.fi",
		Level: "user",
	}, "userpass")

	anon := e.newClient()
	resp, _ := anon.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-01",
		"date_end":   "2026-06-07",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon statistics status = %d, want 401", resp.StatusCode)
	}

	userClient := e.newClient()
	userClient.login("alice", "userpass")
	resp, _ = userClient.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-01",
		"date_end":   "2026-06-07",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-admin statistics status = %d, want 401", resp.StatusCode)
	}

	admin := e.newClient()
	admin.login("admin", "adminpass")

	invalidPayloads := []struct {
		name    string
		payload map[string]any
	}{
		{"missing date_end", map[string]any{"date_begin": "2026-06-01"}},
		{"non-string date_begin", map[string]any{"date_begin": 123, "date_end": "2026-06-07"}},
		{"non-string date_end", map[string]any{"date_begin": "2026-06-01", "date_end": 123}},
		{"invalid date_begin format", map[string]any{"date_begin": "not-a-date", "date_end": "2026-06-07"}},
		{"invalid date_end format", map[string]any{"date_begin": "2026-06-01", "date_end": "not-a-date"}},
		{"reversed date range", map[string]any{"date_begin": "2026-06-10", "date_end": "2026-06-01"}},
		{"excessive date range", map[string]any{"date_begin": "2000-01-01", "date_end": "2030-01-01"}},
		{"non-array court_ids", map[string]any{"date_begin": "2026-06-01", "date_end": "2026-06-07", "court_ids": "bad"}},
		{"non-string court_id element", map[string]any{"date_begin": "2026-06-01", "date_end": "2026-06-07", "court_ids": []any{123}}},
		{"invalid hex court_id", map[string]any{"date_begin": "2026-06-01", "date_end": "2026-06-07", "court_ids": []any{"not-hex"}}},
	}

	for _, tc := range invalidPayloads {
		resp, body := admin.postJSON("/api/statistics", tc.payload)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d (%s), want 400", tc.name, resp.StatusCode, body)
		}
	}
}

func TestStatisticsAggregationAndFilters(t *testing.T) {
	e := newTestEnv(t)

	e.seedUser(User{
		Username: "admin", Name: "Admin User", Email: "admin@lts.fi",
		Level: "admin",
	}, "adminpass")
	e.seedUser(User{
		Username: "matti", Name: "Matti Meikäläinen", Email: "matti@lts.fi",
		Level: "user",
	}, "userpass")

	// Court 1: 10:00-14:00 Mon-Fri (4h/day), 10:00-12:00 Sat (2h), closed Sun (0h).
	court1 := e.seedCourt(Court{
		Name: "Massa 1", Group: "Ulkokentät", MaxBookingLength: 2,
		WeekDaysOpen: 600, WeekDaysClose: 840,
		SaturdayOpen: 600, SaturdayClose: 720,
		SundayOpen: 600, SundayClose: 600,
	})
	// Court 2: 10:00-14:00 Mon-Fri (4h/day), 10:00-12:00 Sat (2h), 10:00-12:00 Sun (2h).
	court2 := e.seedCourt(Court{
		Name: "Massa 2", Group: "Ulkokentät", MaxBookingLength: 2,
		WeekDaysOpen: 600, WeekDaysClose: 840,
		SaturdayOpen: 600, SaturdayClose: 720,
		SundayOpen: 600, SundayClose: 720,
	})
	// Court 3 in another group (should be excluded when filtering to court1+court2).
	court3 := e.seedCourt(Court{
		Name: "Padel 1", Group: "Padel", MaxBookingLength: 2,
		WeekDaysOpen: 480, WeekDaysClose: 1320,
		SaturdayOpen: 480, SaturdayClose: 1320,
		SundayOpen: 480, SundayClose: 1320,
	})

	mkTime := func(dateStr string, hour, minute int) time.Time {
		d, err := time.ParseInLocation("2006-01-02", dateStr, e.loc)
		if err != nil {
			t.Fatalf("parse date %s: %v", dateStr, err)
		}
		return time.Date(d.Year(), d.Month(), d.Day(), hour, minute, 0, 0, e.loc)
	}

	boolPtr := func(v bool) *bool { return &v }

	// June 2026:
	// Mon 2026-06-01, Tue 2026-06-02, ..., Sun 2026-06-07, Mon 2026-06-08, ..., Sun 2026-06-14
	// 1. User one-off booking on Mon 2026-06-01 10:30-12:00 (1.5h -> 30m in h10, 60m in h11) on court1.
	e.seedBooking(Booking{
		Username: "matti", Title: "Matti Meikäläinen", CustomTitle: boolPtr(false),
		CourtID: court1.ID, Begin: mkTime("2026-06-01", 10, 30), End: mkTime("2026-06-01", 12, 0),
		WeekDay: -1,
	})

	// 2. Org one-off booking on Mon 2026-06-01 12:00-14:00 (2h -> 60m in h12, 60m in h13) on court1.
	e.seedBooking(Booking{
		Username: "admin", Title: "Juniorivalmennus", CustomTitle: boolPtr(true),
		CourtID: court1.ID, Begin: mkTime("2026-06-01", 12, 0), End: mkTime("2026-06-01", 14, 0),
		WeekDay: -1,
	})

	// 3. Legacy admin custom-title booking (CustomTitle == nil, Title != Admin User) on Tue 2026-06-02 10:00-11:00 (1h, org).
	e.seedBooking(Booking{
		Username: "admin", Title: "Sarjapeli",
		CourtID: court1.ID, Begin: mkTime("2026-06-02", 10, 0), End: mkTime("2026-06-02", 11, 0),
		WeekDay: -1,
	})

	// 4. Legacy admin personal booking (CustomTitle == nil, Title == Admin User) on Tue 2026-06-02 11:00-12:00 (1h, user).
	e.seedBooking(Booking{
		Username: "admin", Title: "Admin User",
		CourtID: court1.ID, Begin: mkTime("2026-06-02", 11, 0), End: mkTime("2026-06-02", 12, 0),
		WeekDay: -1,
	})

	// 5. Legacy one-off booking with boolean `weekday: false` on court2 Mon 2026-06-01 10:00-11:00 (1h, user).
	// Bypass schema validation to simulate a historical document created before validators were applied.
	if _, err := e.db.Collection("bookings").InsertOne(context.Background(), bson.M{
		"_id":        bson.NewObjectID(),
		"username":   "matti",
		"title":      "Matti Meikäläinen",
		"court_id":   court2.ID,
		"begin":      mkTime("2026-06-01", 10, 0),
		"end":        mkTime("2026-06-01", 11, 0),
		"created_at": time.Now(),
		"weekday":    false,
	}, options.InsertOne().SetBypassDocumentValidation(true)); err != nil {
		t.Fatalf("insert legacy weekday:false booking: %v", err)
	}

	// 6. Weekly recurring org booking on Mondays 11:00-12:00 on court2, starting 2026-05-25,
	//    expiring 2026-06-08 23:59:59, canceled on 2026-06-01.
	//    So in [2026-06-01, 2026-06-14], it occurs ONLY on 2026-06-08 (1 occurrence, 1h, org).
	expires := mkTime("2026-06-08", 23, 59)
	e.seedBooking(Booking{
		Username: "admin", Title: "Valmennus", CustomTitle: boolPtr(true),
		CourtID:   court2.ID,
		Begin:     mkTime("2026-05-25", 11, 0),
		End:       mkTime("2026-05-25", 12, 0),
		WeekDay:   int(time.Monday),
		ExpiresAt: &expires,
		Cancellations: []Cancellation{
			{Begin: mkTime("2026-06-01", 0, 0), End: mkTime("2026-06-01", 23, 59)},
		},
	})

	// 7. Booking on court3 (should NOT be counted when filtering to court1 & court2).
	e.seedBooking(Booking{
		Username: "matti", Title: "Matti Meikäläinen", CustomTitle: boolPtr(false),
		CourtID: court3.ID, Begin: mkTime("2026-06-01", 10, 0), End: mkTime("2026-06-01", 12, 0),
		WeekDay: -1,
	})

	admin := e.newClient()
	admin.login("admin", "adminpass")

	// Test A: 2-day range Mon 2026-06-01 .. Tue 2026-06-02 for court1 only (also passing duplicate ID).
	resp, body := admin.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-01",
		"date_end":   "2026-06-02",
		"court_ids":  []string{court1.ID.Hex(), court1.ID.Hex()},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("2-day statistics status = %d: %s", resp.StatusCode, body)
	}
	var twoDay StatisticsResponse
	if err := json.Unmarshal([]byte(body), &twoDay); err != nil {
		t.Fatalf("unmarshal 2-day response: %v", err)
	}

	if len(twoDay.Weekdays) != 2 {
		t.Fatalf("expected 2 weekdays for 2-day range, got %d", len(twoDay.Weekdays))
	}
	if twoDay.Weekdays[0].Weekday != int(time.Monday) || twoDay.Weekdays[1].Weekday != int(time.Tuesday) {
		t.Fatalf("unexpected weekdays order: %+v", []int{twoDay.Weekdays[0].Weekday, twoDay.Weekdays[1].Weekday})
	}
	// On court1 across Mon-Tue:
	// Bookings: 1.5h user (Mon), 2h org (Mon), 1h org (Tue), 1h user (Tue) => 4 bookings, 5.5h total, 2.5h user, 3.0h org.
	// Available: 4h Mon + 4h Tue = 8h. Utilization: 5.5/8 = 68.75%. Hours/day: 5.5/2 = 2.75.
	if twoDay.Summary.TotalBookings != 4 || twoDay.Summary.UserBookings != 2 || twoDay.Summary.OrgBookings != 2 {
		t.Errorf("2-day booking counts = %+v, want total=4 user=2 org=2", twoDay.Summary)
	}
	if !almostEqual(twoDay.Summary.TotalHours, 5.5) || !almostEqual(twoDay.Summary.OrgHours, 3.0) || !almostEqual(twoDay.Summary.UserHours, 2.5) {
		t.Errorf("2-day hours = %+v, want total=5.5 org=3.0 user=2.5", twoDay.Summary)
	}
	if !almostEqual(twoDay.Summary.AvailableHours, 8.0) || !almostEqual(twoDay.Summary.HoursPerDay, 2.75) || !almostEqual(twoDay.Summary.UtilizationRate, 68.75) {
		t.Errorf("2-day derived metrics = %+v, want avail=8 hpd=2.75 util=68.75", twoDay.Summary)
	}
	if twoDay.MinHour != 10 || twoDay.MaxHour != 14 {
		t.Errorf("2-day hour bounds = [%d, %d), want [10, 14)", twoDay.MinHour, twoDay.MaxHour)
	}
	// Monday hour 10 had 30m user out of 60m avail = 50% user, 0% org.
	monH10 := twoDay.Weekdays[0].Hours[0]
	if monH10.Hour != 10 || !almostEqual(monH10.UserUtilizationRate, 50.0) || !almostEqual(monH10.OrgUtilizationRate, 0.0) {
		t.Errorf("Monday hour 10 = %+v, want 50%% user, 0%% org", monH10)
	}
	// Monday hour 12 had 60m org out of 60m avail = 100% org.
	monH12 := twoDay.Weekdays[0].Hours[2]
	if monH12.Hour != 12 || !almostEqual(monH12.OrgUtilizationRate, 100.0) || !almostEqual(monH12.UtilizationRate, 100.0) {
		t.Errorf("Monday hour 12 = %+v, want 100%% org", monH12)
	}

	// Test B: 2-week range 2026-06-01 .. 2026-06-14 for court1 + court2 (tests recurring, cancellation, expiry, legacy weekday:false).
	resp, body = admin.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-01",
		"date_end":   "2026-06-14",
		"court_ids":  []string{court1.ID.Hex(), court2.ID.Hex()},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("2-week statistics status = %d: %s", resp.StatusCode, body)
	}
	var twoWeek StatisticsResponse
	if err := json.Unmarshal([]byte(body), &twoWeek); err != nil {
		t.Fatalf("unmarshal 2-week response: %v", err)
	}

	if len(twoWeek.Weekdays) != 7 {
		t.Fatalf("expected 7 weekdays for 2-week range, got %d", len(twoWeek.Weekdays))
	}
	// Bookings on court1+court2 in 2 weeks:
	// - court1: 4 one-off bookings (2.5h user + 3.0h org = 5.5h)
	// - court2: 1 legacy weekday:false one-off (1.0h user) + 1 realized recurring on June 8 (1.0h org) = 2.0h
	// Total: 6 bookings (3 user, 3 org), 7.5h total (3.5h user, 4.0h org).
	// Available hours per week:
	//   Mon-Fri (5 days): (4+4) * 5 = 40h
	//   Sat (1 day): 2+2 = 4h
	//   Sun (1 day): 0+2 = 2h
	//   Total per week = 46h => 2 weeks = 92h.
	if twoWeek.Summary.TotalBookings != 6 || twoWeek.Summary.UserBookings != 3 || twoWeek.Summary.OrgBookings != 3 {
		t.Errorf("2-week booking counts = %+v, want total=6 user=3 org=3", twoWeek.Summary)
	}
	if !almostEqual(twoWeek.Summary.TotalHours, 7.5) || !almostEqual(twoWeek.Summary.UserHours, 3.5) || !almostEqual(twoWeek.Summary.OrgHours, 4.0) {
		t.Errorf("2-week hours = %+v, want total=7.5 user=3.5 org=4.0", twoWeek.Summary)
	}
	if !almostEqual(twoWeek.Summary.AvailableHours, 92.0) {
		t.Errorf("2-week available_hours = %v, want 92.0", twoWeek.Summary.AvailableHours)
	}
	// Monday hour 11 across 2 Mondays and 2 courts = 240 available court-minutes:
	//   user: 60m (matti on court1 June 1) -> 25%
	//   org:  60m (valmennus on court2 June 8) -> 25%
	//   total: 120m -> 50%
	monH11 := twoWeek.Weekdays[0].Hours[1]
	if monH11.Hour != 11 ||
		!almostEqual(monH11.UserUtilizationRate, 25.0) ||
		!almostEqual(monH11.OrgUtilizationRate, 25.0) ||
		!almostEqual(monH11.UtilizationRate, 50.0) {
		t.Errorf("2-week Monday hour 11 = %+v, want user=25%% org=25%% total=50%%", monH11)
	}

	// Test C: Empty court_ids returns zeroed summary and no bookings.
	resp, body = admin.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-01",
		"date_end":   "2026-06-03",
		"court_ids":  []string{},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("empty court_ids status = %d: %s", resp.StatusCode, body)
	}
	var emptyResp StatisticsResponse
	if err := json.Unmarshal([]byte(body), &emptyResp); err != nil {
		t.Fatalf("unmarshal empty response: %v", err)
	}
	if emptyResp.Summary.TotalBookings != 0 || emptyResp.Summary.TotalHours != 0 || emptyResp.Summary.AvailableHours != 0 {
		t.Errorf("expected zeroed summary for empty court_ids, got %+v", emptyResp.Summary)
	}
	if emptyResp.MinHour != 0 || emptyResp.MaxHour != 0 || len(emptyResp.Weekdays) != 3 {
		t.Errorf("unexpected empty court_ids bounds/weekdays: min=%d max=%d weekdays=%d",
			emptyResp.MinHour, emptyResp.MaxHour, len(emptyResp.Weekdays))
	}

	// Test D: Omitting court_ids defaults to all courts (includes court3's 2h booking).
	resp, body = admin.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-01",
		"date_end":   "2026-06-01",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("all courts status = %d: %s", resp.StatusCode, body)
	}
	var allCourtsResp StatisticsResponse
	if err := json.Unmarshal([]byte(body), &allCourtsResp); err != nil {
		t.Fatalf("unmarshal all courts response: %v", err)
	}
	// On Mon 2026-06-01 across court1+court2+court3:
	// court1: 1.5h user + 2h org, court2: 1h user, court3: 2h user => 4 bookings, 6.5h total, 2.0h org.
	if allCourtsResp.Summary.TotalBookings != 4 || !almostEqual(allCourtsResp.Summary.TotalHours, 6.5) || !almostEqual(allCourtsResp.Summary.OrgHours, 2.0) {
		t.Errorf("all courts Mon summary = %+v, want bookings=4 hours=6.5 org=2.0", allCourtsResp.Summary)
	}

	// Test E: Closed Sunday only for court1 (open == close) yields OpenDays=0 and 0% utilization without NaN.
	resp, body = admin.postJSON("/api/statistics", map[string]any{
		"date_begin": "2026-06-07",
		"date_end":   "2026-06-07",
		"court_ids":  []string{court1.ID.Hex()},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("closed Sunday status = %d: %s", resp.StatusCode, body)
	}
	var closedResp StatisticsResponse
	if err := json.Unmarshal([]byte(body), &closedResp); err != nil {
		t.Fatalf("unmarshal closed response: %v", err)
	}
	if closedResp.Summary.OpenDays != 0 || closedResp.Summary.AvailableHours != 0 || closedResp.Summary.UtilizationRate != 0 {
		t.Errorf("closed Sunday summary = %+v, want all zero", closedResp.Summary)
	}
}

func TestStatisticsHelperEdgeCases(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Helsinki")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}

	// Midnight-ending booking (23:00 -> next day 00:00).
	begin := time.Date(2026, 6, 1, 23, 0, 0, 0, loc)
	end := time.Date(2026, 6, 2, 0, 0, 0, 0, loc)
	sMin, eMin := bookingTimeRangeMinutes(begin, end)
	if sMin != 23*60 || eMin != 24*60 {
		t.Errorf("midnight booking range = (%d, %d), want (1380, 1440)", sMin, eMin)
	}

	// Invalid reversed range returns empty interval.
	sMin, eMin = bookingTimeRangeMinutes(end, begin)
	if sMin != eMin {
		t.Errorf("reversed booking range = (%d, %d), want equal", sMin, eMin)
	}

	// addIntervalToHourBuckets clamping & no-op on empty interval.
	var buckets [24]int
	addIntervalToHourBuckets(&buckets, 600, 600)
	addIntervalToHourBuckets(&buckets, -30, 90)
	if buckets[0] != 60 || buckets[1] != 30 {
		t.Errorf("clamped buckets = [%d, %d], want [60, 30]", buckets[0], buckets[1])
	}
	addIntervalToHourBuckets(&buckets, 1410, 1500)
	if buckets[23] != 30 {
		t.Errorf("clamped end bucket[23] = %d, want 30", buckets[23])
	}
}
