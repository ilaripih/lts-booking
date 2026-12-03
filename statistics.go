package main

import (
	"errors"
	"net/http"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	dateOnlyLayout    = "2006-01-02"
	maxStatisticsDays = 3660
)

var mondayFirstWeekdays = [7]time.Weekday{
	time.Monday,
	time.Tuesday,
	time.Wednesday,
	time.Thursday,
	time.Friday,
	time.Saturday,
	time.Sunday,
}

type StatisticsSummary struct {
	TotalDays       int     `json:"total_days"`
	OpenDays        int     `json:"open_days"`
	TotalBookings   int     `json:"total_bookings"`
	UserBookings    int     `json:"user_bookings"`
	OrgBookings     int     `json:"org_bookings"`
	TotalHours      float64 `json:"total_hours"`
	UserHours       float64 `json:"user_hours"`
	OrgHours        float64 `json:"org_hours"`
	AvailableHours  float64 `json:"available_hours"`
	HoursPerDay     float64 `json:"hours_per_day"`
	UtilizationRate float64 `json:"utilization_rate"`
}

type HourlyUtilization struct {
	Hour                int     `json:"hour"`
	AvailableHours      float64 `json:"available_hours"`
	UserHours           float64 `json:"user_hours"`
	OrgHours            float64 `json:"org_hours"`
	TotalHours          float64 `json:"total_hours"`
	UserUtilizationRate float64 `json:"user_utilization_rate"`
	OrgUtilizationRate  float64 `json:"org_utilization_rate"`
	UtilizationRate     float64 `json:"utilization_rate"`
}

type WeekdayStatistics struct {
	Weekday      int                 `json:"weekday"`
	DayCount     int                 `json:"day_count"`
	OpenDayCount int                 `json:"open_day_count"`
	TotalHours   float64             `json:"total_hours"`
	UserHours    float64             `json:"user_hours"`
	OrgHours     float64             `json:"org_hours"`
	HoursPerDay  float64             `json:"hours_per_day"`
	Hours        []HourlyUtilization `json:"hours"`
}

type StatisticsResponse struct {
	DateBegin string              `json:"date_begin"`
	DateEnd   string              `json:"date_end"`
	MinHour   int                 `json:"min_hour"`
	MaxHour   int                 `json:"max_hour"`
	Summary   StatisticsSummary   `json:"summary"`
	Weekdays  []WeekdayStatistics `json:"weekdays"`
}

func parseDateParam(val string, loc *time.Location) (time.Time, error) {
	t, err := time.ParseInLocation(dateOnlyLayout, val, loc)
	if err != nil {
		return time.Time{}, err
	}
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc), nil
}

func parseCourtIDsParam(m map[string]any) ([]bson.ObjectID, bool, error) {
	raw, exists := m["court_ids"]
	if !exists || raw == nil {
		return nil, false, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, true, errors.New("invalid_parameter")
	}

	seen := make(map[bson.ObjectID]struct{}, len(list))
	ids := make([]bson.ObjectID, 0, len(list))
	for _, item := range list {
		idStr, ok := item.(string)
		if !ok {
			return nil, true, errors.New("invalid_parameter")
		}
		id, err := bson.ObjectIDFromHex(idStr)
		if err != nil {
			return nil, true, errors.New("invalid_parameter")
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids, true, nil
}

func courtScheduleForWeekday(court Court, wd time.Weekday) (int, int) {
	switch wd {
	case time.Saturday:
		return court.SaturdayOpen, court.SaturdayClose
	case time.Sunday:
		return court.SundayOpen, court.SundayClose
	default:
		return court.WeekDaysOpen, court.WeekDaysClose
	}
}

func bookingTimeRangeMinutes(beginLoc, endLoc time.Time) (int, int) {
	if !endLoc.After(beginLoc) {
		return 0, 0
	}
	startMin := beginLoc.Hour()*60 + beginLoc.Minute()
	endMin := endLoc.Hour()*60 + endLoc.Minute()
	if endMin == 0 {
		endMin = 24 * 60
	}
	if endMin <= startMin {
		return startMin, startMin
	}
	return startMin, endMin
}

func isOccurrenceCanceled(cancellations []Cancellation, occBegin, occEnd time.Time) bool {
	for _, c := range cancellations {
		if c.Begin.Before(occEnd) && c.End.After(occBegin) {
			return true
		}
	}
	return false
}

func addIntervalToHourBuckets(buckets *[24]int, startMin, endMin int) {
	if endMin <= startMin {
		return
	}
	if startMin < 0 {
		startMin = 0
	}
	if endMin > 24*60 {
		endMin = 24 * 60
	}
	firstHour := startMin / 60
	lastHour := (endMin - 1) / 60
	for h := firstHour; h <= lastHour; h++ {
		hStart := h * 60
		hEnd := (h + 1) * 60
		overlapStart := max(startMin, hStart)
		overlapEnd := min(endMin, hEnd)
		if overlapEnd > overlapStart {
			buckets[h] += overlapEnd - overlapStart
		}
	}
}

func minutesToHours(minutes int) float64 {
	return float64(minutes) / 60.0
}

func utilizationPercent(bookedMin, availableMin int) float64 {
	if availableMin <= 0 || bookedMin <= 0 {
		return 0
	}
	return float64(bookedMin) * 100.0 / float64(availableMin)
}

func (s *Server) statisticsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()

	beginStr, ok := paramString(m, "date_begin")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	endStr, ok := paramString(m, "date_end")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	startDate, err := parseDateParam(beginStr, s.loc)
	if err != nil {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	endDate, err := parseDateParam(endStr, s.loc)
	if err != nil {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	if startDate.After(endDate) {
		return http.StatusBadRequest, errors.New("invalid_date_range")
	}

	dates := make([]time.Time, 0, 31)
	var datesByWeekday [7][]time.Time
	for d := startDate; !d.After(endDate); d = d.AddDate(0, 0, 1) {
		if len(dates) >= maxStatisticsDays {
			return http.StatusBadRequest, errors.New("invalid_date_range")
		}
		dates = append(dates, d)
		datesByWeekday[d.Weekday()] = append(datesByWeekday[d.Weekday()], d)
	}

	requestedCourtIDs, courtIDsProvided, err := parseCourtIDsParam(m)
	if err != nil {
		return http.StatusBadRequest, err
	}

	courts := make([]Court, 0)
	if !courtIDsProvided || len(requestedCourtIDs) > 0 {
		courtFilter := bson.M{}
		if courtIDsProvided {
			courtFilter["_id"] = bson.M{"$in": requestedCourtIDs}
		}
		cur, err := s.db.Collection("courts").Find(ctx, courtFilter)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		defer func() { _ = cur.Close(ctx) }()
		if err := cur.All(ctx, &courts); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	selectedCourtIDs := make([]bson.ObjectID, 0, len(courts))
	courtByID := make(map[bson.ObjectID]Court, len(courts))
	closureQueryIDSet := make(map[bson.ObjectID]struct{}, len(courts))
	closureQueryIDs := make([]bson.ObjectID, 0, len(courts))
	for _, court := range courts {
		selectedCourtIDs = append(selectedCourtIDs, court.ID)
		courtByID[court.ID] = court
		if _, seen := closureQueryIDSet[court.ID]; !seen {
			closureQueryIDSet[court.ID] = struct{}{}
			closureQueryIDs = append(closureQueryIDs, court.ID)
		}
		for _, targetID := range court.Targets {
			if _, seen := closureQueryIDSet[targetID]; !seen {
				closureQueryIDSet[targetID] = struct{}{}
				closureQueryIDs = append(closureQueryIDs, targetID)
			}
		}
	}

	closuresByCourt := make(map[bson.ObjectID][]CourtClosure)
	if len(closureQueryIDs) > 0 {
		closureFilter := closureOverlapsRangeFilter(beginStr, endStr)
		closureFilter["court_ids"] = bson.M{"$in": closureQueryIDs}
		closureCur, err := s.db.Collection("court_closures").Find(ctx, closureFilter)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		defer func() { _ = closureCur.Close(ctx) }()

		var closures []CourtClosure
		if err := closureCur.All(ctx, &closures); err != nil {
			return http.StatusInternalServerError, err
		}
		for _, cl := range closures {
			for _, cID := range cl.CourtIDs {
				closuresByCourt[cID] = append(closuresByCourt[cID], cl)
			}
		}
	}

	isCourtClosedOnDate := func(court Court, dateStr string) bool {
		for _, cl := range closuresByCourt[court.ID] {
			if closureCoversDate(cl, dateStr) {
				return true
			}
		}
		for _, targetID := range court.Targets {
			for _, cl := range closuresByCourt[targetID] {
				if closureCoversDate(cl, dateStr) {
					return true
				}
			}
		}
		return false
	}

	var (
		dayCount              [7]int
		openDayCount          [7]int
		availMinByWeekdayHour [7][24]int
		userMinByWeekdayHour  [7][24]int
		orgMinByWeekdayHour   [7][24]int
		userMinByWeekday      [7]int
		orgMinByWeekday       [7]int

		openDays      int
		totalAvailMin int
		totalUserMin  int
		totalOrgMin   int
		userBookings  int
		orgBookings   int
	)

	for _, d := range dates {
		wd := d.Weekday()
		dStr := d.Format(dateOnlyLayout)
		dayCount[wd]++
		dayOpen := false
		for _, court := range courts {
			if isCourtClosedOnDate(court, dStr) {
				continue
			}
			openMin, closeMin := courtScheduleForWeekday(court, wd)
			if closeMin > openMin {
				dayOpen = true
				totalAvailMin += closeMin - openMin
				addIntervalToHourBuckets(&availMinByWeekdayHour[wd], openMin, closeMin)
			}
		}
		if dayOpen {
			openDays++
			openDayCount[wd]++
		}
	}

	if len(selectedCourtIDs) > 0 {
		rangeBegin := startDate
		rangeEndExclusive := endDate.AddDate(0, 0, 1)
		bookingsCol := s.db.Collection("bookings")

		// Fetch one-off bookings (omitting weekday from projection so legacy
		// boolean `weekday: false` values decode cleanly).
		oneOffCur, err := bookingsCol.Find(
			ctx,
			bson.M{
				"court_id": bson.M{"$in": selectedCourtIDs},
				"weekday":  bson.M{"$in": []any{nil, false, -1}},
				"begin":    bson.M{"$lt": rangeEndExclusive},
				"end":      bson.M{"$gt": rangeBegin},
			},
			options.Find().SetProjection(bson.M{
				"court_id":      1,
				"begin":         1,
				"end":           1,
				"title":         1,
				"custom_title":  1,
				"username":      1,
				"cancellations": 1,
			}),
		)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		defer func() { _ = oneOffCur.Close(ctx) }()

		var oneOffBookings []Booking
		if err := oneOffCur.All(ctx, &oneOffBookings); err != nil {
			return http.StatusInternalServerError, err
		}

		// Fetch weekly recurring bookings whose active lifetime overlaps the date range.
		weeklyCur, err := bookingsCol.Find(
			ctx,
			bson.M{
				"court_id": bson.M{"$in": selectedCourtIDs},
				"weekday":  bson.M{"$gte": 0, "$lte": 6},
				"begin":    bson.M{"$lt": rangeEndExclusive},
				"$or": []bson.M{
					{"expires_at": nil},
					{"expires_at": bson.M{"$exists": false}},
					{"expires_at": bson.M{"$gt": rangeBegin}},
				},
			},
			options.Find().SetProjection(bson.M{
				"court_id":      1,
				"begin":         1,
				"end":           1,
				"title":         1,
				"custom_title":  1,
				"username":      1,
				"weekday":       1,
				"expires_at":    1,
				"cancellations": 1,
			}),
		)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		defer func() { _ = weeklyCur.Close(ctx) }()

		var weeklyBookings []Booking
		if err := weeklyCur.All(ctx, &weeklyBookings); err != nil {
			return http.StatusInternalServerError, err
		}

		allBookings := make([]Booking, 0, len(oneOffBookings)+len(weeklyBookings))
		allBookings = append(allBookings, oneOffBookings...)
		allBookings = append(allBookings, weeklyBookings...)

		customTitles, err := s.resolveCustomTitles(ctx, allBookings)
		if err != nil {
			return http.StatusInternalServerError, err
		}

		recordOccurrence := func(wd time.Weekday, startMin, endMin int, isOrg bool) {
			dur := endMin - startMin
			if dur <= 0 {
				return
			}
			if isOrg {
				orgBookings++
				totalOrgMin += dur
				orgMinByWeekday[wd] += dur
				addIntervalToHourBuckets(&orgMinByWeekdayHour[wd], startMin, endMin)
			} else {
				userBookings++
				totalUserMin += dur
				userMinByWeekday[wd] += dur
				addIntervalToHourBuckets(&userMinByWeekdayHour[wd], startMin, endMin)
			}
		}

		for i := range oneOffBookings {
			b := &oneOffBookings[i]
			bBeginLoc := b.Begin.In(s.loc)
			bEndLoc := b.End.In(s.loc)
			bDate := time.Date(bBeginLoc.Year(), bBeginLoc.Month(), bBeginLoc.Day(), 0, 0, 0, 0, s.loc)
			if bDate.Before(startDate) || bDate.After(endDate) {
				continue
			}
			if isOccurrenceCanceled(b.Cancellations, b.Begin, b.End) {
				continue
			}
			startMin, endMin := bookingTimeRangeMinutes(bBeginLoc, bEndLoc)
			recordOccurrence(bDate.Weekday(), startMin, endMin, customTitles[i])
		}

		weeklyOffset := len(oneOffBookings)
		for i := range weeklyBookings {
			b := &weeklyBookings[i]
			if b.WeekDay < 0 || b.WeekDay > 6 {
				continue
			}
			bBeginLoc := b.Begin.In(s.loc)
			bEndLoc := b.End.In(s.loc)
			startMin, endMin := bookingTimeRangeMinutes(bBeginLoc, bEndLoc)
			if endMin <= startMin {
				continue
			}
			bStartDate := time.Date(bBeginLoc.Year(), bBeginLoc.Month(), bBeginLoc.Day(), 0, 0, 0, 0, s.loc)
			isOrg := customTitles[weeklyOffset+i]

			court, hasCourt := courtByID[b.CourtID]
			for _, d := range datesByWeekday[b.WeekDay] {
				if d.Before(bStartDate) {
					continue
				}
				if hasCourt && isCourtClosedOnDate(court, d.Format(dateOnlyLayout)) {
					continue
				}
				occBegin := time.Date(d.Year(), d.Month(), d.Day(), startMin/60, startMin%60, 0, 0, s.loc)
				occEnd := time.Date(d.Year(), d.Month(), d.Day(), endMin/60, endMin%60, 0, 0, s.loc)
				if b.ExpiresAt != nil && occBegin.After(*b.ExpiresAt) {
					continue
				}
				if isOccurrenceCanceled(b.Cancellations, occBegin, occEnd) {
					continue
				}
				recordOccurrence(d.Weekday(), startMin, endMin, isOrg)
			}
		}
	}

	minHour := 24
	maxHour := 0
	for _, wd := range mondayFirstWeekdays {
		if dayCount[wd] == 0 {
			continue
		}
		for h := range 24 {
			if availMinByWeekdayHour[wd][h] > 0 {
				if h < minHour {
					minHour = h
				}
				if h+1 > maxHour {
					maxHour = h + 1
				}
			}
		}
	}
	if minHour >= maxHour {
		minHour = 0
		maxHour = 0
	}

	weekdays := make([]WeekdayStatistics, 0, 7)
	for _, wd := range mondayFirstWeekdays {
		if dayCount[wd] == 0 {
			continue
		}
		hours := make([]HourlyUtilization, 0, max(0, maxHour-minHour))
		for h := minHour; h < maxHour; h++ {
			availMin := availMinByWeekdayHour[wd][h]
			userMin := userMinByWeekdayHour[wd][h]
			orgMin := orgMinByWeekdayHour[wd][h]
			totalMin := userMin + orgMin
			hours = append(hours, HourlyUtilization{
				Hour:                h,
				AvailableHours:      minutesToHours(availMin),
				UserHours:           minutesToHours(userMin),
				OrgHours:            minutesToHours(orgMin),
				TotalHours:          minutesToHours(totalMin),
				UserUtilizationRate: utilizationPercent(userMin, availMin),
				OrgUtilizationRate:  utilizationPercent(orgMin, availMin),
				UtilizationRate:     utilizationPercent(totalMin, availMin),
			})
		}

		wdTotalMin := userMinByWeekday[wd] + orgMinByWeekday[wd]
		wdDivisor := openDayCount[wd]
		if wdDivisor == 0 {
			wdDivisor = dayCount[wd]
		}
		wdHoursPerDay := 0.0
		if wdDivisor > 0 {
			wdHoursPerDay = minutesToHours(wdTotalMin) / float64(wdDivisor)
		}

		weekdays = append(weekdays, WeekdayStatistics{
			Weekday:      int(wd),
			DayCount:     dayCount[wd],
			OpenDayCount: openDayCount[wd],
			TotalHours:   minutesToHours(wdTotalMin),
			UserHours:    minutesToHours(userMinByWeekday[wd]),
			OrgHours:     minutesToHours(orgMinByWeekday[wd]),
			HoursPerDay:  wdHoursPerDay,
			Hours:        hours,
		})
	}

	totalBookedMin := totalUserMin + totalOrgMin
	dayDivisor := openDays
	if dayDivisor == 0 {
		dayDivisor = len(dates)
	}
	hoursPerDay := 0.0
	if dayDivisor > 0 {
		hoursPerDay = minutesToHours(totalBookedMin) / float64(dayDivisor)
	}

	resp := StatisticsResponse{
		DateBegin: beginStr,
		DateEnd:   endStr,
		MinHour:   minHour,
		MaxHour:   maxHour,
		Summary: StatisticsSummary{
			TotalDays:       len(dates),
			OpenDays:        openDays,
			TotalBookings:   userBookings + orgBookings,
			UserBookings:    userBookings,
			OrgBookings:     orgBookings,
			TotalHours:      minutesToHours(totalBookedMin),
			UserHours:       minutesToHours(totalUserMin),
			OrgHours:        minutesToHours(totalOrgMin),
			AvailableHours:  minutesToHours(totalAvailMin),
			HoursPerDay:     hoursPerDay,
			UtilizationRate: utilizationPercent(totalBookedMin, totalAvailMin),
		},
		Weekdays: weekdays,
	}

	return writeJSON(w, &resp)
}
