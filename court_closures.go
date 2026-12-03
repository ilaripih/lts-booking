package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func parseClosureDate(raw string, loc *time.Location) (string, time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != len(dateOnlyLayout) {
		return "", time.Time{}, errors.New("invalid_parameter")
	}
	parsed, err := parseDateParam(trimmed, loc)
	if err != nil || parsed.Format(dateOnlyLayout) != trimmed {
		return "", time.Time{}, errors.New("invalid_parameter")
	}
	return trimmed, parsed, nil
}

func parseOptionalClosureEndDate(m map[string]any, loc *time.Location) (*string, *time.Time, error) {
	raw, exists := m["end_date"]
	if !exists || raw == nil {
		return nil, nil, nil
	}
	str, ok := raw.(string)
	if !ok {
		return nil, nil, errors.New("invalid_parameter")
	}
	if strings.TrimSpace(str) == "" {
		return nil, nil, nil
	}
	dateStr, parsed, err := parseClosureDate(str, loc)
	if err != nil {
		return nil, nil, err
	}
	return &dateStr, &parsed, nil
}

func parseObjectIDList(raw any) ([]bson.ObjectID, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, errors.New("invalid_parameter")
	}
	seen := make(map[bson.ObjectID]struct{}, len(list))
	ids := make([]bson.ObjectID, 0, len(list))
	for _, item := range list {
		idStr, ok := item.(string)
		if !ok {
			return nil, errors.New("invalid_parameter")
		}
		id, err := bson.ObjectIDFromHex(idStr)
		if err != nil {
			return nil, errors.New("invalid_parameter")
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids, nil
}

func parseOptionalObjectIDListParam(m map[string]any, key string) ([]bson.ObjectID, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return nil, nil
	}
	return parseObjectIDList(raw)
}

func closureOverlapsRangeFilter(dateBegin, dateEnd string) bson.M {
	return bson.M{
		"start_date": bson.M{"$lte": dateEnd},
		"$or": []bson.M{
			{"end_date": nil},
			{"end_date": bson.M{"$exists": false}},
			{"end_date": bson.M{"$gte": dateBegin}},
		},
	}
}

func closureCoversDate(c CourtClosure, dateStr string) bool {
	if dateStr < c.StartDate {
		return false
	}
	if c.EndDate != nil && dateStr > *c.EndDate {
		return false
	}
	return true
}

func formatClosureRangeForAudit(startDate string, endDate *string) string {
	if endDate == nil || *endDate == "" {
		return fmt.Sprintf("%s onwards", startDate)
	}
	if *endDate == startDate {
		return startDate
	}
	return fmt.Sprintf("%s to %s", startDate, *endDate)
}

func (s *Server) isAnyCourtClosedOnDate(ctx context.Context, courtIDs []bson.ObjectID, dateStr string) (bool, error) {
	if len(courtIDs) == 0 {
		return false, nil
	}
	filter := closureOverlapsRangeFilter(dateStr, dateStr)
	filter["court_ids"] = bson.M{"$in": courtIDs}

	var doc struct {
		ID bson.ObjectID `bson:"_id"`
	}
	err := s.db.Collection("court_closures").FindOne(
		ctx,
		filter,
		options.FindOne().SetProjection(bson.M{"_id": 1}),
	).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s *Server) loadCourtNamesByID(ctx context.Context, ids []bson.ObjectID) (map[bson.ObjectID]string, error) {
	if len(ids) == 0 {
		return map[bson.ObjectID]string{}, nil
	}
	cur, err := s.db.Collection("courts").Find(
		ctx,
		bson.M{"_id": bson.M{"$in": ids}},
		options.Find().SetProjection(bson.M{"_id": 1, "name": 1}),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cur.Close(ctx) }()

	var courts []struct {
		ID   bson.ObjectID `bson:"_id"`
		Name string        `bson:"name"`
	}
	if err := cur.All(ctx, &courts); err != nil {
		return nil, err
	}
	names := make(map[bson.ObjectID]string, len(courts))
	for _, c := range courts {
		names[c.ID] = c.Name
	}
	return names, nil
}

func joinCourtNames(ids []bson.ObjectID, names map[bson.ObjectID]string) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if name, ok := names[id]; ok && name != "" {
			parts = append(parts, fmt.Sprintf("%q", name))
		} else {
			parts = append(parts, id.Hex())
		}
	}
	return strings.Join(parts, ", ")
}

func recurringConflictDates(b *Booking, startDay, endDay time.Time, loc *time.Location) []time.Time {
	if b.WeekDay < 0 || b.WeekDay > 6 || endDay.Before(startDay) {
		return nil
	}
	bBeginLoc := b.Begin.In(loc)
	bEndLoc := b.End.In(loc)
	startMin, endMin := bookingTimeRangeMinutes(bBeginLoc, bEndLoc)
	if endMin <= startMin {
		return nil
	}

	bStartDate := time.Date(bBeginLoc.Year(), bBeginLoc.Month(), bBeginLoc.Day(), 0, 0, 0, 0, loc)
	effStart := startDay
	if bStartDate.After(effStart) {
		effStart = bStartDate
	}

	effEnd := endDay
	if b.ExpiresAt != nil {
		expLoc := b.ExpiresAt.In(loc)
		expDay := time.Date(expLoc.Year(), expLoc.Month(), expLoc.Day(), 0, 0, 0, 0, loc)
		if expDay.Before(effEnd) {
			effEnd = expDay
		}
	}
	if effEnd.Before(effStart) {
		return nil
	}

	// Advance effStart to the first matching weekday.
	offset := (b.WeekDay - int(effStart.Weekday()) + 7) % 7
	first := effStart.AddDate(0, 0, offset)

	var matched []time.Time
	for d := first; !d.After(effEnd); d = d.AddDate(0, 0, 7) {
		occBegin := time.Date(d.Year(), d.Month(), d.Day(), startMin/60, startMin%60, 0, 0, loc)
		occEnd := time.Date(d.Year(), d.Month(), d.Day(), endMin/60, endMin%60, 0, 0, loc)
		if b.ExpiresAt != nil && occBegin.After(*b.ExpiresAt) {
			continue
		}
		if isOccurrenceCanceled(b.Cancellations, occBegin, occEnd) {
			continue
		}
		matched = append(matched, d)
	}
	return matched
}

func hasRecurringConflict(b *Booking, startDay time.Time, endDay *time.Time, loc *time.Location) bool {
	if b.WeekDay < 0 || b.WeekDay > 6 {
		return false
	}
	bBeginLoc := b.Begin.In(loc)
	bEndLoc := b.End.In(loc)
	startMin, endMin := bookingTimeRangeMinutes(bBeginLoc, bEndLoc)
	if endMin <= startMin {
		return false
	}

	var effEnd *time.Time
	if endDay != nil {
		d := *endDay
		effEnd = &d
	}
	if b.ExpiresAt != nil {
		expLoc := b.ExpiresAt.In(loc)
		expDay := time.Date(expLoc.Year(), expLoc.Month(), expLoc.Day(), 0, 0, 0, 0, loc)
		if effEnd == nil || expDay.Before(*effEnd) {
			effEnd = &expDay
		}
	}

	// Unbounded recurring booking during an open-ended closure always has future occurrences.
	if effEnd == nil {
		return true
	}

	return len(recurringConflictDates(b, startDay, *effEnd, loc)) > 0
}

func (s *Server) findConflictingBookings(ctx context.Context, courtIDs []bson.ObjectID, startDate string, startDay time.Time, endDate *string, endDay *time.Time) ([]Booking, error) {
	if len(courtIDs) == 0 {
		return make([]Booking, 0), nil
	}

	// Include linked courts whose targets intersect courtIDs so parent bookings are always found.
	affectedSet := make(map[bson.ObjectID]struct{}, len(courtIDs))
	affectedCourtIDs := make([]bson.ObjectID, 0, len(courtIDs))
	for _, id := range courtIDs {
		affectedSet[id] = struct{}{}
		affectedCourtIDs = append(affectedCourtIDs, id)
	}
	linkedCur, err := s.db.Collection("courts").Find(
		ctx,
		bson.M{"targets": bson.M{"$in": courtIDs}},
		options.Find().SetProjection(bson.M{"_id": 1}),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = linkedCur.Close(ctx) }()
	for linkedCur.Next(ctx) {
		var linked struct {
			ID bson.ObjectID `bson:"_id"`
		}
		if err := linkedCur.Decode(&linked); err != nil {
			return nil, err
		}
		if _, exists := affectedSet[linked.ID]; !exists {
			affectedSet[linked.ID] = struct{}{}
			affectedCourtIDs = append(affectedCourtIDs, linked.ID)
		}
	}
	if err := linkedCur.Err(); err != nil {
		return nil, err
	}

	bookingsCol := s.db.Collection("bookings")
	var endExclusive time.Time
	if endDay != nil {
		endExclusive = endDay.AddDate(0, 0, 1)
	}

	// 1. One-off bookings overlapping [startDate, endDate].
	oneOffFilter := bson.M{
		"court_id": bson.M{"$in": affectedCourtIDs},
		"weekday":  bson.M{"$in": []any{nil, false, -1}},
		"end":      bson.M{"$gt": startDay},
	}
	if endDay != nil {
		oneOffFilter["begin"] = bson.M{"$lt": endExclusive}
	}
	oneOffProjection := bson.M{
		"_id":           1,
		"username":      1,
		"title":         1,
		"court_id":      1,
		"begin":         1,
		"end":           1,
		"created_at":    1,
		"paid_at":       1,
		"expires_at":    1,
		"payment_type":  1,
		"parent":        1,
		"cancellations": 1,
		"extra_info":    1,
	}
	oneOffCur, err := bookingsCol.Find(ctx, oneOffFilter, options.Find().SetProjection(oneOffProjection))
	if err != nil {
		return nil, err
	}
	defer func() { _ = oneOffCur.Close(ctx) }()

	var oneOffBookings []Booking
	if err := oneOffCur.All(ctx, &oneOffBookings); err != nil {
		return nil, err
	}

	// 2. Weekly recurring bookings active during [startDate, endDate].
	weeklyFilter := bson.M{
		"court_id": bson.M{"$in": affectedCourtIDs},
		"weekday":  bson.M{"$gte": 0, "$lte": 6},
		"$or": []bson.M{
			{"expires_at": nil},
			{"expires_at": bson.M{"$exists": false}},
			{"expires_at": bson.M{"$gte": startDay}},
		},
	}
	if endDay != nil {
		weeklyFilter["begin"] = bson.M{"$lt": endExclusive}
	}
	weeklyCur, err := bookingsCol.Find(ctx, weeklyFilter)
	if err != nil {
		return nil, err
	}
	defer func() { _ = weeklyCur.Close(ctx) }()

	var weeklyBookings []Booking
	if err := weeklyCur.All(ctx, &weeklyBookings); err != nil {
		return nil, err
	}

	byID := make(map[bson.ObjectID]Booking)
	missingParentIDs := make(map[bson.ObjectID]struct{})

	addConflict := func(b Booking) {
		if b.Parent != nil {
			if _, ok := byID[*b.Parent]; !ok {
				missingParentIDs[*b.Parent] = struct{}{}
			}
			return
		}
		byID[b.ID] = b
		delete(missingParentIDs, b.ID)
	}

	for i := range oneOffBookings {
		b := oneOffBookings[i]
		b.WeekDay = -1
		bDateStr := b.Begin.In(s.loc).Format(dateOnlyLayout)
		if bDateStr < startDate {
			continue
		}
		if endDate != nil && bDateStr > *endDate {
			continue
		}
		if isOccurrenceCanceled(b.Cancellations, b.Begin, b.End) {
			continue
		}
		addConflict(b)
	}

	for i := range weeklyBookings {
		b := weeklyBookings[i]
		if !hasRecurringConflict(&b, startDay, endDay, s.loc) {
			continue
		}
		addConflict(b)
	}

	if len(missingParentIDs) > 0 {
		parentIDList := make([]bson.ObjectID, 0, len(missingParentIDs))
		for pid := range missingParentIDs {
			parentIDList = append(parentIDList, pid)
		}
		parentCur, err := bookingsCol.Find(ctx, bson.M{"_id": bson.M{"$in": parentIDList}})
		if err != nil {
			return nil, err
		}
		defer func() { _ = parentCur.Close(ctx) }()
		var parents []Booking
		if err := parentCur.All(ctx, &parents); err != nil {
			return nil, err
		}
		for _, p := range parents {
			byID[p.ID] = p
		}
	}

	result := make([]Booking, 0, len(byID))
	for _, b := range byID {
		b.Cancellations = nil
		result = append(result, b)
	}

	sort.Slice(result, func(i, j int) bool {
		if !result[i].Begin.Equal(result[j].Begin) {
			return result[i].Begin.Before(result[j].Begin)
		}
		return result[i].ID.Hex() < result[j].ID.Hex()
	})

	return result, nil
}

func (s *Server) cancelConflictingBookings(
	ctx context.Context,
	r *http.Request,
	actor string,
	bookingIDs []bson.ObjectID,
	startDate string,
	startDay time.Time,
	endDate *string,
	endDay *time.Time,
) error {
	if len(bookingIDs) == 0 {
		return nil
	}

	bookingsCol := s.db.Collection("bookings")
	courtsCol := s.db.Collection("courts")

	for _, id := range bookingIDs {
		var booking Booking
		err := bookingsCol.FindOne(ctx, bson.M{"_id": id}).Decode(&booking)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				continue
			}
			return err
		}

		courtName := booking.CourtID.Hex()
		var court Court
		if err := courtsCol.FindOne(ctx, bson.M{"_id": booking.CourtID}).Decode(&court); err == nil {
			courtName = court.Name
		}

		if booking.WeekDay < 0 {
			// One-off booking: delete booking and any linked child bookings.
			if _, err := bookingsCol.DeleteOne(ctx, bson.M{"_id": id}); err != nil {
				return err
			}
			if _, err := bookingsCol.DeleteMany(ctx, bson.M{"parent": id}); err != nil {
				return err
			}
			msg := fmt.Sprintf("Cancelled booking on court %q (%s) due to court closure", courtName, booking.Begin.In(s.loc).Format("2006-01-02 15:04"))
			if booking.Username != "" && booking.Username != actor {
				msg += fmt.Sprintf(" for user %q", booking.Username)
			}
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryBooking,
				Action:   AuditActionDelete,
				AssetID:  id.Hex(),
				Status:   AuditStatusAllowed,
				Message:  msg,
			})
			continue
		}

		// Weekly recurring booking.
		if endDay != nil && endDate != nil {
			dates := recurringConflictDates(&booking, startDay, *endDay, s.loc)
			if len(dates) == 0 {
				continue
			}
			cancellations := make([]bson.M, 0, len(dates))
			for _, d := range dates {
				dStr := d.Format(dateOnlyLayout)
				begin, err := s.generateTimestamp(dStr, 0)
				if err != nil {
					return err
				}
				end, err := s.generateTimestamp(dStr, (24*60)-1)
				if err != nil {
					return err
				}
				cancellations = append(cancellations, bson.M{
					"begin": begin,
					"end":   end,
				})
			}

			if _, err := bookingsCol.UpdateMany(ctx, bson.M{
				"$or": []bson.M{
					{"_id": id},
					{"parent": id},
				},
			}, bson.M{
				"$push": bson.M{
					"cancellations": bson.M{
						"$each": cancellations,
					},
				},
			}); err != nil {
				return err
			}

			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryBooking,
				Action:   AuditActionDelete,
				AssetID:  id.Hex(),
				Status:   AuditStatusAllowed,
				Message:  fmt.Sprintf("Cancelled %d recurring booking occurrence(s) on court %q (%s) due to court closure", len(dates), courtName, formatClosureRangeForAudit(startDate, endDate)),
			})
			continue
		}

		// Open-ended closure: if recurring booking starts on or after start_date, delete it;
		// otherwise set expires_at to the day before start_date.
		bStartDateStr := booking.Begin.In(s.loc).Format(dateOnlyLayout)
		if bStartDateStr >= startDate {
			if _, err := bookingsCol.DeleteOne(ctx, bson.M{"_id": id}); err != nil {
				return err
			}
			if _, err := bookingsCol.DeleteMany(ctx, bson.M{"parent": id}); err != nil {
				return err
			}
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryBooking,
				Action:   AuditActionDelete,
				AssetID:  id.Hex(),
				Status:   AuditStatusAllowed,
				Message:  fmt.Sprintf("Cancelled recurring booking on court %q (%s) due to court closure", courtName, booking.Begin.In(s.loc).Format("2006-01-02 15:04")),
			})
			continue
		}

		prevDayStr := startDay.AddDate(0, 0, -1).Format(dateOnlyLayout)
		newExpiresAt, err := time.ParseInLocation(dateTimeLayout, prevDayStr+" 23:59:59", s.loc)
		if err != nil {
			return err
		}
		if booking.ExpiresAt != nil && !booking.ExpiresAt.After(newExpiresAt) {
			continue
		}
		if _, err := bookingsCol.UpdateMany(ctx, bson.M{
			"$or": []bson.M{
				{"_id": id},
				{"parent": id},
			},
		}, bson.M{
			"$set": bson.M{
				"expires_at": newExpiresAt,
			},
		}); err != nil {
			return err
		}

		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryBooking,
			Action:   AuditActionUpdate,
			AssetID:  id.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Set recurring booking on court %q to expire on %s due to court closure", courtName, prevDayStr),
		})
	}

	return nil
}

func (s *Server) courtClosuresHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()

	_, hasBeginKey := m["date_begin"]
	_, hasEndKey := m["date_end"]
	if hasBeginKey != hasEndKey {
		return http.StatusBadRequest, errors.New("missing_parameter")
	}

	filter := bson.M{}
	if hasBeginKey {
		rawBegin, ok := paramString(m, "date_begin")
		if !ok {
			return http.StatusBadRequest, errors.New("invalid_parameter")
		}
		rawEnd, ok := paramString(m, "date_end")
		if !ok {
			return http.StatusBadRequest, errors.New("invalid_parameter")
		}
		beginStr, _, err := parseClosureDate(rawBegin, s.loc)
		if err != nil {
			return http.StatusBadRequest, err
		}
		endStr, _, err := parseClosureDate(rawEnd, s.loc)
		if err != nil {
			return http.StatusBadRequest, err
		}
		if beginStr > endStr {
			return http.StatusBadRequest, errors.New("invalid_date_range")
		}
		filter = closureOverlapsRangeFilter(beginStr, endStr)
	}

	opts := options.Find().SetSort(bson.D{{Key: "start_date", Value: 1}, {Key: "_id", Value: 1}})
	cur, err := s.db.Collection("court_closures").Find(ctx, filter, opts)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	closures := make([]CourtClosure, 0)
	if err := cur.All(ctx, &closures); err != nil {
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, closures)
}

func (s *Server) courtClosureConflictsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()

	courtIDs, err := parseObjectIDList(m["court_ids"])
	if err != nil || len(courtIDs) == 0 {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	rawStart, ok := paramString(m, "start_date")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	startDate, startDay, err := parseClosureDate(rawStart, s.loc)
	if err != nil {
		return http.StatusBadRequest, err
	}

	endDate, endDay, err := parseOptionalClosureEndDate(m, s.loc)
	if err != nil {
		return http.StatusBadRequest, err
	}
	if endDate != nil && *endDate < startDate {
		return http.StatusBadRequest, errors.New("invalid_date_range")
	}

	conflicts, err := s.findConflictingBookings(ctx, courtIDs, startDate, startDay, endDate, endDay)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, conflicts)
}

func (s *Server) saveCourtClosureHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actor := sessionUsername(sess)

	courtIDs, err := parseObjectIDList(m["court_ids"])
	if err != nil || len(courtIDs) == 0 {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	rawStart, ok := paramString(m, "start_date")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	startDate, startDay, err := parseClosureDate(rawStart, s.loc)
	if err != nil {
		return http.StatusBadRequest, err
	}

	endDate, endDay, err := parseOptionalClosureEndDate(m, s.loc)
	if err != nil {
		return http.StatusBadRequest, err
	}
	if endDate != nil && *endDate < startDate {
		return http.StatusBadRequest, errors.New("invalid_date_range")
	}

	cancelBookingIDs, err := parseOptionalObjectIDListParam(m, "cancel_booking_ids")
	if err != nil {
		return http.StatusBadRequest, err
	}

	// Verify all referenced courts exist.
	courtNames, err := s.loadCourtNamesByID(ctx, courtIDs)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if len(courtNames) != len(courtIDs) {
		return http.StatusNotFound, errors.New("not_found")
	}

	idStr, _ := paramString(m, "_id")
	isCreate := idStr == "" || idStr == "new"

	now := s.currentTime()
	todayStr := now.In(s.loc).Format(dateOnlyLayout)
	closuresCol := s.db.Collection("court_closures")

	var closure CourtClosure
	if isCreate {
		if startDate < todayStr {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryCourt,
				Action:   AuditActionCreate,
				AssetID:  "new",
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Denied creating court closure with past start date %s", startDate),
			})
			return http.StatusBadRequest, errors.New("invalid_closure_start_date")
		}

		closure = CourtClosure{
			ID:        bson.NewObjectID(),
			CourtIDs:  courtIDs,
			StartDate: startDate,
			EndDate:   endDate,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if _, err := closuresCol.InsertOne(ctx, &closure); err != nil {
			return http.StatusInternalServerError, err
		}

		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryCourt,
			Action:   AuditActionCreate,
			AssetID:  closure.ID.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Closed court(s) %s (%s)", joinCourtNames(courtIDs, courtNames), formatClosureRangeForAudit(startDate, endDate)),
		})
	} else {
		id, err := bson.ObjectIDFromHex(idStr)
		if err != nil {
			return http.StatusNotFound, errors.New("not_found")
		}

		var existing CourtClosure
		if err := closuresCol.FindOne(ctx, bson.M{"_id": id}).Decode(&existing); err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return http.StatusNotFound, errors.New("not_found")
			}
			return http.StatusInternalServerError, err
		}

		if existing.StartDate <= todayStr {
			if startDate != existing.StartDate {
				s.recordAudit(ctx, r, auditEvent{
					UserID:   actor,
					Category: AuditCategoryCourt,
					Action:   AuditActionUpdate,
					AssetID:  id.Hex(),
					Status:   AuditStatusDenied,
					Message:  fmt.Sprintf("Denied changing start date of active court closure %s", id.Hex()),
				})
				return http.StatusBadRequest, errors.New("closure_already_started")
			}
		} else if startDate < todayStr {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryCourt,
				Action:   AuditActionUpdate,
				AssetID:  id.Hex(),
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Denied updating court closure %s with past start date %s", id.Hex(), startDate),
			})
			return http.StatusBadRequest, errors.New("invalid_closure_start_date")
		}

		if _, err := closuresCol.UpdateOne(ctx, bson.M{"_id": id}, bson.M{
			"$set": bson.M{
				"court_ids":  courtIDs,
				"start_date": startDate,
				"end_date":   endDate,
				"updated_at": now,
			},
		}); err != nil {
			return http.StatusInternalServerError, err
		}

		closure = CourtClosure{
			ID:        id,
			CourtIDs:  courtIDs,
			StartDate: startDate,
			EndDate:   endDate,
			CreatedAt: existing.CreatedAt,
			UpdatedAt: now,
		}

		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryCourt,
			Action:   AuditActionUpdate,
			AssetID:  id.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Updated closure for court(s) %s (%s)", joinCourtNames(courtIDs, courtNames), formatClosureRangeForAudit(startDate, endDate)),
		})
	}

	if len(cancelBookingIDs) > 0 {
		if err := s.cancelConflictingBookings(ctx, r, actor, cancelBookingIDs, startDate, startDay, endDate, endDay); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	return writeJSON(w, &closure)
}

func (s *Server) deleteCourtClosureHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	var deleted CourtClosure
	err = s.db.Collection("court_closures").FindOneAndDelete(ctx, bson.M{"_id": id}).Decode(&deleted)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	courtNames, _ := s.loadCourtNamesByID(ctx, deleted.CourtIDs)
	s.recordAudit(ctx, r, auditEvent{
		UserID:   sessionUsername(sess),
		Category: AuditCategoryCourt,
		Action:   AuditActionDelete,
		AssetID:  id.Hex(),
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Removed closure for court(s) %s (%s)", joinCourtNames(deleted.CourtIDs, courtNames), formatClosureRangeForAudit(deleted.StartDate, deleted.EndDate)),
	})

	return http.StatusOK, nil
}
