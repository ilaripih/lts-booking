package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	dateTimeLayout       = "2006-01-02 15:04:05"
	maxBookingsQueryDays = 366
)

type bookingCursor struct {
	BeginMS int64  `json:"b"`
	ID      string `json:"i"`
}

type decodedBookingCursor struct {
	begin time.Time
	id    bson.ObjectID
}

func encodeBookingCursor(c decodedBookingCursor) string {
	return encodeCursorToken(bookingCursor{
		BeginMS: c.begin.UnixMilli(),
		ID:      c.id.Hex(),
	})
}

func decodeBookingCursor(token string) (decodedBookingCursor, error) {
	var c bookingCursor
	if err := decodeCursorToken(token, &c); err != nil {
		return decodedBookingCursor{}, err
	}
	id, err := bson.ObjectIDFromHex(c.ID)
	if err != nil {
		return decodedBookingCursor{}, errors.New("invalid_cursor")
	}
	return decodedBookingCursor{
		begin: time.UnixMilli(c.BeginMS).UTC(),
		id:    id,
	}, nil
}

func (s *Server) generateTimestamp(date string, minutesFromMidnight int) (time.Time, error) {
	hours := minutesFromMidnight / 60
	minutes := minutesFromMidnight % 60
	tsStr := fmt.Sprintf("%s %02d:%02d:00", date, hours, minutes)
	ts, err := time.ParseInLocation(dateTimeLayout, tsStr, s.loc)
	if err != nil {
		return time.Time{}, err
	}
	return ts, nil
}

func (s *Server) isCourtBooked(ctx context.Context, id bson.ObjectID, begin, end time.Time, c *mongo.Collection) (bool, error) {
	cur, err := c.Find(ctx, bson.M{
		"court_id": id,
		"begin":    bson.M{"$lt": end},
		"$or": []bson.M{
			{
				"end": bson.M{"$gt": begin},
			},
			{
				"weekday": int(begin.Weekday()),
				"expires_at": bson.M{
					"$not": bson.M{"$lte": end},
				},
			},
		},
		"cancellations": bson.M{
			"$not": bson.M{
				"$elemMatch": bson.M{
					"begin": bson.M{"$lt": end},
					"end":   bson.M{"$gt": begin},
				},
			},
		},
	})
	if err != nil {
		return false, err
	}
	defer func() { _ = cur.Close(ctx) }()

	var bookings []Booking
	if err := cur.All(ctx, &bookings); err != nil {
		return false, err
	}

	tBegin := begin.Hour()*60 + begin.Minute()
	tEnd := end.Hour()*60 + end.Minute()
	for _, b := range bookings {
		bBeginLoc := b.Begin.In(s.loc)
		bEndLoc := b.End.In(s.loc)
		bBegin := bBeginLoc.Hour()*60 + bBeginLoc.Minute()
		bEnd := bEndLoc.Hour()*60 + bEndLoc.Minute()
		if tBegin < bEnd && tEnd > bBegin {
			return true, nil
		}
	}

	return false, nil
}

func (s *Server) bookingHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	find := bson.M{"_id": id}
	if !isAdminSession(sess) {
		find["username"] = sessionUsername(sess)
	}

	ctx := r.Context()
	c := s.db.Collection("bookings")
	var booking Booking
	if err := c.FindOne(ctx, find).Decode(&booking); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	if isAdminSession(sess) && booking.Username != "" {
		count, err := s.db.Collection("users").CountDocuments(ctx, bson.M{"username": booking.Username})
		if err != nil {
			return http.StatusInternalServerError, err
		}
		booking.UserDeleted = count == 0
	}

	return writeJSON(w, &booking)
}

type bookingsQuerySpec struct {
	find              bson.M
	fields            bson.M
	hasDateRange      bool
	rangeBegin        time.Time
	rangeEnd          time.Time
	dateBeginStr      string
	dateEndStr        string
	recurring         bool
	bookingType       string
	courtIDStr        string
	hasUsernameFilter bool
	usernameFilter    string
	hasPaidFilter     bool
	paidFilter        bool
	myBookings        bool
	excludeChildren   bool
	sortDesc          bool
	isAdmin           bool
	myUsername        string
}

func (q *bookingsQuerySpec) pageLink(limit int, cursorParam, cursorValue string) string {
	params := url.Values{}
	if q.hasDateRange {
		params.Set("date_begin", q.dateBeginStr)
		params.Set("date_end", q.dateEndStr)
	}
	params.Set("limit", strconv.Itoa(limit))
	if q.recurring {
		params.Set("recurring", "true")
	}
	if q.bookingType != "" {
		params.Set("booking_type", q.bookingType)
	}
	if q.courtIDStr != "" {
		params.Set("court_id", q.courtIDStr)
	}
	if q.hasUsernameFilter {
		params.Set("username", q.usernameFilter)
	}
	if q.hasPaidFilter {
		params.Set("paid", strconv.FormatBool(q.paidFilter))
	}
	if q.myBookings {
		params.Set("my_bookings", "true")
	}
	if q.excludeChildren {
		params.Set("exclude_children", "true")
	}
	if q.sortDesc {
		params.Set("sort_desc", "true")
	}
	params.Set(cursorParam, cursorValue)
	return "/api/bookings?" + params.Encode()
}

func (s *Server) buildBookingsQuery(m map[string]any, sess *SessionInfo) (*bookingsQuerySpec, int, error) {
	_, hasBeginKey := m["date_begin"]
	_, hasEndKey := m["date_end"]
	if hasBeginKey != hasEndKey {
		return nil, http.StatusBadRequest, errors.New("missing_parameter")
	}

	recurring, _ := paramBool(m, "recurring")

	find := bson.M{}
	var hasDateRange bool
	var beginStr, endStr string
	var begin, end time.Time
	if hasBeginKey {
		var ok bool
		beginStr, ok = paramString(m, "date_begin")
		if !ok {
			return nil, http.StatusBadRequest, errors.New("invalid_parameter")
		}
		endStr, ok = paramString(m, "date_end")
		if !ok {
			return nil, http.StatusBadRequest, errors.New("invalid_parameter")
		}

		var err error
		begin, err = time.ParseInLocation(dateTimeLayout, beginStr+" 00:00:00", s.loc)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		end, err = time.ParseInLocation(dateTimeLayout, endStr+" 23:59:59", s.loc)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		hasDateRange = true

		find["end"] = bson.M{"$lte": end}
		find["cancellations"] = bson.M{
			"$not": bson.M{
				"$elemMatch": bson.M{
					"begin": bson.M{"$gte": begin},
					"end":   bson.M{"$lte": end},
				},
			},
		}
		if !recurring {
			find["begin"] = bson.M{"$gte": begin, "$lte": end}
		} else {
			find["$or"] = []bson.M{
				{
					"begin": bson.M{"$gte": begin},
				},
				{
					"weekday": int(begin.Weekday()),
					"expires_at": bson.M{
						"$not": bson.M{"$lte": end},
					},
				},
			}
		}
	} else if recurring {
		return nil, http.StatusBadRequest, errors.New("missing_parameter")
	}

	var bookingType string
	if val, ok := m["booking_type"]; ok {
		bt, ok := val.(string)
		if !ok {
			return nil, http.StatusBadRequest, errors.New("invalid booking_type")
		}
		switch bt {
		case "one-off":
			find["weekday"] = bson.M{"$in": []any{nil, false, -1}}
		case "weekly":
			find["weekday"] = bson.M{"$gte": 0}
		default:
			return nil, http.StatusBadRequest, errors.New("invalid booking_type")
		}
		bookingType = bt
	}

	fields := bson.M{
		"_id":          1,
		"court_id":     1,
		"begin":        1,
		"end":          1,
		"title":        1,
		"custom_title": 1,
		"weekday":      1,
		"parent":       1,
		"expires_at":   1,
		"username":     1,
	}

	var courtIDStr string
	if val, ok := m["court_id"]; ok {
		idStr, ok := val.(string)
		if !ok {
			return nil, http.StatusNotFound, errors.New("not_found")
		}
		courtID, err := bson.ObjectIDFromHex(idStr)
		if err != nil {
			return nil, http.StatusNotFound, errors.New("not_found")
		}
		find["court_id"] = courtID
		courtIDStr = idStr
	}

	isAdmin := isAdminSession(sess)
	var hasUsernameFilter bool
	var usernameFilter string
	var hasPaidFilter bool
	var paidFilter bool
	if isAdmin {
		fields["created_at"] = 1
		fields["paid_at"] = 1
		fields["payment_type"] = 1
		if username, ok := paramString(m, "username"); ok {
			find["username"] = username
			hasUsernameFilter = true
			usernameFilter = username
		}
		if _, ok := m["paid"]; ok {
			paid, valid := paramBool(m, "paid")
			if !valid {
				return nil, http.StatusBadRequest, errors.New("invalid_parameter")
			}
			hasPaidFilter = true
			paidFilter = paid
			if paid {
				find["paid_at"] = bson.M{"$ne": nil}
			} else {
				find["paid_at"] = nil
			}
		}
	} else {
		if _, ok := m["username"]; ok {
			return nil, http.StatusUnauthorized, errors.New("unauthorized")
		}
		if _, ok := m["paid"]; ok {
			return nil, http.StatusUnauthorized, errors.New("unauthorized")
		}
	}

	myUsername := sessionUsername(sess)
	myBookings := false
	if filterMyBookings, ok := paramBool(m, "my_bookings"); ok && filterMyBookings {
		if myUsername == "" {
			return nil, http.StatusUnauthorized, errors.New("unauthorized")
		}
		find["username"] = myUsername
		myBookings = true
	}

	excludeChildren, _ := paramBool(m, "exclude_children")
	if excludeChildren {
		find["parent"] = nil
	}

	sortDesc, _ := paramBool(m, "sort_desc")

	return &bookingsQuerySpec{
		find:              find,
		fields:            fields,
		hasDateRange:      hasDateRange,
		rangeBegin:        begin,
		rangeEnd:          end,
		dateBeginStr:      beginStr,
		dateEndStr:        endStr,
		recurring:         recurring,
		bookingType:       bookingType,
		courtIDStr:        courtIDStr,
		hasUsernameFilter: hasUsernameFilter,
		usernameFilter:    usernameFilter,
		hasPaidFilter:     hasPaidFilter,
		paidFilter:        paidFilter,
		myBookings:        myBookings,
		excludeChildren:   excludeChildren,
		sortDesc:          sortDesc,
		isAdmin:           isAdmin,
		myUsername:        myUsername,
	}, http.StatusOK, nil
}

func buildCursorFilter(q *bookingsQuerySpec, cursor decodedBookingCursor, dir int) bson.M {
	base := cloneFilter(q.find)

	op := "$gt"
	if dir < 0 {
		op = "$lt"
	}

	// Tighten the top-level begin range bound when not using the recurring $or
	// branch so MongoDB starts the index scan directly at cursor.begin.
	if !q.recurring {
		if q.hasDateRange {
			if dir < 0 {
				maxBegin := q.rangeEnd
				if cursor.begin.Before(maxBegin) {
					maxBegin = cursor.begin
				}
				base["begin"] = bson.M{"$gte": q.rangeBegin, "$lte": maxBegin}
			} else {
				minBegin := q.rangeBegin
				if cursor.begin.After(minBegin) {
					minBegin = cursor.begin
				}
				base["begin"] = bson.M{"$gte": minBegin, "$lte": q.rangeEnd}
			}
		} else {
			if dir < 0 {
				base["begin"] = bson.M{"$lte": cursor.begin}
			} else {
				base["begin"] = bson.M{"$gte": cursor.begin}
			}
		}
	}

	cursorCond := bson.M{
		"$or": []bson.M{
			{"begin": bson.M{op: cursor.begin}},
			{"begin": cursor.begin, "_id": bson.M{op: cursor.id}},
		},
	}

	return bson.M{
		"$and": []bson.M{base, cursorCond},
	}
}

func (s *Server) bookingsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	q, status, err := s.buildBookingsQuery(m, sess)
	if err != nil {
		return status, err
	}
	if q.hasDateRange {
		if q.rangeEnd.Before(q.rangeBegin) {
			return http.StatusBadRequest, errors.New("invalid_date_range")
		}
		if q.rangeBegin.AddDate(0, 0, maxBookingsQueryDays).Before(q.rangeEnd) {
			return http.StatusBadRequest, errors.New("date_range_too_large")
		}
	}

	sortOrder := 1
	if q.sortDesc {
		sortOrder = -1
	}

	c := s.db.Collection("bookings")
	opts := options.Find().
		SetSort(bson.D{{Key: "begin", Value: sortOrder}, {Key: "_id", Value: sortOrder}}).
		SetProjection(q.fields)
	cur, err := c.Find(ctx, q.find, opts)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	bookings := make([]Booking, 0)
	if err := cur.All(ctx, &bookings); err != nil {
		return http.StatusInternalServerError, err
	}

	if !q.isAdmin {
		if err := s.redactBookingsForNonAdmin(ctx, bookings, q.myUsername); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	return writeJSON(w, bookings)
}

func (s *Server) bookingsPageHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	q, status, err := s.buildBookingsQuery(m, sess)
	if err != nil {
		return status, err
	}

	pageParams, err := parseCursorPageParams(m)
	if err != nil {
		return http.StatusBadRequest, err
	}

	primaryDir := 1
	if q.sortDesc {
		primaryDir = -1
	}

	page, status, err := executeCursorPage(ctx, cursorPageSpec[Booking, decodedBookingCursor]{
		collection:   s.db.Collection("bookings"),
		baseFilter:   q.find,
		projection:   q.fields,
		primaryDir:   primaryDir,
		params:       pageParams,
		decodeCursor: decodeBookingCursor,
		encodeCursor: encodeBookingCursor,
		cursorOfItem: func(b Booking) decodedBookingCursor {
			return decodedBookingCursor{begin: b.Begin, id: b.ID}
		},
		buildFilter: func(c decodedBookingCursor, dir int) bson.M {
			return buildCursorFilter(q, c, dir)
		},
		buildSort: func(dir int) bson.D {
			return bson.D{{Key: "begin", Value: dir}, {Key: "_id", Value: dir}}
		},
		buildPageLink: q.pageLink,
	})
	if err != nil {
		return status, err
	}

	if !q.isAdmin {
		if err := s.redactBookingsForNonAdmin(ctx, page.Items, q.myUsername); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	resp := BookingsPageResponse{
		Bookings:   page.Items,
		Limit:      page.Limit,
		HasNext:    page.HasNext,
		HasPrev:    page.HasPrev,
		NextCursor: page.NextCursor,
		PrevCursor: page.PrevCursor,
		Links:      page.Links,
	}
	setPaginationLinkHeader(w, resp.Links)

	return writeJSON(w, &resp)
}

func (s *Server) resolveCustomTitles(ctx context.Context, bookings []Booking) ([]bool, error) {
	// Legacy bookings created before custom_title was stored need a user lookup
	// to distinguish admin custom titles from user names.
	legacyUserSet := make(map[string]struct{})
	for i := range bookings {
		if bookings[i].CustomTitle == nil && bookings[i].Username != "" {
			legacyUserSet[bookings[i].Username] = struct{}{}
		}
	}

	var legacyUsers map[string]User
	if len(legacyUserSet) > 0 {
		usernames := make([]string, 0, len(legacyUserSet))
		for u := range legacyUserSet {
			usernames = append(usernames, u)
		}
		cur, err := s.db.Collection("users").Find(
			ctx,
			bson.M{"username": bson.M{"$in": usernames}},
			options.Find().SetProjection(bson.M{"username": 1, "name": 1, "level": 1}),
		)
		if err != nil {
			return nil, err
		}
		defer func() { _ = cur.Close(ctx) }()

		var users []User
		if err := cur.All(ctx, &users); err != nil {
			return nil, err
		}
		legacyUsers = make(map[string]User, len(users))
		for _, u := range users {
			legacyUsers[u.Username] = u
		}
	}

	result := make([]bool, len(bookings))
	for i := range bookings {
		if bookings[i].CustomTitle != nil {
			result[i] = *bookings[i].CustomTitle
		} else if u, ok := legacyUsers[bookings[i].Username]; ok {
			result[i] = isAdminLevel(u.Level) && bookings[i].Title != "" && bookings[i].Title != u.Name
		}
	}

	return result, nil
}

func (s *Server) redactBookingsForNonAdmin(ctx context.Context, bookings []Booking, myUsername string) error {
	toCheck := make([]Booking, 0, len(bookings))
	checkIdx := make([]int, 0, len(bookings))
	for i := range bookings {
		if myUsername != "" && bookings[i].Username == myUsername {
			continue
		}
		toCheck = append(toCheck, bookings[i])
		checkIdx = append(checkIdx, i)
	}

	customTitles, err := s.resolveCustomTitles(ctx, toCheck)
	if err != nil {
		return err
	}

	for j, idx := range checkIdx {
		bookings[idx].Username = ""
		if !customTitles[j] {
			bookings[idx].Title = ""
		}
	}

	return nil
}

func formatMinutesHHMM(minutes int) string {
	return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60)
}

func (s *Server) bookHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	isAdmin := isAdminSession(sess)
	myUsername := sessionUsername(sess)
	if !isAdmin {
		if allowed, retryAfter := s.bookingMutationLimiter.Allow(myUsername); !allowed {
			setRetryAfterHeader(w, retryAfter)
			slog.Warn("booking mutation rate limited", "username", sanitizeLogValue(myUsername))
			return http.StatusTooManyRequests, errors.New("rate_limited")
		}
	}
	if !isAdmin && !s.hasFullUserDetails(ctx, sess) {
		courtIDStr, _ := paramString(m, "court_id")
		s.recordAudit(ctx, r, auditEvent{
			UserID:   myUsername,
			Category: AuditCategoryBooking,
			Action:   AuditActionCreate,
			AssetID:  courtIDStr,
			Status:   AuditStatusDenied,
			Message:  "Booking denied: missing required user details",
		})
		return http.StatusUnauthorized, errors.New("missing_user_details")
	}

	courtIDStr, ok := paramString(m, "court_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	dateStr, ok := paramString(m, "date")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	beginNum, ok := paramInt(m, "time_begin")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	endNum, ok := paramInt(m, "time_end")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	extraInfo, _ := paramString(m, "extra_info")

	courtID, err := bson.ObjectIDFromHex(courtIDStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	begin, err := s.generateTimestamp(dateStr, beginNum)
	if err != nil {
		return http.StatusBadRequest, err
	}
	end, err := s.generateTimestamp(dateStr, endNum)
	if err != nil {
		return http.StatusBadRequest, err
	}

	now := time.Now()
	if !begin.Before(end) || now.After(begin) {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   myUsername,
			Category: AuditCategoryBooking,
			Action:   AuditActionCreate,
			AssetID:  courtID.Hex(),
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Booking denied for %s %s-%s: court unavailable", dateStr, formatMinutesHHMM(beginNum), formatMinutesHHMM(endNum)),
		})
		return http.StatusBadRequest, errors.New("court_unavailable")
	}

	dayPrefix := "week_days"
	switch begin.Weekday() {
	case time.Saturday:
		dayPrefix = "saturday"
	case time.Sunday:
		dayPrefix = "sunday"
	}
	fieldOpen := dayPrefix + "_open"
	fieldClose := dayPrefix + "_close"

	courtsCol := s.db.Collection("courts")
	bookingsCol := s.db.Collection("bookings")

	var court Court
	if err := courtsCol.FindOne(ctx, bson.M{"_id": courtID}).Decode(&court); err != nil {
		return http.StatusNotFound, err
	}
	courtIDs := append(append([]bson.ObjectID{}, court.Targets...), courtID)

	dayOfWeek := -1
	title := ""
	if sess != nil && sess.User != nil {
		title = sess.User.Name
	}
	hasCustomTitle := false
	if isAdmin {
		if customTitle, ok := paramString(m, "title"); ok {
			customTitle = strings.TrimSpace(customTitle)
			if customTitle != "" {
				title = customTitle
				hasCustomTitle = true
			}
		}
		if recurring, ok := paramBool(m, "recurring"); ok && recurring {
			dayOfWeek = int(begin.Weekday())
		}
	}

	// Checking that the court is free and inserting the booking needs to be
	// one atomic operation.
	s.bookMu.Lock()
	defer s.bookMu.Unlock()

	isClosed, err := s.isAnyCourtClosedOnDate(ctx, courtIDs, dateStr)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if isClosed {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   myUsername,
			Category: AuditCategoryBooking,
			Action:   AuditActionCreate,
			AssetID:  courtID.Hex(),
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Booking denied for court %q (%s %s-%s): court closed", court.Name, dateStr, formatMinutesHHMM(beginNum), formatMinutesHHMM(endNum)),
		})
		return http.StatusBadRequest, errors.New("court_closed")
	}

	for _, cID := range courtIDs {
		var targetCourt Court
		if err := courtsCol.FindOne(ctx, bson.M{
			"_id":      cID,
			fieldOpen:  bson.M{"$lte": beginNum},
			fieldClose: bson.M{"$gte": endNum},
		}).Decode(&targetCourt); err != nil {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   myUsername,
				Category: AuditCategoryBooking,
				Action:   AuditActionCreate,
				AssetID:  courtID.Hex(),
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Booking denied for court %q (%s %s-%s): court unavailable", court.Name, dateStr, formatMinutesHHMM(beginNum), formatMinutesHHMM(endNum)),
			})
			return http.StatusBadRequest, errors.New("court_unavailable")
		}

		if !isAdmin && targetCourt.MaxBookingLength*60 < (endNum-beginNum) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   myUsername,
				Category: AuditCategoryBooking,
				Action:   AuditActionCreate,
				AssetID:  courtID.Hex(),
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Booking denied for court %q (%s %s-%s): max booking length exceeded", court.Name, dateStr, formatMinutesHHMM(beginNum), formatMinutesHHMM(endNum)),
			})
			return http.StatusBadRequest, errors.New("max_booking_length_exceeded")
		}

		isBooked, err := s.isCourtBooked(ctx, cID, begin, end, bookingsCol)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if isBooked {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   myUsername,
				Category: AuditCategoryBooking,
				Action:   AuditActionCreate,
				AssetID:  courtID.Hex(),
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Booking denied for court %q (%s %s-%s): court already booked", court.Name, dateStr, formatMinutesHHMM(beginNum), formatMinutesHHMM(endNum)),
			})
			return http.StatusBadRequest, errors.New("court_already_booked")
		}

		if !isAdmin {
			// Find number of future bookings to this court.
			count, err := bookingsCol.CountDocuments(ctx, bson.M{
				"username": myUsername,
				"court_id": cID,
				"begin":    bson.M{"$gt": now},
			})
			if err != nil {
				return http.StatusInternalServerError, err
			}
			if int(count) >= targetCourt.MaxBookings {
				s.recordAudit(ctx, r, auditEvent{
					UserID:   myUsername,
					Category: AuditCategoryBooking,
					Action:   AuditActionCreate,
					AssetID:  courtID.Hex(),
					Status:   AuditStatusDenied,
					Message:  fmt.Sprintf("Booking denied for court %q (%s %s-%s): max bookings exceeded", court.Name, dateStr, formatMinutesHHMM(beginNum), formatMinutesHHMM(endNum)),
				})
				return http.StatusBadRequest, errors.New("max_bookings_exceeded")
			}
		}
	}

	parentID := bson.NewObjectID()
	for _, cID := range courtIDs {
		booking := bson.M{
			"username":     myUsername,
			"title":        title,
			"custom_title": hasCustomTitle,
			"court_id":     cID,
			"begin":        begin,
			"end":          end,
			"created_at":   now,
			"weekday":      dayOfWeek,
			"extra_info":   extraInfo,
		}
		var id bson.ObjectID
		if cID != courtID {
			id = bson.NewObjectID()
			booking["parent"] = parentID
		} else {
			id = parentID
		}
		booking["_id"] = id
		if _, err := bookingsCol.InsertOne(ctx, booking); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	msg := fmt.Sprintf("Booked court %q for %s %s-%s", court.Name, dateStr, formatMinutesHHMM(beginNum), formatMinutesHHMM(endNum))
	if dayOfWeek >= 0 {
		msg += " (recurring)"
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   myUsername,
		Category: AuditCategoryBooking,
		Action:   AuditActionCreate,
		AssetID:  parentID.Hex(),
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return http.StatusOK, nil
}

func (s *Server) cancelBookingHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actor := sessionUsername(sess)
	if !isAdminSession(sess) {
		if allowed, retryAfter := s.bookingMutationLimiter.Allow(actor); !allowed {
			setRetryAfterHeader(w, retryAfter)
			slog.Warn("booking cancellation rate limited", "username", sanitizeLogValue(actor))
			return http.StatusTooManyRequests, errors.New("rate_limited")
		}
	}
	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	bookingsCol := s.db.Collection("bookings")

	if dateStr, ok := paramString(m, "date"); ok && dateStr != "" && isAdminSession(sess) {
		begin, err := s.generateTimestamp(dateStr, 0)
		if err != nil {
			return http.StatusBadRequest, err
		}
		end, err := s.generateTimestamp(dateStr, (24*60)-1)
		if err != nil {
			return http.StatusBadRequest, err
		}

		res, err := bookingsCol.UpdateMany(ctx, bson.M{
			"$or": []bson.M{
				{"_id": id},
				{"parent": id},
			},
		}, bson.M{
			"$push": bson.M{
				"cancellations": bson.M{
					"begin": begin,
					"end":   end,
				},
			},
		})
		if err != nil {
			return http.StatusBadRequest, err
		}
		if res.MatchedCount == 0 {
			return http.StatusNotFound, errors.New("not_found")
		}

		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryBooking,
			Action:   AuditActionDelete,
			AssetID:  id.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Cancelled recurring booking occurrence on %s", dateStr),
		})

		return http.StatusOK, nil
	}

	var booking Booking
	if err := bookingsCol.FindOne(ctx, bson.M{"_id": id}).Decode(&booking); err != nil {
		return http.StatusNotFound, err
	}

	courtsCol := s.db.Collection("courts")
	var court Court
	if err := courtsCol.FindOne(ctx, bson.M{"_id": booking.CourtID}).Decode(&court); err != nil {
		return http.StatusInternalServerError, err
	}

	fields := bson.M{"_id": id}
	if !isAdminSession(sess) {
		fields["username"] = actor
		fields["begin"] = bson.M{"$gt": time.Now().Add(time.Hour * time.Duration(court.CancellationPeriod))}
	}

	res, err := bookingsCol.DeleteOne(ctx, fields)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.DeletedCount == 0 {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryBooking,
			Action:   AuditActionDelete,
			AssetID:  id.Hex(),
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied cancelling booking on court %q (%s): unauthorized or past cancellation deadline", court.Name, booking.Begin.In(s.loc).Format("2006-01-02 15:04")),
		})
		return http.StatusBadRequest, errors.New("not_found")
	}
	if _, err := bookingsCol.DeleteMany(ctx, bson.M{"parent": id}); err != nil {
		return http.StatusInternalServerError, err
	}

	msg := fmt.Sprintf("Cancelled booking on court %q (%s)", court.Name, booking.Begin.In(s.loc).Format("2006-01-02 15:04"))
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

	return http.StatusOK, nil
}

func (s *Server) setBookingPaymentHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	rawPaymentType, ok := paramString(m, "payment_type")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	paymentType := rawPaymentType

	values := bson.M{}
	if paymentType == "not_paid" {
		paymentType = ""
		values["paid_at"] = nil
	} else {
		values["paid_at"] = time.Now()
	}
	values["payment_type"] = paymentType

	var expiresAtPtr *time.Time
	expiresAtStr, _ := paramString(m, "expires_at")
	if expiresAtStr != "" {
		expiresAt, err := time.ParseInLocation(dateTimeLayout, expiresAtStr+" 23:59:59", s.loc)
		if err != nil {
			return http.StatusBadRequest, err
		}
		expiresAtPtr = &expiresAt
	}
	values["expires_at"] = expiresAtPtr

	c := s.db.Collection("bookings")
	res, err := c.UpdateMany(ctx, bson.M{
		"$or": []bson.M{
			{"_id": id},
			{"parent": id},
		},
	}, bson.M{"$set": values})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	msg := fmt.Sprintf("Updated booking payment status to %q", rawPaymentType)
	if expiresAtStr != "" {
		msg += fmt.Sprintf(" (expires %s)", expiresAtStr)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   sessionUsername(sess),
		Category: AuditCategoryBooking,
		Action:   AuditActionUpdate,
		AssetID:  id.Hex(),
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return http.StatusOK, nil
}
