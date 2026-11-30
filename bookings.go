package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	dateTimeLayout          = "2006-01-02 15:04:05"
	defaultBookingsPageSize = 25
	maxBookingsPageSize     = 100
)

type bookingCursor struct {
	BeginMS int64  `json:"b"`
	ID      string `json:"i"`
}

func encodeBookingCursor(begin time.Time, id bson.ObjectID) string {
	raw, err := json.Marshal(bookingCursor{
		BeginMS: begin.UnixMilli(),
		ID:      id.Hex(),
	})
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeBookingCursor(token string) (time.Time, bson.ObjectID, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return time.Time{}, bson.NilObjectID, errors.New("invalid_cursor")
	}
	var c bookingCursor
	if err := json.Unmarshal(raw, &c); err != nil {
		return time.Time{}, bson.NilObjectID, errors.New("invalid_cursor")
	}
	id, err := bson.ObjectIDFromHex(c.ID)
	if err != nil {
		return time.Time{}, bson.NilObjectID, errors.New("invalid_cursor")
	}
	return time.UnixMilli(c.BeginMS).UTC(), id, nil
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

func (s *Server) bookingHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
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

	c := s.db.Collection("bookings")
	var booking Booking
	if err := c.FindOne(r.Context(), find).Decode(&booking); err != nil {
		return http.StatusNotFound, err
	}

	return writeJSON(w, &booking)
}

type bookingsQuerySpec struct {
	find              bson.M
	fields            bson.M
	rangeBegin        time.Time
	rangeEnd          time.Time
	dateBeginStr      string
	dateEndStr        string
	recurring         bool
	bookingType       string
	courtIDStr        string
	hasUsernameFilter bool
	usernameFilter    string
	myBookings        bool
	sortDesc          bool
	isAdmin           bool
	myUsername        string
}

func (q *bookingsQuerySpec) pageLink(limit int, cursorParam, cursorValue string) string {
	params := url.Values{}
	params.Set("date_begin", q.dateBeginStr)
	params.Set("date_end", q.dateEndStr)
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
	if q.myBookings {
		params.Set("my_bookings", "true")
	}
	if q.sortDesc {
		params.Set("sort_desc", "true")
	}
	params.Set(cursorParam, cursorValue)
	return "/api/bookings?" + params.Encode()
}

func (s *Server) buildBookingsQuery(m map[string]any, sess *sessions.Session) (*bookingsQuerySpec, int, error) {
	beginStr, ok := paramString(m, "date_begin")
	if !ok {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}
	endStr, ok := paramString(m, "date_end")
	if !ok {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}

	begin, err := time.ParseInLocation(dateTimeLayout, beginStr+" 00:00:00", s.loc)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	end, err := time.ParseInLocation(dateTimeLayout, endStr+" 23:59:59", s.loc)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}

	recurring, _ := paramBool(m, "recurring")

	find := bson.M{
		"end": bson.M{"$lte": end},
		"cancellations": bson.M{
			"$not": bson.M{
				"$elemMatch": bson.M{
					"begin": bson.M{"$gte": begin},
					"end":   bson.M{"$lte": end},
				},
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
	if isAdmin {
		fields["created_at"] = 1
		fields["paid_at"] = 1
		fields["payment_type"] = 1
		if username, ok := paramString(m, "username"); ok {
			find["username"] = username
			hasUsernameFilter = true
			usernameFilter = username
		}
	} else if _, ok := m["username"]; ok {
		return nil, http.StatusUnauthorized, errors.New("unauthorized")
	}

	myUsername := sessionUsername(sess)
	myBookings := false
	if filterMyBookings, ok := paramBool(m, "my_bookings"); ok && filterMyBookings {
		find["username"] = myUsername
		myBookings = true
	}

	sortDesc, _ := paramBool(m, "sort_desc")

	return &bookingsQuerySpec{
		find:              find,
		fields:            fields,
		rangeBegin:        begin,
		rangeEnd:          end,
		dateBeginStr:      beginStr,
		dateEndStr:        endStr,
		recurring:         recurring,
		bookingType:       bookingType,
		courtIDStr:        courtIDStr,
		hasUsernameFilter: hasUsernameFilter,
		usernameFilter:    usernameFilter,
		myBookings:        myBookings,
		sortDesc:          sortDesc,
		isAdmin:           isAdmin,
		myUsername:        myUsername,
	}, http.StatusOK, nil
}

func buildCursorFilter(q *bookingsQuerySpec, cursorBegin time.Time, cursorID bson.ObjectID, dir int) bson.M {
	base := make(bson.M, len(q.find))
	for k, v := range q.find {
		base[k] = v
	}

	op := "$gt"
	if dir < 0 {
		op = "$lt"
	}

	// Tighten the top-level begin range bound when not using the recurring $or
	// branch so MongoDB starts the index scan directly at cursorBegin within
	// [rangeBegin, rangeEnd].
	if !q.recurring {
		if dir < 0 {
			maxBegin := q.rangeEnd
			if cursorBegin.Before(maxBegin) {
				maxBegin = cursorBegin
			}
			base["begin"] = bson.M{"$gte": q.rangeBegin, "$lte": maxBegin}
		} else {
			minBegin := q.rangeBegin
			if cursorBegin.After(minBegin) {
				minBegin = cursorBegin
			}
			base["begin"] = bson.M{"$gte": minBegin, "$lte": q.rangeEnd}
		}
	}

	cursorCond := bson.M{
		"$or": []bson.M{
			{"begin": bson.M{op: cursorBegin}},
			{"begin": cursorBegin, "_id": bson.M{op: cursorID}},
		},
	}

	return bson.M{
		"$and": []bson.M{base, cursorCond},
	}
}

func hasBookingBeyond(ctx context.Context, c *mongo.Collection, q *bookingsQuerySpec, cursorBegin time.Time, cursorID bson.ObjectID, dir int) (bool, error) {
	filter := buildCursorFilter(q, cursorBegin, cursorID, dir)
	opts := options.FindOne().
		SetSort(bson.D{{Key: "begin", Value: dir}, {Key: "_id", Value: dir}}).
		SetProjection(bson.M{"_id": 1})
	err := c.FindOne(ctx, filter, opts).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *Server) bookingsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	q, status, err := s.buildBookingsQuery(m, sess)
	if err != nil {
		return status, err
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

func (s *Server) bookingsPageHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	q, status, err := s.buildBookingsQuery(m, sess)
	if err != nil {
		return status, err
	}

	limit := defaultBookingsPageSize
	if _, hasLimit := m["limit"]; hasLimit {
		parsedLimit, ok := paramInt(m, "limit")
		if !ok || parsedLimit < 1 || parsedLimit > maxBookingsPageSize {
			return http.StatusBadRequest, errors.New("invalid_parameter")
		}
		limit = parsedLimit
	}

	afterToken, hasAfter := paramString(m, "after")
	if afterToken == "" {
		hasAfter = false
	}
	beforeToken, hasBefore := paramString(m, "before")
	if beforeToken == "" {
		hasBefore = false
	}
	if hasAfter && hasBefore {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	primaryDir := 1
	if q.sortDesc {
		primaryDir = -1
	}

	queryDir := primaryDir
	findFilter := q.find
	if hasAfter {
		cursorBegin, cursorID, err := decodeBookingCursor(afterToken)
		if err != nil {
			return http.StatusBadRequest, err
		}
		findFilter = buildCursorFilter(q, cursorBegin, cursorID, queryDir)
	} else if hasBefore {
		cursorBegin, cursorID, err := decodeBookingCursor(beforeToken)
		if err != nil {
			return http.StatusBadRequest, err
		}
		queryDir = -primaryDir
		findFilter = buildCursorFilter(q, cursorBegin, cursorID, queryDir)
	}

	c := s.db.Collection("bookings")
	opts := options.Find().
		SetSort(bson.D{{Key: "begin", Value: queryDir}, {Key: "_id", Value: queryDir}}).
		SetProjection(q.fields).
		SetLimit(int64(limit + 1))
	cur, err := c.Find(ctx, findFilter, opts)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	bookings := make([]Booking, 0, limit+1)
	if err := cur.All(ctx, &bookings); err != nil {
		return http.StatusInternalServerError, err
	}

	hasMoreInQueryDir := len(bookings) > limit
	if hasMoreInQueryDir {
		bookings = bookings[:limit]
	}

	if hasBefore {
		slices.Reverse(bookings)
	}

	var hasNext, hasPrev bool
	if len(bookings) > 0 {
		first := bookings[0]
		last := bookings[len(bookings)-1]
		switch {
		case hasBefore:
			hasPrev = hasMoreInQueryDir
			hasNext, err = hasBookingBeyond(ctx, c, q, last.Begin, last.ID, primaryDir)
			if err != nil {
				return http.StatusInternalServerError, err
			}
		case hasAfter:
			hasNext = hasMoreInQueryDir
			hasPrev, err = hasBookingBeyond(ctx, c, q, first.Begin, first.ID, -primaryDir)
			if err != nil {
				return http.StatusInternalServerError, err
			}
		default:
			hasNext = hasMoreInQueryDir
			hasPrev = false
		}
	}

	if !q.isAdmin {
		if err := s.redactBookingsForNonAdmin(ctx, bookings, q.myUsername); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	resp := BookingsPageResponse{
		Bookings: bookings,
		Limit:    limit,
		HasNext:  hasNext,
		HasPrev:  hasPrev,
	}
	if hasNext && len(bookings) > 0 {
		last := bookings[len(bookings)-1]
		resp.NextCursor = encodeBookingCursor(last.Begin, last.ID)
		resp.Links.Next = q.pageLink(limit, "after", resp.NextCursor)
	}
	if hasPrev && len(bookings) > 0 {
		first := bookings[0]
		resp.PrevCursor = encodeBookingCursor(first.Begin, first.ID)
		resp.Links.Prev = q.pageLink(limit, "before", resp.PrevCursor)
	}

	var linkHeaders []string
	if resp.Links.Prev != "" {
		linkHeaders = append(linkHeaders, fmt.Sprintf("<%s>; rel=\"prev\"", resp.Links.Prev))
	}
	if resp.Links.Next != "" {
		linkHeaders = append(linkHeaders, fmt.Sprintf("<%s>; rel=\"next\"", resp.Links.Next))
	}
	if len(linkHeaders) > 0 {
		w.Header().Set("Link", strings.Join(linkHeaders, ", "))
	}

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
			result[i] = u.Level == "admin" && bookings[i].Title != "" && bookings[i].Title != u.Name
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

func (s *Server) bookHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	isAdmin := isAdminSession(sess)
	if !isAdmin && !s.hasFullUserDetails(ctx, sess) {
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
	title, _ := sess.Values["name"].(string)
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

	myUsername := sessionUsername(sess)
	for _, cID := range courtIDs {
		var targetCourt Court
		if err := courtsCol.FindOne(ctx, bson.M{
			"_id":      cID,
			fieldOpen:  bson.M{"$lte": beginNum},
			fieldClose: bson.M{"$gte": endNum},
		}).Decode(&targetCourt); err != nil {
			return http.StatusBadRequest, errors.New("court_unavailable")
		}

		if !isAdmin && targetCourt.MaxBookingLength*60 < (endNum-beginNum) {
			return http.StatusBadRequest, errors.New("max_booking_length_exceeded")
		}

		isBooked, err := s.isCourtBooked(ctx, cID, begin, end, bookingsCol)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if isBooked {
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

	return http.StatusOK, nil
}

func (s *Server) cancelBookingHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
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
		fields["username"] = sessionUsername(sess)
		fields["begin"] = bson.M{"$gt": time.Now().Add(time.Hour * time.Duration(court.CancellationPeriod))}
	}

	res, err := bookingsCol.DeleteOne(ctx, fields)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.DeletedCount == 0 {
		return http.StatusBadRequest, errors.New("not_found")
	}
	if _, err := bookingsCol.DeleteMany(ctx, bson.M{"parent": id}); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func (s *Server) setBookingPaymentHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
	ctx := r.Context()
	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	paymentType, ok := paramString(m, "payment_type")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	values := bson.M{}
	if paymentType == "not_paid" {
		paymentType = ""
		values["paid_at"] = nil
	} else {
		values["paid_at"] = time.Now()
	}
	values["payment_type"] = paymentType

	var expiresAtPtr *time.Time
	if expiresAtStr, ok := paramString(m, "expires_at"); ok && expiresAtStr != "" {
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

	return http.StatusOK, nil
}
