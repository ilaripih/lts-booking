package main

import (
	"context"
	"encoding/csv"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	auditLogCollectionName = "audit_log"
	auditLogRetentionSecs  = 365 * 24 * 60 * 60
)

type auditEvent struct {
	UserID   string
	Category AuditCategory
	Action   AuditAction
	AssetID  string
	Status   AuditStatus
	Message  string
}

var defaultTrustedProxyCIDRs = []string{
	"127.0.0.0/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
}

func defaultTrustedProxies() []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(defaultTrustedProxyCIDRs))
	for _, raw := range defaultTrustedProxyCIDRs {
		prefixes = append(prefixes, netip.MustParsePrefix(raw))
	}
	return prefixes
}

// parseTrustedProxies parses a comma-separated list of IP addresses or CIDRs.
// The special values "none" or "off" return an empty slice (trust no proxy headers).
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "off") {
		return nil, nil
	}

	parts := strings.Split(trimmed, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, err
			}
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			return nil, err
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

func isTrustedProxyIP(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() || len(trusted) == 0 {
		return false
	}
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func extractClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	if r == nil {
		return ""
	}
	remote := strings.TrimSpace(r.RemoteAddr)
	remoteHost := remote
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remoteHost = host
	}

	remoteAddr, err := netip.ParseAddr(remoteHost)
	if err != nil {
		return remoteHost
	}
	remoteAddr = remoteAddr.Unmap()

	if !isTrustedProxyIP(remoteAddr, trustedProxies) {
		return remoteAddr.String()
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		addrs := make([]netip.Addr, 0, len(parts))
		for _, part := range parts {
			if addr, parseErr := netip.ParseAddr(strings.TrimSpace(part)); parseErr == nil {
				addrs = append(addrs, addr.Unmap())
			}
		}
		// Walk from right to left so client-supplied spoofed entries on the left are ignored.
		for i := len(addrs) - 1; i >= 0; i-- {
			if !isTrustedProxyIP(addrs[i], trustedProxies) {
				return addrs[i].String()
			}
		}
		if len(addrs) > 0 {
			return addrs[0].String()
		}
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, parseErr := netip.ParseAddr(xri); parseErr == nil {
			return addr.Unmap().String()
		}
	}

	return remoteAddr.String()
}

func (s *Server) clientIP(r *http.Request) string {
	var trusted []netip.Prefix
	if s != nil {
		trusted = s.trustedProxies
	}
	return extractClientIP(r, trusted)
}

func (s *Server) recordAudit(ctx context.Context, r *http.Request, ev auditEvent) {
	if s.db == nil {
		return
	}
	userAgent := ""
	if r != nil {
		userAgent = r.UserAgent()
	}
	entry := AuditLogEntry{
		ID:        bson.NewObjectID(),
		Timestamp: s.currentTime().UTC().Truncate(time.Millisecond),
		UserAgent: userAgent,
		IPAddress: s.clientIP(r),
		UserID:    ev.UserID,
		Category:  ev.Category,
		Action:    ev.Action,
		AssetID:   ev.AssetID,
		Status:    ev.Status,
		Message:   ev.Message,
	}
	if _, err := s.db.Collection(auditLogCollectionName).InsertOne(ctx, &entry); err != nil {
		slog.Error(
			"failed to record audit log",
			"category", ev.Category,
			"action", ev.Action,
			"user_id", ev.UserID,
			"err", err,
		)
	}
}

func auditMetaForPath(path string) (AuditCategory, AuditAction, bool) {
	switch path {
	case "/api/resend_activation", "/api/update_user_data", "/api/update_user_password", "/api/update_user_disabled", "/api/update_user_level",
		"/api/2fa/status", "/api/2fa/setup/begin", "/api/2fa/setup/confirm", "/api/2fa/disable", "/api/2fa/recovery_codes/regenerate", "/api/2fa/admin_reset":
		return AuditCategoryUser, AuditActionUpdate, true
	case "/api/delete_user", "/api/close_account":
		return AuditCategoryUser, AuditActionDelete, true
	case "/api/save_court", "/api/save_court_closure":
		return AuditCategoryCourt, AuditActionUpdate, true
	case "/api/delete_court", "/api/delete_court_closure":
		return AuditCategoryCourt, AuditActionDelete, true
	case "/api/book_court":
		return AuditCategoryBooking, AuditActionCreate, true
	case "/api/cancel_booking":
		return AuditCategoryBooking, AuditActionDelete, true
	case "/api/set_booking_payment":
		return AuditCategoryBooking, AuditActionUpdate, true
	case "/api/update_settings", "/api/upload_logo", "/api/smtp_settings", "/api/update_smtp_settings", "/api/test_smtp_settings":
		return AuditCategoryOrg, AuditActionUpdate, true
	case "/api/delete_logo":
		return AuditCategoryOrg, AuditActionDelete, true
	default:
		return "", "", false
	}
}

func isValidAuditCategory(c AuditCategory) bool {
	switch c {
	case AuditCategoryUser, AuditCategoryCourt, AuditCategoryCourtCategory, AuditCategoryBooking, AuditCategoryOrg:
		return true
	default:
		return false
	}
}

func isValidAuditAction(a AuditAction) bool {
	switch a {
	case AuditActionLogin, AuditActionLogout, AuditActionCreate, AuditActionUpdate, AuditActionDelete, AuditActionMove:
		return true
	default:
		return false
	}
}

func isValidAuditStatus(st AuditStatus) bool {
	return st == AuditStatusAllowed || st == AuditStatusDenied
}

type auditLogCursor struct {
	TimestampMS int64  `json:"t"`
	ID          string `json:"i"`
}

type decodedAuditLogCursor struct {
	timestamp time.Time
	id        bson.ObjectID
}

func encodeAuditLogCursor(c decodedAuditLogCursor) string {
	return encodeCursorToken(auditLogCursor{
		TimestampMS: c.timestamp.UnixMilli(),
		ID:          c.id.Hex(),
	})
}

func decodeAuditLogCursor(token string) (decodedAuditLogCursor, error) {
	var c auditLogCursor
	if err := decodeCursorToken(token, &c); err != nil {
		return decodedAuditLogCursor{}, err
	}
	id, err := bson.ObjectIDFromHex(c.ID)
	if err != nil {
		return decodedAuditLogCursor{}, errors.New("invalid_cursor")
	}
	return decodedAuditLogCursor{
		timestamp: time.UnixMilli(c.TimestampMS).UTC(),
		id:        id,
	}, nil
}

func (s *Server) parseAuditDateTime(raw string, isEnd bool) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, errors.New("invalid_parameter")
	}

	if parsed, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return parsed.UTC(), nil
	}
	if parsed, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return parsed.UTC(), nil
	}

	layoutsWithSeconds := []string{
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layoutsWithSeconds {
		if parsed, err := time.ParseInLocation(layout, trimmed, s.loc); err == nil {
			if isEnd {
				parsed = parsed.Add(999 * time.Millisecond)
			}
			return parsed.UTC(), nil
		}
	}

	layoutsWithMinutes := []string{
		"2006-01-02T15:04",
		"2006-01-02 15:04",
	}
	for _, layout := range layoutsWithMinutes {
		if parsed, err := time.ParseInLocation(layout, trimmed, s.loc); err == nil {
			if isEnd {
				parsed = parsed.Add(59*time.Second + 999*time.Millisecond)
			}
			return parsed.UTC(), nil
		}
	}

	if parsed, err := time.ParseInLocation("2006-01-02", trimmed, s.loc); err == nil {
		if isEnd {
			parsed = parsed.Add(23*time.Hour + 59*time.Minute + 59*time.Second + 999*time.Millisecond)
		}
		return parsed.UTC(), nil
	}

	return time.Time{}, errors.New("invalid_parameter")
}

type auditLogQuerySpec struct {
	find         bson.M
	hasBegin     bool
	rangeBegin   time.Time
	dateBeginStr string
	hasEnd       bool
	rangeEnd     time.Time
	dateEndStr   string
	userID       string
	category     AuditCategory
	action       AuditAction
	status       AuditStatus
	sortDesc     bool
}

func (q *auditLogQuerySpec) queryValues() url.Values {
	params := url.Values{}
	if q.hasBegin {
		params.Set("date_begin", q.dateBeginStr)
	}
	if q.hasEnd {
		params.Set("date_end", q.dateEndStr)
	}
	if q.userID != "" {
		params.Set("user_id", q.userID)
	}
	if q.category != "" {
		params.Set("category", string(q.category))
	}
	if q.action != "" {
		params.Set("action", string(q.action))
	}
	if q.status != "" {
		params.Set("status", string(q.status))
	}
	if !q.sortDesc {
		params.Set("sort_desc", "false")
	}
	return params
}

func (q *auditLogQuerySpec) pageLink(limit int, cursorParam, cursorValue string) string {
	params := q.queryValues()
	params.Set("limit", strconv.Itoa(limit))
	params.Set(cursorParam, cursorValue)
	return "/api/audit_logs?" + params.Encode()
}

func (s *Server) buildAuditLogQuery(m map[string]any) (*auditLogQuerySpec, int, error) {
	q := &auditLogQuerySpec{
		find:     bson.M{},
		sortDesc: true,
	}

	timeFilter := bson.M{}
	if rawBegin, ok := paramString(m, "date_begin"); ok && strings.TrimSpace(rawBegin) != "" {
		begin, err := s.parseAuditDateTime(rawBegin, false)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		q.hasBegin = true
		q.rangeBegin = begin
		q.dateBeginStr = strings.TrimSpace(rawBegin)
		timeFilter["$gte"] = begin
	} else if _, exists := m["date_begin"]; exists && !ok {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}

	if rawEnd, ok := paramString(m, "date_end"); ok && strings.TrimSpace(rawEnd) != "" {
		end, err := s.parseAuditDateTime(rawEnd, true)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		q.hasEnd = true
		q.rangeEnd = end
		q.dateEndStr = strings.TrimSpace(rawEnd)
		timeFilter["$lte"] = end
	} else if _, exists := m["date_end"]; exists && !ok {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}

	if q.hasBegin && q.hasEnd && q.rangeBegin.After(q.rangeEnd) {
		return nil, http.StatusBadRequest, errors.New("invalid_date_range")
	}
	if len(timeFilter) > 0 {
		q.find["timestamp"] = timeFilter
	}

	if rawUserID, ok := paramString(m, "user_id"); ok {
		trimmed := strings.TrimSpace(rawUserID)
		if trimmed != "" {
			q.userID = trimmed
			q.find["user_id"] = trimmed
		}
	} else if _, exists := m["user_id"]; exists {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}

	if rawCategory, ok := paramString(m, "category"); ok {
		trimmed := strings.TrimSpace(rawCategory)
		if trimmed != "" {
			cat := AuditCategory(trimmed)
			if !isValidAuditCategory(cat) {
				return nil, http.StatusBadRequest, errors.New("invalid_parameter")
			}
			q.category = cat
			q.find["category"] = cat
		}
	} else if _, exists := m["category"]; exists {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}

	if rawAction, ok := paramString(m, "action"); ok {
		trimmed := strings.TrimSpace(rawAction)
		if trimmed != "" {
			act := AuditAction(trimmed)
			if !isValidAuditAction(act) {
				return nil, http.StatusBadRequest, errors.New("invalid_parameter")
			}
			q.action = act
			q.find["action"] = act
		}
	} else if _, exists := m["action"]; exists {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}

	if rawStatus, ok := paramString(m, "status"); ok {
		trimmed := strings.TrimSpace(rawStatus)
		if trimmed != "" {
			st := AuditStatus(trimmed)
			if !isValidAuditStatus(st) {
				return nil, http.StatusBadRequest, errors.New("invalid_parameter")
			}
			q.status = st
			q.find["status"] = st
		}
	} else if _, exists := m["status"]; exists {
		return nil, http.StatusBadRequest, errors.New("invalid_parameter")
	}

	if _, hasSortDesc := m["sort_desc"]; hasSortDesc {
		parsed, ok := paramBool(m, "sort_desc")
		if !ok {
			return nil, http.StatusBadRequest, errors.New("invalid_parameter")
		}
		q.sortDesc = parsed
	}

	return q, http.StatusOK, nil
}

func buildAuditLogCursorFilter(q *auditLogQuerySpec, cursor decodedAuditLogCursor, dir int) bson.M {
	base := cloneFilter(q.find)

	op := "$gt"
	if dir < 0 {
		op = "$lt"
	}

	// Tighten the top-level timestamp range bound so MongoDB starts the index scan at cursor.timestamp.
	tsBound := bson.M{}
	if dir < 0 {
		if q.hasBegin {
			tsBound["$gte"] = q.rangeBegin
		}
		maxTS := cursor.timestamp
		if q.hasEnd && q.rangeEnd.Before(maxTS) {
			maxTS = q.rangeEnd
		}
		tsBound["$lte"] = maxTS
	} else {
		minTS := cursor.timestamp
		if q.hasBegin && q.rangeBegin.After(minTS) {
			minTS = q.rangeBegin
		}
		tsBound["$gte"] = minTS
		if q.hasEnd {
			tsBound["$lte"] = q.rangeEnd
		}
	}
	base["timestamp"] = tsBound

	cursorCond := bson.M{
		"$or": []bson.M{
			{"timestamp": bson.M{op: cursor.timestamp}},
			{"timestamp": cursor.timestamp, "_id": bson.M{op: cursor.id}},
		},
	}

	return bson.M{
		"$and": []bson.M{base, cursorCond},
	}
}

func (s *Server) auditLogsPageHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	q, status, err := s.buildAuditLogQuery(m)
	if err != nil {
		return status, err
	}

	pageParams, err := parseCursorPageParams(m)
	if err != nil {
		return http.StatusBadRequest, err
	}

	primaryDir := -1
	if !q.sortDesc {
		primaryDir = 1
	}

	page, status, err := executeCursorPage(r.Context(), cursorPageSpec[AuditLogEntry, decodedAuditLogCursor]{
		collection:   s.db.Collection(auditLogCollectionName),
		baseFilter:   q.find,
		primaryDir:   primaryDir,
		params:       pageParams,
		decodeCursor: decodeAuditLogCursor,
		encodeCursor: encodeAuditLogCursor,
		cursorOfItem: func(e AuditLogEntry) decodedAuditLogCursor {
			return decodedAuditLogCursor{timestamp: e.Timestamp, id: e.ID}
		},
		buildFilter: func(c decodedAuditLogCursor, dir int) bson.M {
			return buildAuditLogCursorFilter(q, c, dir)
		},
		buildSort: func(dir int) bson.D {
			return bson.D{{Key: "timestamp", Value: dir}, {Key: "_id", Value: dir}}
		},
		buildPageLink: q.pageLink,
	})
	if err != nil {
		return status, err
	}

	resp := AuditLogsPageResponse{
		Logs:       page.Items,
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

func (s *Server) auditLogsCsvHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	q, status, err := s.buildAuditLogQuery(m)
	if err != nil {
		return status, err
	}

	sortDir := -1
	if !q.sortDesc {
		sortDir = 1
	}

	opts := options.Find().SetSort(bson.D{{Key: "timestamp", Value: sortDir}, {Key: "_id", Value: sortDir}})
	cur, err := s.db.Collection(auditLogCollectionName).Find(ctx, q.find, opts)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	w.Header().Set("Content-Disposition", `attachment; filename="audit_logs.csv"`)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	csvWriter := csv.NewWriter(w)

	header := []string{
		"timestamp",
		"user_id",
		"category",
		"action",
		"asset_id",
		"status",
		"message",
		"ip_address",
		"user_agent",
	}
	if err := csvWriter.Write(header); err != nil {
		return http.StatusInternalServerError, err
	}

	for cur.Next(ctx) {
		var entry AuditLogEntry
		if err := cur.Decode(&entry); err != nil {
			return http.StatusInternalServerError, err
		}
		record := []string{
			entry.Timestamp.In(s.loc).Format(time.RFC3339),
			entry.UserID,
			string(entry.Category),
			string(entry.Action),
			entry.AssetID,
			string(entry.Status),
			entry.Message,
			entry.IPAddress,
			entry.UserAgent,
		}
		if err := csvWriter.Write(record); err != nil {
			return http.StatusInternalServerError, err
		}
	}
	if err := cur.Err(); err != nil {
		return http.StatusInternalServerError, err
	}

	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}
