package main

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const maxUserSearchLength = 200

func (s *Server) getUser(ctx context.Context, username string) (*User, error) {
	c := s.db.Collection("users")

	var user User
	if err := c.FindOne(ctx, bson.M{"username": username}).Decode(&user); err != nil {
		return nil, err
	}
	return &user, nil
}

func (s *Server) countOtherActiveUsersWithLevels(ctx context.Context, excludeUsername string, levels ...string) (int64, error) {
	return s.db.Collection("users").CountDocuments(ctx, bson.M{
		"username":           bson.M{"$ne": excludeUsername},
		"level":              bson.M{"$in": levels},
		"disabled":           bson.M{"$ne": true},
		"pending_activation": bson.M{"$ne": true},
	})
}

func (s *Server) checkUniqueFields(ctx context.Context, username string, customFields []CustomField) error {
	settings, err := s.getSettings(ctx, true)
	if err != nil || len(settings.UserDetails) == 0 {
		return nil
	}
	uniqueFields := make(map[string]bool, len(settings.UserDetails))
	for _, field := range settings.UserDetails {
		if field.Unique {
			uniqueFields[field.Name] = true
		}
	}
	if len(uniqueFields) == 0 {
		return nil
	}

	c := s.db.Collection("users")
	var duplicates []string
	seen := make(map[string]bool)
	for _, field := range customFields {
		if field.Value == "" || !uniqueFields[field.Name] || seen[field.Name] {
			continue
		}
		var user User
		err = c.FindOne(ctx, bson.M{
			"username": bson.M{"$ne": username},
			"custom": bson.M{
				"$elemMatch": bson.M{
					"name":  field.Name,
					"value": field.Value,
				},
			},
		}).Decode(&user)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				continue
			}
			return err
		}
		seen[field.Name] = true
		duplicates = append(duplicates, field.Name)
	}
	if len(duplicates) > 0 {
		return &fieldError{Code: "value_not_unique", Fields: duplicates}
	}
	return nil
}

func (s *Server) getRestrictedFields(ctx context.Context) (map[string]bool, error) {
	settings, err := s.getSettings(ctx, true)
	if err != nil {
		return nil, err
	}
	if len(settings.UserDetails) == 0 {
		return nil, nil
	}

	ret := make(map[string]bool, len(settings.UserDetails))
	for _, field := range settings.UserDetails {
		ret[field.Name] = field.Restricted
	}
	return ret, nil
}

func addRestrictedFields(ctx context.Context, arr []CustomField, restricted map[string]bool, c *mongo.Collection, username string) ([]CustomField, error) {
	var user User
	if err := c.FindOne(ctx, bson.M{"username": username}).Decode(&user); err != nil {
		return nil, err
	}

	for _, field := range user.Custom {
		if restricted[field.Name] {
			arr = append(arr, field)
		}
	}
	return arr, nil
}

func (s *Server) hasFullUserDetails(ctx context.Context, sess *SessionInfo) bool {
	if sess == nil || sess.User == nil {
		return false
	}
	user := sess.User
	if user.Username == "" ||
		user.Name == "" ||
		user.Email == "" ||
		user.StreetAddress == "" ||
		user.PostalCode == "" ||
		user.PhoneNumber == "" {
		return false
	}

	settings, err := s.getSettings(ctx, false)
	if err != nil || len(settings.UserDetails) == 0 {
		return true
	}

	customMap := make(map[string]string, len(user.Custom))
	for _, val := range user.Custom {
		customMap[val.Name] = val.Value
	}

	for _, detail := range settings.UserDetails {
		userVal := customMap[detail.Name]
		if detail.Dependency == nil || detail.Dependency.Name == "" {
			if userVal == "" {
				return false
			}
		} else {
			dependencyVal := customMap[detail.Dependency.Name]
			if dependencyVal == "" {
				return false
			}
			if dependencyVal == detail.Dependency.Value && userVal == "" {
				return false
			}
		}
	}

	return true
}

func (s *Server) updateUserHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	name, ok := paramString(m, "name")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	email, ok := paramString(m, "email")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	streetAddress, ok := paramString(m, "street_address")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	postalCode, ok := paramString(m, "postal_code")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	phoneNumber, ok := paramString(m, "phone_number")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	restrictedFields, err := s.getRestrictedFields(ctx)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	isAdmin := isAdminSession(sess)

	myUsername := sessionUsername(sess)
	reqUsername, ok := paramString(m, "username")
	if !ok || reqUsername == "" {
		reqUsername = myUsername
	}
	if reqUsername != myUsername {
		if !isAdmin {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   myUsername,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  reqUsername,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Denied updating user %q: insufficient permissions", reqUsername),
			})
			return http.StatusForbidden, errors.New("unauthorized")
		}
		targetUser, err := s.getUser(ctx, reqUsername)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return http.StatusNotFound, errors.New("not_found")
			}
			return http.StatusInternalServerError, err
		}
		if isOwnerLevel(targetUser.Level) && !isOwnerSession(sess) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   myUsername,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  reqUsername,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Denied updating owner %q: insufficient permissions", reqUsername),
			})
			return http.StatusForbidden, errors.New("unauthorized")
		}
	}

	c := s.db.Collection("users")

	updateObj := bson.M{
		"name":           name,
		"email":          email,
		"street_address": streetAddress,
		"postal_code":    postalCode,
		"phone_number":   phoneNumber,
	}
	if val, ok := m["custom"]; ok && val != nil {
		rawArr, ok := val.([]any)
		if !ok {
			return http.StatusBadRequest, errors.New("invalid_parameter")
		}
		customFields := make([]CustomField, 0, len(rawArr))
		for _, v := range rawArr {
			obj, ok := v.(map[string]any)
			if !ok {
				return http.StatusBadRequest, errors.New("invalid_parameter")
			}
			objName, ok := paramString(obj, "name")
			if !ok {
				return http.StatusBadRequest, errors.New("invalid_parameter")
			}
			objVal, ok := paramString(obj, "value")
			if !ok {
				return http.StatusBadRequest, errors.New("invalid_parameter")
			}
			if !isAdmin && restrictedFields[objName] {
				s.recordAudit(ctx, r, auditEvent{
					UserID:   myUsername,
					Category: AuditCategoryUser,
					Action:   AuditActionUpdate,
					AssetID:  reqUsername,
					Status:   AuditStatusDenied,
					Message:  fmt.Sprintf("Denied setting restricted field %q for user %q", objName, reqUsername),
				})
				return http.StatusForbidden, fmt.Errorf("only admin can set %q", objName)
			}
			customFields = append(customFields, CustomField{Name: objName, Value: objVal})
		}
		if err := s.checkUniqueFields(ctx, reqUsername, customFields); err != nil {
			var fe *fieldError
			if errors.As(err, &fe) {
				return http.StatusBadRequest, err
			}
			return http.StatusInternalServerError, err
		}
		if !isAdmin {
			customFields, err = addRestrictedFields(ctx, customFields, restrictedFields, c, reqUsername)
			if err != nil {
				return http.StatusInternalServerError, err
			}
		}
		updateObj["custom"] = customFields
	}

	res, err := c.UpdateOne(ctx, bson.M{"username": reqUsername}, bson.M{"$set": updateObj})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   myUsername,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  reqUsername,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Updated user details for %q", reqUsername),
	})

	return http.StatusOK, nil
}

func (s *Server) updateUserPasswordHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	newPassword, ok := paramString(m, "new_password")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	if err := validateNewPassword(newPassword); err != nil {
		return http.StatusBadRequest, err
	}

	c := s.db.Collection("users")

	checkCurrentPassword := true
	isAdmin := isAdminSession(sess)
	actor := sessionUsername(sess)
	username := actor
	if isAdmin {
		if targetUser, ok := paramString(m, "username"); ok && targetUser != "" {
			if targetUser != actor {
				target, err := s.getUser(ctx, targetUser)
				if err != nil {
					if errors.Is(err, mongo.ErrNoDocuments) {
						return http.StatusNotFound, errors.New("not_found")
					}
					return http.StatusInternalServerError, err
				}
				if isOwnerLevel(target.Level) && !isOwnerSession(sess) {
					s.recordAudit(ctx, r, auditEvent{
						UserID:   actor,
						Category: AuditCategoryUser,
						Action:   AuditActionUpdate,
						AssetID:  targetUser,
						Status:   AuditStatusDenied,
						Message:  fmt.Sprintf("Denied resetting password for owner %q: insufficient permissions", targetUser),
					})
					return http.StatusForbidden, errors.New("unauthorized")
				}
			}
			username = targetUser
			checkCurrentPassword = false
		}
	}

	if checkCurrentPassword {
		allowedVerify, retryVerify := s.passwordVerifyLimiter.Check(username)
		allowedChange, retryChange := s.passwordChangeLimiter.Check(username)
		if !allowedVerify || !allowedChange {
			setRetryAfterHeader(w, max(retryVerify, retryChange))
			slog.Warn("password update rate limited", "username", sanitizeLogValue(username))
			return http.StatusTooManyRequests, errors.New("rate_limited")
		}

		currentPassword, ok := paramString(m, "current_password")
		if !ok {
			return http.StatusBadRequest, errors.New("missing_parameter")
		}
		var user User
		if err := c.FindOne(ctx, bson.M{"username": username}).Decode(&user); err != nil {
			return http.StatusInternalServerError, err
		}
		if !checkPasswordHash(currentPassword, user.Password) {
			s.passwordVerifyLimiter.Record(username)
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Password change failed for %q: invalid current password", username),
			})
			return http.StatusUnauthorized, errors.New("invalid_current_password")
		}
		s.passwordVerifyLimiter.Reset(username)
		s.passwordChangeLimiter.Record(username)
	}

	hashedPassword, err := s.hashPassword(newPassword)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	res, err := c.UpdateOne(ctx, bson.M{"username": username}, bson.M{
		"$set": bson.M{
			"password":           hashedPassword,
			"pending_activation": false,
		},
	})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	if err := s.deleteUserTokens(ctx, username, ""); err != nil {
		return http.StatusInternalServerError, err
	}

	s.loginAccountLimiter.Reset(username)

	if actor == username && sess != nil && sess.User != nil {
		newTokenHash, err := s.saveSession(w, r, sess.User)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if err := s.deleteOtherUserSessions(ctx, username, newTokenHash); err != nil {
			return http.StatusInternalServerError, err
		}
	} else {
		if err := s.deleteUserSessions(ctx, username); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	msg := fmt.Sprintf("Changed password for user %q", username)
	if actor != username {
		msg = fmt.Sprintf("Reset password for user %q", username)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   actor,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return http.StatusOK, nil
}

func (s *Server) userHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	username, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	user, err := s.getUser(r.Context(), username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, user)
}

func (s *Server) usersHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	c := s.db.Collection("users")

	cur, err := c.Find(ctx, bson.M{})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	users := make([]User, 0)
	if err := cur.All(ctx, &users); err != nil {
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, users)
}

type userCursor struct {
	SortBy      string `json:"s"`
	Username    string `json:"u"`
	Name        string `json:"n,omitempty"`
	CreatedAtMS int64  `json:"c,omitempty"`
}

type usersQuerySpec struct {
	find            bson.M
	includeDisabled bool
	search          string
	sortBy          string
	sortDesc        bool
}

func (q *usersQuerySpec) pageLink(limit int, cursorParam, cursorValue string) string {
	params := url.Values{}
	params.Set("limit", strconv.Itoa(limit))
	if !q.includeDisabled {
		params.Set("include_disabled", "false")
	}
	if q.search != "" {
		params.Set("search", q.search)
	}
	if q.sortBy != "username" {
		params.Set("sort_by", q.sortBy)
	}
	if q.sortDesc {
		params.Set("sort_desc", "true")
	}
	params.Set(cursorParam, cursorValue)
	return "/api/users?" + params.Encode()
}

func (q *usersQuerySpec) buildSort(dir int) bson.D {
	switch q.sortBy {
	case "name":
		return bson.D{{Key: "name", Value: dir}, {Key: "username", Value: dir}}
	case "created_at":
		return bson.D{{Key: "created_at", Value: dir}, {Key: "username", Value: dir}}
	default:
		return bson.D{{Key: "username", Value: dir}}
	}
}

func (q *usersQuerySpec) cursorOf(u User) userCursor {
	c := userCursor{
		SortBy:   q.sortBy,
		Username: u.Username,
	}
	switch q.sortBy {
	case "name":
		c.Name = u.Name
	case "created_at":
		c.CreatedAtMS = u.CreatedAt.UnixMilli()
	}
	return c
}

func (q *usersQuerySpec) decodeCursor(token string) (userCursor, error) {
	var c userCursor
	if err := decodeCursorToken(token, &c); err != nil {
		return userCursor{}, err
	}
	if c.SortBy != q.sortBy || c.Username == "" {
		return userCursor{}, errors.New("invalid_cursor")
	}
	return c, nil
}

func buildUserCursorFilter(q *usersQuerySpec, c userCursor, dir int) bson.M {
	base := cloneFilter(q.find)

	op := "$gt"
	boundOp := "$gte"
	if dir < 0 {
		op = "$lt"
		boundOp = "$lte"
	}

	switch q.sortBy {
	case "name":
		base["name"] = bson.M{boundOp: c.Name}
		cursorCond := bson.M{
			"$or": []bson.M{
				{"name": bson.M{op: c.Name}},
				{"name": c.Name, "username": bson.M{op: c.Username}},
			},
		}
		return bson.M{"$and": []bson.M{base, cursorCond}}
	case "created_at":
		cursorTime := time.UnixMilli(c.CreatedAtMS).UTC()
		base["created_at"] = bson.M{boundOp: cursorTime}
		cursorCond := bson.M{
			"$or": []bson.M{
				{"created_at": bson.M{op: cursorTime}},
				{"created_at": cursorTime, "username": bson.M{op: c.Username}},
			},
		}
		return bson.M{"$and": []bson.M{base, cursorCond}}
	default:
		base["username"] = bson.M{op: c.Username}
		return base
	}
}

func buildUsersQuery(m map[string]any) (*usersQuerySpec, error) {
	includeDisabled := true
	if _, hasParam := m["include_disabled"]; hasParam {
		parsed, ok := paramBool(m, "include_disabled")
		if !ok {
			return nil, errors.New("invalid_parameter")
		}
		includeDisabled = parsed
	}

	var search string
	if rawSearch, ok := paramString(m, "search"); ok {
		trimmed := strings.TrimSpace(rawSearch)
		if utf8.RuneCountInString(trimmed) > maxUserSearchLength {
			return nil, errors.New("invalid_parameter")
		}
		search = trimmed
	} else if _, exists := m["search"]; exists {
		return nil, errors.New("invalid_parameter")
	}

	sortBy := "username"
	if rawSortBy, hasSortBy := m["sort_by"]; hasSortBy {
		s, ok := rawSortBy.(string)
		if !ok {
			return nil, errors.New("invalid_parameter")
		}
		switch s {
		case "username", "name", "created_at":
			sortBy = s
		default:
			return nil, errors.New("invalid_parameter")
		}
	}

	sortDesc := false
	if _, hasSortDesc := m["sort_desc"]; hasSortDesc {
		parsed, ok := paramBool(m, "sort_desc")
		if !ok {
			return nil, errors.New("invalid_parameter")
		}
		sortDesc = parsed
	}

	find := bson.M{}
	if !includeDisabled {
		find["disabled"] = bson.M{"$ne": true}
	}
	if search != "" {
		pattern := bson.Regex{Pattern: regexp.QuoteMeta(search), Options: "i"}
		find["$or"] = []bson.M{
			{"username": pattern},
			{"name": pattern},
			{"email": pattern},
		}
	}

	return &usersQuerySpec{
		find:            find,
		includeDisabled: includeDisabled,
		search:          search,
		sortBy:          sortBy,
		sortDesc:        sortDesc,
	}, nil
}

func (s *Server) usersPageHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	q, err := buildUsersQuery(m)
	if err != nil {
		return http.StatusBadRequest, err
	}

	pageParams, err := parseCursorPageParams(m)
	if err != nil {
		return http.StatusBadRequest, err
	}

	primaryDir := 1
	if q.sortDesc {
		primaryDir = -1
	}

	page, status, err := executeCursorPage(r.Context(), cursorPageSpec[User, userCursor]{
		collection:   s.db.Collection("users"),
		baseFilter:   q.find,
		primaryDir:   primaryDir,
		params:       pageParams,
		decodeCursor: q.decodeCursor,
		encodeCursor: func(c userCursor) string {
			return encodeCursorToken(c)
		},
		cursorOfItem: q.cursorOf,
		buildFilter: func(c userCursor, dir int) bson.M {
			return buildUserCursorFilter(q, c, dir)
		},
		buildSort:     q.buildSort,
		buildPageLink: q.pageLink,
	})
	if err != nil {
		return status, err
	}

	resp := UsersPageResponse{
		Users:      page.Items,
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

func (s *Server) deleteUserHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actor := sessionUsername(sess)
	username, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	s.accountMu.Lock()
	defer s.accountMu.Unlock()

	target, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusBadRequest, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}
	if isOwnerLevel(target.Level) && !isOwnerSession(sess) {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionDelete,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied deleting owner %q: insufficient permissions", username),
		})
		return http.StatusForbidden, errors.New("unauthorized")
	}
	if isOwnerLevel(target.Level) {
		otherOwners, err := s.countOtherActiveUsersWithLevels(ctx, username, string(authOwner))
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if otherOwners == 0 {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryUser,
				Action:   AuditActionDelete,
				AssetID:  username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Denied deleting owner %q: cannot delete the last active owner account", username),
			})
			return http.StatusBadRequest, errors.New("last_owner_cannot_delete")
		}
	}

	c := s.db.Collection("users")
	res, err := c.DeleteOne(ctx, bson.M{"username": username})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.DeletedCount == 0 {
		return http.StatusBadRequest, errors.New("not_found")
	}

	canceledBookings, err := s.cancelUserFutureBookings(ctx, r, actor, username, "user deletion")
	if err != nil {
		return http.StatusInternalServerError, err
	}

	if err := s.deleteUserTokens(ctx, username, ""); err != nil {
		return http.StatusInternalServerError, err
	}
	if err := s.deleteUserSessions(ctx, username); err != nil {
		return http.StatusInternalServerError, err
	}

	msg := fmt.Sprintf("Deleted user %q", username)
	if canceledBookings > 0 {
		msg = fmt.Sprintf("Deleted user %q (canceled %d upcoming booking(s))", username, canceledBookings)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   actor,
		Category: AuditCategoryUser,
		Action:   AuditActionDelete,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return http.StatusOK, nil
}

func (s *Server) closeAccountHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	username := sessionUsername(sess)

	currentPassword, ok := paramString(m, "current_password")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	if currentPassword == "" {
		return http.StatusBadRequest, errors.New("missing_parameter")
	}

	if allowed, retryAfter := s.passwordVerifyLimiter.Check(username); !allowed {
		setRetryAfterHeader(w, retryAfter)
		slog.Warn("account closure password check rate limited", "username", sanitizeLogValue(username))
		return http.StatusTooManyRequests, errors.New("rate_limited")
	}

	user, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	if !checkPasswordHash(currentPassword, user.Password) {
		s.passwordVerifyLimiter.Record(username)
		s.recordAudit(ctx, r, auditEvent{
			UserID:   username,
			Category: AuditCategoryUser,
			Action:   AuditActionDelete,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Account closure denied for %q: invalid current password", username),
		})
		return http.StatusUnauthorized, errors.New("invalid_current_password")
	}
	s.passwordVerifyLimiter.Reset(username)

	s.accountMu.Lock()
	defer s.accountMu.Unlock()

	usersCol := s.db.Collection("users")
	if isOwnerLevel(user.Level) {
		otherOwners, err := s.countOtherActiveUsersWithLevels(ctx, username, string(authOwner))
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if otherOwners == 0 {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   username,
				Category: AuditCategoryUser,
				Action:   AuditActionDelete,
				AssetID:  username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Account closure denied for %q: cannot close the last active owner account", username),
			})
			return http.StatusBadRequest, errors.New("last_owner_cannot_close")
		}
	} else if user.Level == string(authAdmin) {
		otherAdmins, err := s.countOtherActiveUsersWithLevels(ctx, username, string(authAdmin), string(authOwner))
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if otherAdmins == 0 {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   username,
				Category: AuditCategoryUser,
				Action:   AuditActionDelete,
				AssetID:  username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Account closure denied for %q: cannot close the last active admin account", username),
			})
			return http.StatusBadRequest, errors.New("last_admin_cannot_close")
		}
	}

	res, err := usersCol.DeleteOne(ctx, bson.M{"username": username})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.DeletedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	canceledBookings, err := s.cancelUserFutureBookings(ctx, r, username, username, "account closure")
	if err != nil {
		return http.StatusInternalServerError, err
	}

	if err := s.deleteUserTokens(ctx, username, ""); err != nil {
		return http.StatusInternalServerError, err
	}
	if err := s.deleteUserSessions(ctx, username); err != nil {
		return http.StatusInternalServerError, err
	}

	s.clearSessionCookie(w, r)

	msg := fmt.Sprintf("Closed own account %q", username)
	if canceledBookings > 0 {
		msg = fmt.Sprintf("Closed own account %q (canceled %d upcoming booking(s))", username, canceledBookings)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   username,
		Category: AuditCategoryUser,
		Action:   AuditActionDelete,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return http.StatusOK, nil
}

func (s *Server) cancelUserFutureBookings(ctx context.Context, r *http.Request, actor, username, reason string) (int, error) {
	now := s.currentTime()
	nowLoc := now.In(s.loc)
	bookingsCol := s.db.Collection("bookings")
	courtsCol := s.db.Collection("courts")

	courtNameOf := func(courtID bson.ObjectID) string {
		var court Court
		if err := courtsCol.FindOne(ctx, bson.M{"_id": courtID}).Decode(&court); err == nil && court.Name != "" {
			return court.Name
		}
		return courtID.Hex()
	}

	forUserSuffix := ""
	if actor != username {
		forUserSuffix = fmt.Sprintf(" for user %q", username)
	}

	canceledCount := 0

	// 1. Delete upcoming one-off bookings (and any linked-court child bookings).
	// Omit weekday from projection so legacy `weekday: false` values decode cleanly.
	oneOffProjection := bson.M{
		"_id":      1,
		"court_id": 1,
		"begin":    1,
		"end":      1,
	}
	oneOffCur, err := bookingsCol.Find(ctx, bson.M{
		"username": username,
		"parent":   nil,
		"weekday":  bson.M{"$in": []any{nil, false, -1}},
		"begin":    bson.M{"$gt": now},
	}, options.Find().SetProjection(oneOffProjection))
	if err != nil {
		return canceledCount, err
	}
	var futureOneOffs []Booking
	if err := oneOffCur.All(ctx, &futureOneOffs); err != nil {
		_ = oneOffCur.Close(ctx)
		return canceledCount, err
	}
	_ = oneOffCur.Close(ctx)

	for _, booking := range futureOneOffs {
		if _, err := bookingsCol.DeleteOne(ctx, bson.M{"_id": booking.ID}); err != nil {
			return canceledCount, err
		}
		if _, err := bookingsCol.DeleteMany(ctx, bson.M{"parent": booking.ID}); err != nil {
			return canceledCount, err
		}
		canceledCount++
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryBooking,
			Action:   AuditActionDelete,
			AssetID:  booking.ID.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Canceled booking on court %q (%s) due to %s%s", courtNameOf(booking.CourtID), booking.Begin.In(s.loc).Format("2006-01-02 15:04"), reason, forUserSuffix),
		})
	}

	// Clean up any orphaned future one-off child bookings belonging to this user.
	if _, err := bookingsCol.DeleteMany(ctx, bson.M{
		"username": username,
		"weekday":  bson.M{"$in": []any{nil, false, -1}},
		"begin":    bson.M{"$gt": now},
	}); err != nil {
		return canceledCount, err
	}

	// 2. Cancel or expire active weekly recurring bookings (and linked-court children).
	weeklyCur, err := bookingsCol.Find(ctx, bson.M{
		"username": username,
		"parent":   nil,
		"weekday":  bson.M{"$gte": 0, "$lte": 6},
		"$or": []bson.M{
			{"expires_at": nil},
			{"expires_at": bson.M{"$exists": false}},
			{"expires_at": bson.M{"$gt": now}},
		},
	})
	if err != nil {
		return canceledCount, err
	}
	var activeWeekly []Booking
	if err := weeklyCur.All(ctx, &activeWeekly); err != nil {
		_ = weeklyCur.Close(ctx)
		return canceledCount, err
	}
	_ = weeklyCur.Close(ctx)

	for _, booking := range activeWeekly {
		courtName := courtNameOf(booking.CourtID)
		if booking.Begin.After(now) {
			if _, err := bookingsCol.DeleteOne(ctx, bson.M{"_id": booking.ID}); err != nil {
				return canceledCount, err
			}
			if _, err := bookingsCol.DeleteMany(ctx, bson.M{"parent": booking.ID}); err != nil {
				return canceledCount, err
			}
			canceledCount++
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryBooking,
				Action:   AuditActionDelete,
				AssetID:  booking.ID.Hex(),
				Status:   AuditStatusAllowed,
				Message:  fmt.Sprintf("Canceled recurring booking on court %q (%s) due to %s%s", courtName, booking.Begin.In(s.loc).Format("2006-01-02 15:04"), reason, forUserSuffix),
			})
			continue
		}

		// Booking already started in the past: preserve past occurrences and expire before the next upcoming occurrence.
		expireDay := nowLoc
		if int(nowLoc.Weekday()) == booking.WeekDay {
			bLoc := booking.Begin.In(s.loc)
			todayOccBegin := time.Date(
				nowLoc.Year(), nowLoc.Month(), nowLoc.Day(),
				bLoc.Hour(), bLoc.Minute(), bLoc.Second(), 0, s.loc,
			)
			if todayOccBegin.After(nowLoc) {
				expireDay = nowLoc.AddDate(0, 0, -1)
			}
		}
		expireDateStr := expireDay.Format("2006-01-02")
		newExpiresAt, err := time.ParseInLocation(dateTimeLayout, expireDateStr+" 23:59:59", s.loc)
		if err != nil {
			return canceledCount, err
		}
		if booking.ExpiresAt != nil && !booking.ExpiresAt.After(newExpiresAt) {
			continue
		}
		if _, err := bookingsCol.UpdateMany(ctx, bson.M{
			"$or": []bson.M{
				{"_id": booking.ID},
				{"parent": booking.ID},
			},
		}, bson.M{
			"$set": bson.M{"expires_at": newExpiresAt},
		}); err != nil {
			return canceledCount, err
		}
		canceledCount++
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryBooking,
			Action:   AuditActionUpdate,
			AssetID:  booking.ID.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Set recurring booking on court %q to expire on %s due to %s%s", courtName, expireDateStr, reason, forUserSuffix),
		})
	}

	return canceledCount, nil
}

func (s *Server) usersCsvHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	c := s.db.Collection("users")

	settings, err := s.getSettings(ctx, true)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	cur, err := c.Find(ctx, bson.M{})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	var users []User
	if err := cur.All(ctx, &users); err != nil {
		return http.StatusInternalServerError, err
	}

	w.Header().Set("Content-Disposition", "attachment; filename=users.csv")
	w.Header().Set("Content-Type", "text/csv")
	csvWriter := csv.NewWriter(w)
	csvWriter.Comma = ';'

	header := []string{
		"Käyttäjänimi",
		"Nimi",
		"Sähköposti",
		"Katuosoite",
		"Postinumero",
		"Puhelinnumero",
		"Luontipäivämäärä",
	}
	for _, f1 := range settings.UserDetails {
		header = append(header, f1.Name)
	}
	if err := csvWriter.Write(header); err != nil {
		return http.StatusInternalServerError, err
	}

	for _, user := range users {
		if user.Disabled {
			continue
		}
		record := []string{
			user.Username,
			user.Name,
			user.Email,
			user.StreetAddress,
			user.PostalCode,
			user.PhoneNumber,
			user.CreatedAt.In(s.loc).Format("02.01.2006 15:04:05"),
		}
		for _, f1 := range settings.UserDetails {
			val := ""
			for _, f2 := range user.Custom {
				if f2.Name == f1.Name {
					val = f2.Value
					break
				}
			}
			record = append(record, val)
		}
		if err := csvWriter.Write(record); err != nil {
			return http.StatusInternalServerError, err
		}
	}
	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func (s *Server) userDetailsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	myUsername := sessionUsername(sess)
	reqUsername, ok := paramString(m, "username")
	if !ok || reqUsername == "" {
		reqUsername = myUsername
	} else if !isAdminSession(sess) && reqUsername != myUsername {
		return http.StatusForbidden, errors.New("unauthorized")
	}

	user, err := s.getUser(r.Context(), reqUsername)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, user)
}

func (s *Server) updateUserDisabledHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actor := sessionUsername(sess)
	username, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	disabled, ok := paramBool(m, "disabled")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	s.accountMu.Lock()
	defer s.accountMu.Unlock()

	target, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}
	if isOwnerLevel(target.Level) && !isOwnerSession(sess) {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied changing disabled status for owner %q: insufficient permissions", username),
		})
		return http.StatusForbidden, errors.New("unauthorized")
	}
	if disabled && isOwnerLevel(target.Level) {
		otherOwners, err := s.countOtherActiveUsersWithLevels(ctx, username, string(authOwner))
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if otherOwners == 0 {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Denied disabling owner %q: cannot disable the last active owner account", username),
			})
			return http.StatusBadRequest, errors.New("last_owner_cannot_disable")
		}
	}

	c := s.db.Collection("users")
	res, err := c.UpdateOne(ctx, bson.M{"username": username}, bson.M{
		"$set": bson.M{"disabled": disabled},
	})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	if disabled {
		if err := s.deleteUserSessions(ctx, username); err != nil {
			return http.StatusInternalServerError, err
		}
		if err := s.deleteUserTokens(ctx, username, tokenPurposeTwoFactorLogin); err != nil {
			return http.StatusInternalServerError, err
		}
		if err := s.deleteUserTokens(ctx, username, tokenPurposeTwoFactorSetup); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	msg := fmt.Sprintf("Enabled user %q", username)
	if disabled {
		msg = fmt.Sprintf("Disabled user %q", username)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   actor,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return http.StatusOK, nil
}

func (s *Server) updateUserLevelHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actor := sessionUsername(sess)
	rawUsername, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	username := strings.TrimSpace(rawUsername)
	if username == "" {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	level, ok := paramString(m, "level")
	if !ok || (level != string(authUser) && level != string(authAdmin)) {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	s.accountMu.Lock()
	defer s.accountMu.Unlock()

	target, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}
	if isOwnerLevel(target.Level) {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied changing role of owner %q", username),
		})
		return http.StatusForbidden, errors.New("cannot_change_owner_level")
	}

	c := s.db.Collection("users")
	res, err := c.UpdateOne(ctx, bson.M{"username": username}, bson.M{
		"$set": bson.M{"level": level},
	})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	var msg string
	switch {
	case target.Level != level && level == string(authAdmin):
		msg = fmt.Sprintf("Promoted user %q to admin", username)
	case target.Level != level && level == string(authUser):
		msg = fmt.Sprintf("Demoted admin %q to user", username)
	default:
		msg = fmt.Sprintf("Updated user %q level to %q", username, level)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   actor,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return http.StatusOK, nil
}
