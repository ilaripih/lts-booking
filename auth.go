package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"golang.org/x/crypto/bcrypt"
)

const (
	minPasswordLength            = 12
	maxPasswordBytes             = 72
	defaultActivationTokenTTL    = 24 * time.Hour
	defaultPasswordResetTokenTTL = 1 * time.Hour
)

func (s *Server) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func validateNewPassword(password string) error {
	if utf8.RuneCountInString(password) < minPasswordLength {
		return errors.New("short_password")
	}
	if len(password) > maxPasswordBytes {
		return errors.New("password_too_long")
	}
	return nil
}

func (s *Server) hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), s.bcryptCost)
	return string(bytes), err
}

func checkPasswordHash(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func generateAuthToken() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	raw := base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashAuthToken(raw), nil
}

func hashAuthToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *Server) createAuthToken(ctx context.Context, username string, purpose tokenPurpose, ttl time.Duration) (string, error) {
	raw, tokenHash, err := generateAuthToken()
	if err != nil {
		return "", err
	}

	col := s.db.Collection("auth_tokens")
	if _, err := col.DeleteMany(ctx, bson.M{
		"username": username,
		"purpose":  purpose,
	}); err != nil {
		return "", err
	}

	now := s.currentTime()
	token := AuthToken{
		TokenHash: tokenHash,
		Username:  username,
		Purpose:   purpose,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if _, err := col.InsertOne(ctx, &token); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) lookupValidToken(ctx context.Context, rawToken string, purpose tokenPurpose) (*AuthToken, error) {
	if rawToken == "" {
		return nil, mongo.ErrNoDocuments
	}
	var token AuthToken
	err := s.db.Collection("auth_tokens").FindOne(ctx, bson.M{
		"token_hash": hashAuthToken(rawToken),
		"purpose":    purpose,
		"used_at":    nil,
		"expires_at": bson.M{"$gt": s.currentTime()},
	}).Decode(&token)
	if err != nil {
		return nil, err
	}
	return &token, nil
}

func (s *Server) consumeAuthToken(ctx context.Context, rawToken string, purpose tokenPurpose) error {
	if rawToken == "" {
		return mongo.ErrNoDocuments
	}
	now := s.currentTime()
	var token AuthToken
	return s.db.Collection("auth_tokens").FindOneAndUpdate(ctx, bson.M{
		"token_hash": hashAuthToken(rawToken),
		"purpose":    purpose,
		"used_at":    nil,
		"expires_at": bson.M{"$gt": now},
	}, bson.M{
		"$set": bson.M{"used_at": now},
	}).Decode(&token)
}

func (s *Server) deleteUserTokens(ctx context.Context, username string, purpose tokenPurpose) error {
	filter := bson.M{"username": username}
	if purpose != "" {
		filter["purpose"] = purpose
	}
	_, err := s.db.Collection("auth_tokens").DeleteMany(ctx, filter)
	return err
}

func (s *Server) activeTokenCooldownRemaining(ctx context.Context, username string, purpose tokenPurpose) (time.Duration, error) {
	if s.emailCooldown <= 0 {
		return 0, nil
	}
	var tok AuthToken
	err := s.db.Collection("auth_tokens").FindOne(
		ctx,
		bson.M{
			"username": username,
			"purpose":  purpose,
			"used_at":  nil,
		},
		options.FindOne().SetSort(bson.D{{Key: "created_at", Value: -1}}),
	).Decode(&tok)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return 0, nil
		}
		return 0, err
	}

	elapsed := s.currentTime().Sub(tok.CreatedAt)
	if elapsed < s.emailCooldown {
		remaining := s.emailCooldown - elapsed
		if remaining > s.emailCooldown {
			remaining = s.emailCooldown
		}
		return remaining, nil
	}
	return 0, nil
}

func (s *Server) resolveBaseURL(r *http.Request) string {
	if s.baseURL != "" {
		return strings.TrimRight(s.baseURL, "/")
	}
	if r != nil && r.Host != "" {
		scheme := "http"
		if s.shouldSetSecureCookie(r) {
			scheme = "https"
		}
		return scheme + "://" + r.Host
	}
	return "http://localhost:8080"
}

func (s *Server) sendActivationEmail(ctx context.Context, r *http.Request, user *User, systemName, lang string) error {
	ttl := s.activationTTL
	if ttl <= 0 {
		ttl = defaultActivationTokenTTL
	}
	rawToken, err := s.createAuthToken(ctx, user.Username, tokenPurposeActivation, ttl)
	if err != nil {
		return err
	}
	link := s.resolveBaseURL(r) + "/activate?token=" + url.QueryEscape(rawToken)
	msg := buildActivationEmail(user.Email, user.Username, systemName, link, lang, ttl)
	return s.sendEmail(ctx, msg)
}

func (s *Server) sendPasswordResetEmail(ctx context.Context, r *http.Request, user *User, systemName, lang string) error {
	ttl := s.passwordResetTTL
	if ttl <= 0 {
		ttl = defaultPasswordResetTokenTTL
	}
	rawToken, err := s.createAuthToken(ctx, user.Username, tokenPurposePasswordReset, ttl)
	if err != nil {
		return err
	}
	link := s.resolveBaseURL(r) + "/reset-password?token=" + url.QueryEscape(rawToken)
	msg := buildPasswordResetEmail(user.Email, user.Username, systemName, link, lang, ttl)
	return s.sendEmail(ctx, msg)
}

func (s *Server) sessionTTLDuration() time.Duration {
	if s.sessionTTL > 0 {
		return s.sessionTTL
	}
	return defaultSessionTTL
}

func (s *Server) shouldSetSecureCookie(r *http.Request) bool {
	if s.secureCookies || r == nil || r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if first, _, ok := strings.Cut(proto, ","); ok {
		proto = strings.TrimSpace(first)
	}
	return strings.EqualFold(proto, "https")
}

func (s *Server) newSessionCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	//nolint:gosec // G124: Secure is enabled for HTTPS/TLS/reverse-proxy deployments and omitted only on plain HTTP dev/test.
	return &http.Cookie{
		Name:     sessionName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.shouldSetSecureCookie(r),
		SameSite: http.SameSiteLaxMode,
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string, ttl time.Duration) {
	http.SetCookie(w, s.newSessionCookie(r, rawToken, int(ttl.Seconds())))
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, s.newSessionCookie(r, "", -1))
}

func (s *Server) createSession(ctx context.Context, username string) (string, string, time.Duration, error) {
	rawToken, tokenHash, err := generateAuthToken()
	if err != nil {
		return "", "", 0, err
	}

	ttl := s.sessionTTLDuration()
	now := s.currentTime()
	sess := Session{
		TokenHash: tokenHash,
		Username:  username,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if _, err := s.db.Collection("sessions").InsertOne(ctx, &sess); err != nil {
		return "", "", 0, err
	}
	return rawToken, tokenHash, ttl, nil
}

func (s *Server) deleteSessionByHash(ctx context.Context, tokenHash string) error {
	_, err := s.db.Collection("sessions").DeleteOne(ctx, bson.M{"token_hash": tokenHash})
	return err
}

func (s *Server) deleteUserSessions(ctx context.Context, username string) error {
	_, err := s.db.Collection("sessions").DeleteMany(ctx, bson.M{"username": username})
	return err
}

func (s *Server) deleteOtherUserSessions(ctx context.Context, username, keepTokenHash string) error {
	_, err := s.db.Collection("sessions").DeleteMany(ctx, bson.M{
		"username":   username,
		"token_hash": bson.M{"$ne": keepTokenHash},
	})
	return err
}

func (s *Server) saveSession(w http.ResponseWriter, r *http.Request, user *User) (string, error) {
	rawToken, tokenHash, ttl, err := s.createSession(r.Context(), user.Username)
	if err != nil {
		slog.Error("failed to create user session", "username", user.Username, "err", err)
		return "", err
	}
	s.setSessionCookie(w, r, rawToken, ttl)
	return tokenHash, nil
}

func (s *Server) loadSession(w http.ResponseWriter, r *http.Request) *SessionInfo {
	cookie, err := r.Cookie(sessionName)
	if err != nil || cookie.Value == "" {
		return nil
	}

	ctx := r.Context()
	tokenHash := hashAuthToken(cookie.Value)

	var sess Session
	err = s.db.Collection("sessions").FindOne(ctx, bson.M{
		"token_hash": tokenHash,
		"expires_at": bson.M{"$gt": s.currentTime()},
	}).Decode(&sess)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			slog.Warn("ignoring invalid or expired session cookie", "path", sanitizeLogValue(r.URL.Path), "remote", r.RemoteAddr)
			if w != nil {
				s.clearSessionCookie(w, r)
			}
			return nil
		}
		slog.Error("failed to load session", "path", sanitizeLogValue(r.URL.Path), "err", err)
		return nil
	}

	user, err := s.getUser(ctx, sess.Username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			if delErr := s.deleteSessionByHash(ctx, tokenHash); delErr != nil {
				slog.Error("failed to clean up orphaned session", "username", sess.Username, "err", delErr)
			}
			if w != nil {
				s.clearSessionCookie(w, r)
			}
			return nil
		}
		slog.Error("failed to load session user", "username", sess.Username, "err", err)
		return nil
	}

	if user.Disabled || user.PendingActivation {
		if delErr := s.deleteSessionByHash(ctx, tokenHash); delErr != nil {
			slog.Error("failed to clean up inactive user session", "username", user.Username, "err", delErr)
		}
		if w != nil {
			s.clearSessionCookie(w, r)
		}
		return nil
	}

	return &SessionInfo{
		TokenHash: tokenHash,
		User:      user,
	}
}

func (s *Server) signupHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	isAdmin := isAdminSession(sess)
	actor := sessionUsername(sess)
	settings, err := s.getSettings(ctx, isAdmin)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if !settings.OpenRegistration && !isAdmin {
		attemptedUser, _ := paramString(m, "username")
		attemptedUser = strings.TrimSpace(attemptedUser)
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionCreate,
			AssetID:  attemptedUser,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied user registration for %q: open registration is disabled", attemptedUser),
		})
		return http.StatusBadRequest, errors.New("open_registration_disallowed")
	}

	ip := s.clientIP(r)
	if !isAdmin {
		if allowed, retryAfter := s.signupIPAttemptLimiter.Allow(ip); !allowed {
			setRetryAfterHeader(w, retryAfter)
			slog.Warn("signup attempt rate limited", "remote", sanitizeLogValue(ip))
			return http.StatusTooManyRequests, errors.New("rate_limited")
		}
	}

	rawUsername, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_username")
	}
	rawEmail, ok := paramString(m, "email")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_email")
	}
	lang, _ := paramString(m, "language")

	username := strings.TrimSpace(rawUsername)
	if utf8.RuneCountInString(username) < 4 {
		return http.StatusBadRequest, errors.New("invalid_username")
	}
	email, err := validateEmail(rawEmail)
	if err != nil {
		return http.StatusBadRequest, err
	}
	if !isAdmin {
		actor = username
	}

	c := s.db.Collection("users")
	count, err := c.CountDocuments(ctx, bson.M{"username": username})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if count > 0 {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionCreate,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied user creation for %q: username already exists", username),
		})
		return http.StatusBadRequest, errors.New("user_already_exists")
	}

	if !isAdmin {
		if allowed, retryAfter := s.signupIPCreateLimiter.Check(ip); !allowed {
			setRetryAfterHeader(w, retryAfter)
			slog.Warn("signup creation rate limited", "remote", sanitizeLogValue(ip))
			return http.StatusTooManyRequests, errors.New("rate_limited")
		}

		pendingCur, err := c.Find(ctx, bson.M{
			"pending_activation": true,
			"email": bson.Regex{
				Pattern: "^" + regexp.QuoteMeta(email) + "$",
				Options: "i",
			},
		}, options.Find().SetProjection(bson.M{"username": 1}))
		if err != nil {
			return http.StatusInternalServerError, err
		}
		var pendingUsers []struct {
			Username string `bson:"username"`
		}
		if err := pendingCur.All(ctx, &pendingUsers); err != nil {
			_ = pendingCur.Close(ctx)
			return http.StatusInternalServerError, err
		}
		_ = pendingCur.Close(ctx)

		for _, pending := range pendingUsers {
			remaining, err := s.activeTokenCooldownRemaining(ctx, pending.Username, tokenPurposeActivation)
			if err != nil {
				return http.StatusInternalServerError, err
			}
			if remaining > 0 {
				setRetryAfterHeader(w, remaining)
				slog.Warn("signup throttled by pending activation cooldown", "remote", sanitizeLogValue(ip))
				return http.StatusTooManyRequests, errors.New("email_cooldown")
			}
		}
		if s.maxPendingPerEmail > 0 && len(pendingUsers) >= s.maxPendingPerEmail {
			setRetryAfterHeader(w, signupIPCreateWindow)
			slog.Warn("signup throttled by max pending activations per email", "remote", sanitizeLogValue(ip))
			return http.StatusTooManyRequests, errors.New("rate_limited")
		}
	}

	user := User{
		Username:          username,
		Email:             email,
		Password:          "",
		CreatedAt:         s.currentTime(),
		Level:             "user",
		PendingActivation: true,
		Custom:            []CustomField{},
	}
	if _, err := c.InsertOne(ctx, &user); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   actor,
				Category: AuditCategoryUser,
				Action:   AuditActionCreate,
				AssetID:  username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Denied user creation for %q: username already exists", username),
			})
			return http.StatusBadRequest, errors.New("user_already_exists")
		}
		return http.StatusInternalServerError, err
	}

	if err := s.sendActivationEmail(ctx, r, &user, settings.SystemName, lang); err != nil {
		slog.Error("failed to send activation email", "username", username, "err", err)
		if _, delErr := c.DeleteOne(ctx, bson.M{"username": username}); delErr != nil {
			slog.Error("failed to roll back user after activation email error", "username", username, "err", delErr)
		}
		if delErr := s.deleteUserTokens(ctx, username, tokenPurposeActivation); delErr != nil {
			slog.Error("failed to clean up activation token after email error", "username", username, "err", delErr)
		}
		return http.StatusInternalServerError, errors.New("email_send_failed")
	}

	if !isAdmin {
		s.signupIPCreateLimiter.Record(ip)
	}

	msg := fmt.Sprintf("User %q registered (%s)", username, email)
	if isAdmin {
		msg = fmt.Sprintf("Provisioned user %q (%s)", username, email)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   actor,
		Category: AuditCategoryUser,
		Action:   AuditActionCreate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  msg,
	})

	return writeJSON(w, &user)
}

func (s *Server) verifyTokenHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	rawToken, ok := paramString(m, "token")
	if !ok || rawToken == "" {
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}
	rawPurpose, ok := paramString(m, "purpose")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	purpose := tokenPurpose(rawPurpose)
	if purpose != tokenPurposeActivation && purpose != tokenPurposePasswordReset {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	tok, err := s.lookupValidToken(ctx, rawToken, purpose)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}

	user, err := s.getUser(ctx, tok.Username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}
	if user.Disabled {
		return http.StatusUnauthorized, errors.New("account_disabled")
	}
	if purpose == tokenPurposeActivation && !user.PendingActivation {
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}
	if purpose == tokenPurposePasswordReset && user.PendingActivation {
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}

	return writeJSON(w, map[string]string{
		"username": user.Username,
	})
}

func (s *Server) activateAccountHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	rawToken, ok := paramString(m, "token")
	if !ok || rawToken == "" {
		s.recordAudit(ctx, r, auditEvent{
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			Status:   AuditStatusDenied,
			Message:  "Account activation failed: invalid or expired token",
		})
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}
	password, ok := paramString(m, "password")
	if !ok {
		return http.StatusBadRequest, errors.New("short_password")
	}
	if err := validateNewPassword(password); err != nil {
		return http.StatusBadRequest, err
	}

	tok, err := s.lookupValidToken(ctx, rawToken, tokenPurposeActivation)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			s.recordAudit(ctx, r, auditEvent{
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				Status:   AuditStatusDenied,
				Message:  "Account activation failed: invalid or expired token",
			})
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}

	user, err := s.getUser(ctx, tok.Username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   tok.Username,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  tok.Username,
				Status:   AuditStatusDenied,
				Message:  "Account activation failed: invalid or expired token",
			})
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}
	if user.Disabled {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Account activation denied for %q: account disabled", user.Username),
		})
		return http.StatusUnauthorized, errors.New("account_disabled")
	}
	if !user.PendingActivation {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Account activation failed for %q: account already active", user.Username),
		})
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}

	hashedPassword, err := s.hashPassword(password)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	if err := s.consumeAuthToken(ctx, rawToken, tokenPurposeActivation); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   user.Username,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  user.Username,
				Status:   AuditStatusDenied,
				Message:  "Account activation failed: invalid or expired token",
			})
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}

	res, err := s.db.Collection("users").UpdateOne(ctx, bson.M{"username": user.Username}, bson.M{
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

	s.recordAudit(ctx, r, auditEvent{
		UserID:   user.Username,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  user.Username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Activated user account %q", user.Username),
	})

	user.PendingActivation = false
	return writeJSON(w, user)
}

func (s *Server) forgotPasswordHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	rawEmail, ok := paramString(m, "email")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_email")
	}
	email, err := validateEmail(rawEmail)
	if err != nil {
		return http.StatusBadRequest, err
	}
	lang, _ := paramString(m, "language")

	emailKey := strings.ToLower(email)
	if allowed, _ := s.forgotEmailLimiter.Check(emailKey); !allowed {
		slog.Warn("forgot password suppressed by email rate limit", "remote", sanitizeLogValue(s.clientIP(r)))
		return writeJSON(w, map[string]any{})
	}

	settings, err := s.getSettings(ctx, false)
	if err != nil {
		slog.Error("failed to load settings for password reset", "err", err)
		return writeJSON(w, map[string]any{})
	}

	cur, err := s.db.Collection("users").Find(ctx, bson.M{
		"email": bson.Regex{
			Pattern: "^" + regexp.QuoteMeta(email) + "$",
			Options: "i",
		},
	})
	if err != nil {
		slog.Error("failed to look up users for password reset", "err", err)
		return writeJSON(w, map[string]any{})
	}
	defer func() { _ = cur.Close(ctx) }()

	var users []User
	if err := cur.All(ctx, &users); err != nil {
		slog.Error("failed to decode users for password reset", "err", err)
		return writeJSON(w, map[string]any{})
	}

	if len(users) == 0 {
		s.recordAudit(ctx, r, auditEvent{
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  email,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Forgot password requested for unknown email %q", email),
		})
	}

	sentAny := false
	for i := range users {
		u := &users[i]
		if u.Disabled {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   u.Username,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  u.Username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Forgot password ignored for disabled user %q", u.Username),
			})
			continue
		}
		if u.PendingActivation {
			remaining, coolErr := s.activeTokenCooldownRemaining(ctx, u.Username, tokenPurposeActivation)
			if coolErr != nil {
				slog.Error("failed to check activation cooldown during forgot password", "username", u.Username, "err", coolErr)
				continue
			}
			if remaining > 0 {
				slog.Warn("skipping activation email resend during cooldown", "username", u.Username)
				continue
			}
			if err := s.sendActivationEmail(ctx, r, u, settings.SystemName, lang); err != nil {
				slog.Error("failed to resend activation email during forgot password", "username", u.Username, "err", err)
			} else {
				sentAny = true
				s.recordAudit(ctx, r, auditEvent{
					UserID:   u.Username,
					Category: AuditCategoryUser,
					Action:   AuditActionUpdate,
					AssetID:  u.Username,
					Status:   AuditStatusAllowed,
					Message:  fmt.Sprintf("Forgot password requested for pending user %q; resent activation email", u.Username),
				})
			}
			continue
		}
		remaining, coolErr := s.activeTokenCooldownRemaining(ctx, u.Username, tokenPurposePasswordReset)
		if coolErr != nil {
			slog.Error("failed to check password reset cooldown", "username", u.Username, "err", coolErr)
			continue
		}
		if remaining > 0 {
			slog.Warn("skipping password reset email during cooldown", "username", u.Username)
			continue
		}
		if err := s.sendPasswordResetEmail(ctx, r, u, settings.SystemName, lang); err != nil {
			slog.Error("failed to send password reset email", "username", u.Username, "err", err)
		} else {
			sentAny = true
			s.recordAudit(ctx, r, auditEvent{
				UserID:   u.Username,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  u.Username,
				Status:   AuditStatusAllowed,
				Message:  fmt.Sprintf("Sent password reset email for user %q", u.Username),
			})
		}
	}

	if sentAny {
		s.forgotEmailLimiter.Record(emailKey)
	}

	return writeJSON(w, map[string]any{})
}

func (s *Server) resetPasswordHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	rawToken, ok := paramString(m, "token")
	if !ok || rawToken == "" {
		s.recordAudit(ctx, r, auditEvent{
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			Status:   AuditStatusDenied,
			Message:  "Password reset failed: invalid or expired token",
		})
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}
	password, ok := paramString(m, "password")
	if !ok {
		return http.StatusBadRequest, errors.New("short_password")
	}
	if err := validateNewPassword(password); err != nil {
		return http.StatusBadRequest, err
	}

	tok, err := s.lookupValidToken(ctx, rawToken, tokenPurposePasswordReset)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			s.recordAudit(ctx, r, auditEvent{
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				Status:   AuditStatusDenied,
				Message:  "Password reset failed: invalid or expired token",
			})
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}

	user, err := s.getUser(ctx, tok.Username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   tok.Username,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  tok.Username,
				Status:   AuditStatusDenied,
				Message:  "Password reset failed: invalid or expired token",
			})
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}
	if user.Disabled {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Password reset denied for %q: account disabled", user.Username),
		})
		return http.StatusUnauthorized, errors.New("account_disabled")
	}
	if user.PendingActivation {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Password reset denied for %q: account not activated", user.Username),
		})
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}

	hashedPassword, err := s.hashPassword(password)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	if err := s.consumeAuthToken(ctx, rawToken, tokenPurposePasswordReset); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   user.Username,
				Category: AuditCategoryUser,
				Action:   AuditActionUpdate,
				AssetID:  user.Username,
				Status:   AuditStatusDenied,
				Message:  "Password reset failed: invalid or expired token",
			})
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}

	res, err := s.db.Collection("users").UpdateOne(ctx, bson.M{"username": user.Username}, bson.M{
		"$set": bson.M{"password": hashedPassword},
	})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	if err := s.deleteUserSessions(ctx, user.Username); err != nil {
		return http.StatusInternalServerError, err
	}
	if err := s.deleteUserTokens(ctx, user.Username, tokenPurposeTwoFactorLogin); err != nil {
		return http.StatusInternalServerError, err
	}
	if err := s.deleteUserTokens(ctx, user.Username, tokenPurposeTwoFactorSetup); err != nil {
		return http.StatusInternalServerError, err
	}

	s.loginAccountLimiter.Reset(user.Username)
	s.loginIPAccountLimiter.Reset(s.clientIP(r) + "\x00" + user.Username)

	s.recordAudit(ctx, r, auditEvent{
		UserID:   user.Username,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  user.Username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Reset password for user %q via reset token", user.Username),
	})

	return writeJSON(w, map[string]any{})
}

func (s *Server) resendActivationHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actor := sessionUsername(sess)
	username, ok := paramString(m, "username")
	if !ok || strings.TrimSpace(username) == "" {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	lang, _ := paramString(m, "language")

	user, err := s.getUser(ctx, strings.TrimSpace(username))
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}
	if isOwnerLevel(user.Level) && !isOwnerSession(sess) {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied resending activation email for owner %q: insufficient permissions", user.Username),
		})
		return http.StatusForbidden, errors.New("unauthorized")
	}
	if !user.PendingActivation {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied resending activation email for %q: account already active", user.Username),
		})
		return http.StatusBadRequest, errors.New("already_activated")
	}
	if user.Disabled {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied resending activation email for %q: account disabled", user.Username),
		})
		return http.StatusBadRequest, errors.New("account_disabled")
	}
	if _, err := validateEmail(user.Email); err != nil {
		return http.StatusBadRequest, err
	}

	remaining, err := s.activeTokenCooldownRemaining(ctx, user.Username, tokenPurposeActivation)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if remaining > 0 {
		setRetryAfterHeader(w, remaining)
		slog.Warn("resend activation throttled by cooldown", "actor", sanitizeLogValue(actor), "username", sanitizeLogValue(user.Username))
		return http.StatusTooManyRequests, errors.New("email_cooldown")
	}

	settings, err := s.getSettings(ctx, true)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	if err := s.sendActivationEmail(ctx, r, user, settings.SystemName, lang); err != nil {
		slog.Error("failed to resend activation email", "username", user.Username, "err", err)
		return http.StatusInternalServerError, errors.New("email_send_failed")
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   actor,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  user.Username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Resent activation email for user %q", user.Username),
	})

	return writeJSON(w, map[string]any{})
}

func (s *Server) loginHandler(w http.ResponseWriter, r *http.Request, m map[string]any, prevSess *SessionInfo) (int, error) {
	ctx := r.Context()
	username, ok := paramString(m, "username")
	if !ok {
		s.recordAudit(ctx, r, auditEvent{
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			Status:   AuditStatusDenied,
			Message:  "Login failed: invalid credentials",
		})
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}

	ip := s.clientIP(r)
	accountKey := strings.TrimSpace(username)
	ipAccountKey := ""
	if accountKey != "" {
		ipAccountKey = ip + "\x00" + accountKey
		allowedIP, retryIP := s.loginIPAccountLimiter.Check(ipAccountKey)
		allowedAcc, retryAcc := s.loginAccountLimiter.Check(accountKey)
		if !allowedIP || !allowedAcc {
			retryAfter := max(retryIP, retryAcc)
			setRetryAfterHeader(w, retryAfter)
			slog.Warn("login rate limited", "username", sanitizeLogValue(accountKey), "remote", sanitizeLogValue(ip))
			return http.StatusTooManyRequests, errors.New("rate_limited")
		}
	}

	recordFailure := func() {
		if accountKey != "" {
			s.loginIPAccountLimiter.Record(ipAccountKey)
			s.loginAccountLimiter.Record(accountKey)
		}
	}

	password, ok := paramString(m, "password")
	if !ok {
		recordFailure()
		s.recordAudit(ctx, r, auditEvent{
			UserID:   username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Login failed for %q: invalid credentials", username),
		})
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}

	user, err := s.getUser(ctx, username)
	if err != nil {
		recordFailure()
		s.recordAudit(ctx, r, auditEvent{
			UserID:   username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Login failed for %q: invalid credentials", username),
		})
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}
	if user.PendingActivation {
		recordFailure()
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Login denied for %q: account not activated", user.Username),
		})
		return http.StatusUnauthorized, errors.New("account_not_activated")
	}
	if !checkPasswordHash(password, user.Password) {
		recordFailure()
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Login failed for %q: invalid credentials", user.Username),
		})
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}
	if user.Disabled {
		recordFailure()
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Login denied for %q: account disabled", user.Username),
		})
		return http.StatusUnauthorized, errors.New("account_disabled")
	}

	if user.TwoFactorEnabled && user.TOTPSecret != "" {
		ttl := s.twoFactorLoginTTL
		if ttl <= 0 {
			ttl = defaultTwoFactorLoginTTL
		}
		challengeToken, err := s.createTwoFactorToken(ctx, user.Username, tokenPurposeTwoFactorLogin, "", ttl)
		if err != nil {
			return http.StatusInternalServerError, err
		}

		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  user.Username,
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Password verified for user %q; awaiting two-factor authentication", user.Username),
		})

		return writeJSON(w, map[string]any{
			"two_factor_required": true,
			"challenge_token":     challengeToken,
		})
	}

	if prevSess != nil && prevSess.TokenHash != "" {
		if err := s.deleteSessionByHash(ctx, prevSess.TokenHash); err != nil {
			slog.Warn("failed to delete previous session on login", "err", err)
		}
	}

	if _, err := s.saveSession(w, r, user); err != nil {
		return http.StatusInternalServerError, err
	}

	if accountKey != "" {
		s.loginIPAccountLimiter.Reset(ipAccountKey)
		s.loginAccountLimiter.Reset(accountKey)
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   user.Username,
		Category: AuditCategoryUser,
		Action:   AuditActionLogin,
		AssetID:  user.Username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("User %q logged in", user.Username),
	})

	return writeJSON(w, user)
}

func (s *Server) logoutHandler(w http.ResponseWriter, r *http.Request) {
	var username string
	if cookie, err := r.Cookie(sessionName); err == nil && cookie.Value != "" {
		tokenHash := hashAuthToken(cookie.Value)
		var deleted Session
		err := s.db.Collection("sessions").FindOneAndDelete(r.Context(), bson.M{
			"token_hash": tokenHash,
		}).Decode(&deleted)
		if err == nil && deleted.ExpiresAt.After(s.currentTime()) {
			username = deleted.Username
		} else if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
			slog.Error("failed to delete session on logout", "err", err)
			http.Error(w, "internal_error", http.StatusInternalServerError)
			return
		}
	}

	s.clearSessionCookie(w, r)

	if username != "" {
		s.recordAudit(r.Context(), r, auditEvent{
			UserID:   username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogout,
			AssetID:  username,
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("User %q logged out", username),
		})
	}
}

func (s *Server) sessionHandler(w http.ResponseWriter, r *http.Request) {
	sess := s.loadSession(w, r)

	var payload any = map[string]any{}
	if sess != nil && sess.User != nil {
		payload = SessionResponse{
			Username:         sess.User.Username,
			Name:             sess.User.Name,
			Email:            sess.User.Email,
			StreetAddress:    sess.User.StreetAddress,
			PostalCode:       sess.User.PostalCode,
			PhoneNumber:      sess.User.PhoneNumber,
			LtsMember:        sess.User.LtsMember,
			Level:            sess.User.Level,
			TwoFactorEnabled: sess.User.TwoFactorEnabled,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Error("could not encode session JSON", "err", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
