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
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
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

func (s *Server) resolveBaseURL(r *http.Request) string {
	if s.baseURL != "" {
		return strings.TrimRight(s.baseURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if r.Host != "" {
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
	return s.mailer.Send(ctx, msg)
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
	return s.mailer.Send(ctx, msg)
}

func (s *Server) saveSession(w http.ResponseWriter, r *http.Request, user *User) error {
	sess, err := s.store.Get(r, sessionName)
	if err != nil {
		log.Println("Could not get user session:", err)
		return err
	}

	sess.Values["username"] = user.Username
	sess.Values["name"] = user.Name
	sess.Values["email"] = user.Email
	sess.Values["street_address"] = user.StreetAddress
	sess.Values["postal_code"] = user.PostalCode
	sess.Values["phone_number"] = user.PhoneNumber
	sess.Values["lts_member"] = user.LtsMember
	sess.Values["level"] = user.Level
	if err := sess.Save(r, w); err != nil {
		log.Println("Could not save user session:", err)
		return err
	}

	return nil
}

func (s *Server) signupHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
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

func (s *Server) verifyTokenHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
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

func (s *Server) activateAccountHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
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

func (s *Server) forgotPasswordHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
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
			if err := s.sendActivationEmail(ctx, r, u, settings.SystemName, lang); err != nil {
				slog.Error("failed to resend activation email during forgot password", "username", u.Username, "err", err)
			} else {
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
		if err := s.sendPasswordResetEmail(ctx, r, u, settings.SystemName, lang); err != nil {
			slog.Error("failed to send password reset email", "username", u.Username, "err", err)
		} else {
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

	return writeJSON(w, map[string]any{})
}

func (s *Server) resetPasswordHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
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

func (s *Server) resendActivationHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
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

func (s *Server) loginHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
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
	password, ok := paramString(m, "password")
	if !ok {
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

	if err := s.saveSession(w, r, user); err != nil {
		return http.StatusInternalServerError, err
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
	sess, err := s.store.Get(r, sessionName)
	if err != nil {
		log.Println("Could not get user session:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	username := sessionUsername(sess)

	sess.Values = make(map[any]any)
	sess.Options.MaxAge = -1
	if err := sess.Save(r, w); err != nil {
		log.Println("Could not save user session:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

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
	session, err := s.store.Get(r, sessionName)
	if err != nil {
		log.Println("Could not get user session:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	m := make(map[string]any)
	if sessionUsername(session) != "" {
		for key, value := range session.Values {
			if k, ok := key.(string); ok {
				m[k] = value
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(m); err != nil {
		log.Println("Could not encode JSON:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
