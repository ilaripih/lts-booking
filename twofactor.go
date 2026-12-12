package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 TOTP uses HMAC-SHA1 for universal authenticator app compatibility.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	totpSkewSteps     = 1
	totpSecretBytes   = 20

	defaultTwoFactorSetupTTL  = 10 * time.Minute
	defaultTwoFactorLoginTTL  = 5 * time.Minute
	maxTwoFactorTokenAttempts = 5

	recoveryCodeCount    = 10
	recoveryCodeLength   = 12
	recoveryCodeGroupLen = 4
	recoveryCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	defaultTOTPIssuer    = "LTS Booking"
)

var totpBase32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func generateTOTPSecret() (string, error) {
	buf := make([]byte, totpSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return totpBase32Encoding.EncodeToString(buf), nil
}

func sanitizeTOTPIssuer(systemName string) string {
	cleaned := strings.NewReplacer(":", "", "\r", "", "\n", "").Replace(strings.TrimSpace(systemName))
	if cleaned == "" {
		return defaultTOTPIssuer
	}
	return cleaned
}

func buildTOTPURI(issuer, username, secret string) string {
	cleanIssuer := sanitizeTOTPIssuer(issuer)
	label := url.PathEscape(cleanIssuer) + ":" + url.PathEscape(username)
	params := url.Values{}
	params.Set("secret", secret)
	params.Set("issuer", cleanIssuer)
	params.Set("algorithm", "SHA1")
	params.Set("digits", "6")
	params.Set("period", "30")
	return "otpauth://totp/" + label + "?" + params.Encode()
}

func computeTOTPCode(secret string, counter int64) (string, error) {
	if counter < 0 {
		return "", errors.New("invalid_totp_counter")
	}
	key, err := totpBase32Encoding.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) == 0 {
		return "", errors.New("invalid_totp_secret")
	}

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	return fmt.Sprintf("%06d", truncated%1_000_000), nil
}

func normalizeTOTPCode(raw string) (string, bool) {
	var sb strings.Builder
	sb.Grow(totpDigits)
	for _, ch := range raw {
		switch {
		case ch == ' ' || ch == '-' || ch == '\t':
			continue
		case ch >= '0' && ch <= '9':
			sb.WriteRune(ch)
		default:
			return "", false
		}
	}
	code := sb.String()
	if len(code) != totpDigits {
		return "", false
	}
	return code, true
}

func verifyTOTPCode(secret, rawCode string, now time.Time, lastUsedStep int64) (int64, bool) {
	code, ok := normalizeTOTPCode(rawCode)
	if !ok {
		return 0, false
	}
	currentStep := now.Unix() / totpPeriodSeconds
	codeBytes := []byte(code)

	var matchedStep int64
	matched := false
	for delta := -int64(totpSkewSteps); delta <= int64(totpSkewSteps); delta++ {
		step := currentStep + delta
		if step < 0 || step <= lastUsedStep {
			continue
		}
		expected, err := computeTOTPCode(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare(codeBytes, []byte(expected)) == 1 && !matched {
			matchedStep = step
			matched = true
		}
	}
	return matchedStep, matched
}

func formatRecoveryCode(normalized string) string {
	var parts []string
	for i := 0; i < len(normalized); i += recoveryCodeGroupLen {
		end := min(i+recoveryCodeGroupLen, len(normalized))
		parts = append(parts, normalized[i:end])
	}
	return strings.Join(parts, "-")
}

func normalizeRecoveryCode(raw string) (string, bool) {
	var sb strings.Builder
	sb.Grow(recoveryCodeLength)
	for _, ch := range strings.ToUpper(raw) {
		if ch == ' ' || ch == '-' || ch == '\t' {
			continue
		}
		if !strings.ContainsRune(recoveryCodeAlphabet, ch) {
			return "", false
		}
		sb.WriteRune(ch)
	}
	normalized := sb.String()
	if len(normalized) != recoveryCodeLength {
		return "", false
	}
	return normalized, true
}

func hashRecoveryCode(username, normalizedCode string) string {
	sum := sha256.Sum256([]byte("lts-recovery-v1:" + username + ":" + normalizedCode))
	return hex.EncodeToString(sum[:])
}

func generateRecoveryCodes(username string) ([]string, []string, error) {
	rawCodes := make([]string, 0, recoveryCodeCount)
	hashes := make([]string, 0, recoveryCodeCount)
	seen := make(map[string]struct{}, recoveryCodeCount)

	buf := make([]byte, recoveryCodeLength)
	for len(rawCodes) < recoveryCodeCount {
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		var sb strings.Builder
		sb.Grow(recoveryCodeLength)
		for _, b := range buf {
			// Alphabet length is 32 (power of 2), so masking avoids modulo bias.
			sb.WriteByte(recoveryCodeAlphabet[b&31])
		}
		normalized := sb.String()
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		rawCodes = append(rawCodes, formatRecoveryCode(normalized))
		hashes = append(hashes, hashRecoveryCode(username, normalized))
	}
	return rawCodes, hashes, nil
}

func (s *Server) createTwoFactorToken(ctx context.Context, username string, purpose tokenPurpose, totpSecret string, ttl time.Duration) (string, error) {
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
		TokenHash:  tokenHash,
		Username:   username,
		Purpose:    purpose,
		TOTPSecret: totpSecret,
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	}
	if _, err := col.InsertOne(ctx, &token); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) incrementTwoFactorTokenFailure(ctx context.Context, tokenHash string, purpose tokenPurpose) (bool, error) {
	now := s.currentTime()
	var updated AuthToken
	err := s.db.Collection("auth_tokens").FindOneAndUpdate(
		ctx,
		bson.M{
			"token_hash": tokenHash,
			"purpose":    purpose,
			"used_at":    nil,
			"expires_at": bson.M{"$gt": now},
		},
		bson.M{"$inc": bson.M{"failed_attempts": 1}},
		options.FindOneAndUpdate().SetReturnDocument(options.After),
	).Decode(&updated)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return true, nil
		}
		return false, err
	}
	if updated.FailedAttempts >= maxTwoFactorTokenAttempts {
		if _, delErr := s.db.Collection("auth_tokens").DeleteOne(ctx, bson.M{"_id": updated.ID}); delErr != nil {
			return true, delErr
		}
		return true, nil
	}
	return false, nil
}

func (s *Server) verifyActorPassword(
	w http.ResponseWriter,
	r *http.Request,
	actor *User,
	currentPassword string,
	assetID string,
	deniedMessage string,
) (int, error) {
	if currentPassword == "" {
		return http.StatusBadRequest, errors.New("missing_parameter")
	}

	if allowed, retryAfter := s.passwordVerifyLimiter.Check(actor.Username); !allowed {
		setRetryAfterHeader(w, retryAfter)
		slog.Warn("password verification rate limited", "username", sanitizeLogValue(actor.Username))
		return http.StatusTooManyRequests, errors.New("rate_limited")
	}

	if !checkPasswordHash(currentPassword, actor.Password) {
		s.passwordVerifyLimiter.Record(actor.Username)
		s.recordAudit(r.Context(), r, auditEvent{
			UserID:   actor.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  assetID,
			Status:   AuditStatusDenied,
			Message:  deniedMessage,
		})
		return http.StatusUnauthorized, errors.New("invalid_current_password")
	}

	s.passwordVerifyLimiter.Reset(actor.Username)
	return http.StatusOK, nil
}

func (s *Server) twoFactorStatusHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, sess *SessionInfo) (int, error) {
	user, err := s.getUser(r.Context(), sessionUsername(sess))
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	remaining := 0
	if user.TwoFactorEnabled {
		remaining = len(user.RecoveryCodeHashes)
	}

	return writeJSON(w, map[string]any{
		"enabled":                  user.TwoFactorEnabled,
		"enabled_at":               user.TwoFactorEnabledAt,
		"recovery_codes_remaining": remaining,
	})
}

func (s *Server) twoFactorSetupBeginHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	username := sessionUsername(sess)

	currentPassword, ok := paramString(m, "current_password")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	user, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	if status, err := s.verifyActorPassword(
		w, r, user, currentPassword, username,
		fmt.Sprintf("Denied starting two-factor authentication setup for %q: invalid current password", username),
	); err != nil {
		return status, err
	}

	if user.TwoFactorEnabled {
		return http.StatusBadRequest, errors.New("two_factor_already_enabled")
	}

	secret, err := generateTOTPSecret()
	if err != nil {
		return http.StatusInternalServerError, err
	}

	settings, err := s.getSettings(ctx, false)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	ttl := s.twoFactorSetupTTL
	if ttl <= 0 {
		ttl = defaultTwoFactorSetupTTL
	}
	setupToken, err := s.createTwoFactorToken(ctx, username, tokenPurposeTwoFactorSetup, secret, ttl)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   username,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Started two-factor authentication setup for user %q", username),
	})

	return writeJSON(w, map[string]any{
		"setup_token": setupToken,
		"secret":      secret,
		"otpauth_uri": buildTOTPURI(settings.SystemName, username, secret),
	})
}

func (s *Server) twoFactorSetupConfirmHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	username := sessionUsername(sess)

	rawToken, ok := paramString(m, "setup_token")
	if !ok || rawToken == "" {
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}
	code, ok := paramString(m, "code")
	if !ok || strings.TrimSpace(code) == "" {
		return http.StatusBadRequest, errors.New("missing_parameter")
	}

	if allowed, retryAfter := s.twoFactorVerifyLimiter.Check(username); !allowed {
		setRetryAfterHeader(w, retryAfter)
		slog.Warn("2fa setup verification rate limited", "username", sanitizeLogValue(username))
		return http.StatusTooManyRequests, errors.New("rate_limited")
	}

	tok, err := s.lookupValidToken(ctx, rawToken, tokenPurposeTwoFactorSetup)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}
	if tok.Username != username || tok.TOTPSecret == "" {
		return http.StatusBadRequest, errors.New("invalid_or_expired_token")
	}

	user, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}
	if user.TwoFactorEnabled {
		return http.StatusBadRequest, errors.New("two_factor_already_enabled")
	}

	now := s.currentTime()
	matchedStep, valid := verifyTOTPCode(tok.TOTPSecret, code, now, 0)
	if !valid {
		s.twoFactorVerifyLimiter.Record(username)
		exhausted, incErr := s.incrementTwoFactorTokenFailure(ctx, tok.TokenHash, tokenPurposeTwoFactorSetup)
		if incErr != nil {
			return http.StatusInternalServerError, incErr
		}
		s.recordAudit(ctx, r, auditEvent{
			UserID:   username,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Two-factor authentication setup failed for %q: invalid authenticator code", username),
		})
		if exhausted {
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusBadRequest, errors.New("invalid_two_factor_code")
	}

	if err := s.consumeAuthToken(ctx, rawToken, tokenPurposeTwoFactorSetup); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusBadRequest, errors.New("invalid_or_expired_token")
		}
		return http.StatusInternalServerError, err
	}

	recoveryCodes, recoveryHashes, err := generateRecoveryCodes(username)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	res, err := s.db.Collection("users").UpdateOne(
		ctx,
		bson.M{
			"username":           username,
			"two_factor_enabled": bson.M{"$ne": true},
		},
		bson.M{
			"$set": bson.M{
				"two_factor_enabled":    true,
				"two_factor_enabled_at": now,
				"totp_secret":           tok.TOTPSecret,
				"totp_last_used_step":   matchedStep,
				"recovery_code_hashes":  recoveryHashes,
			},
		},
	)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusBadRequest, errors.New("two_factor_already_enabled")
	}

	s.twoFactorVerifyLimiter.Reset(username)

	if sess != nil && sess.User != nil {
		newTokenHash, err := s.saveSession(w, r, sess.User)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if err := s.deleteOtherUserSessions(ctx, username, newTokenHash); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   username,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Enabled two-factor authentication for user %q", username),
	})

	return writeJSON(w, map[string]any{
		"recovery_codes": recoveryCodes,
	})
}

func (s *Server) clearUserTwoFactor(ctx context.Context, username string) error {
	_, err := s.db.Collection("users").UpdateOne(ctx, bson.M{"username": username}, bson.M{
		"$set": bson.M{"two_factor_enabled": false},
		"$unset": bson.M{
			"two_factor_enabled_at": "",
			"totp_secret":           "",
			"totp_last_used_step":   "",
			"recovery_code_hashes":  "",
		},
	})
	if err != nil {
		return err
	}
	if err := s.deleteUserTokens(ctx, username, tokenPurposeTwoFactorSetup); err != nil {
		return err
	}
	return s.deleteUserTokens(ctx, username, tokenPurposeTwoFactorLogin)
}

func (s *Server) twoFactorDisableHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	username := sessionUsername(sess)

	currentPassword, ok := paramString(m, "current_password")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	user, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	if status, err := s.verifyActorPassword(
		w, r, user, currentPassword, username,
		fmt.Sprintf("Denied disabling two-factor authentication for %q: invalid current password", username),
	); err != nil {
		return status, err
	}

	if !user.TwoFactorEnabled {
		return http.StatusBadRequest, errors.New("two_factor_not_enabled")
	}

	if err := s.clearUserTwoFactor(ctx, username); err != nil {
		return http.StatusInternalServerError, err
	}

	if sess != nil && sess.User != nil {
		newTokenHash, err := s.saveSession(w, r, sess.User)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if err := s.deleteOtherUserSessions(ctx, username, newTokenHash); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   username,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Disabled two-factor authentication for user %q", username),
	})

	return writeJSON(w, map[string]any{})
}

func (s *Server) twoFactorRegenerateRecoveryCodesHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	username := sessionUsername(sess)

	currentPassword, ok := paramString(m, "current_password")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	user, err := s.getUser(ctx, username)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	if status, err := s.verifyActorPassword(
		w, r, user, currentPassword, username,
		fmt.Sprintf("Denied regenerating recovery codes for %q: invalid current password", username),
	); err != nil {
		return status, err
	}

	if !user.TwoFactorEnabled {
		return http.StatusBadRequest, errors.New("two_factor_not_enabled")
	}

	recoveryCodes, recoveryHashes, err := generateRecoveryCodes(username)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	res, err := s.db.Collection("users").UpdateOne(
		ctx,
		bson.M{
			"username":           username,
			"two_factor_enabled": true,
		},
		bson.M{
			"$set": bson.M{"recovery_code_hashes": recoveryHashes},
		},
	)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusBadRequest, errors.New("two_factor_not_enabled")
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   username,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  username,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Regenerated two-factor authentication recovery codes for user %q", username),
	})

	return writeJSON(w, map[string]any{
		"recovery_codes": recoveryCodes,
	})
}

func (s *Server) twoFactorAdminResetHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	actorUsername := sessionUsername(sess)

	rawTarget, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	targetUsername := strings.TrimSpace(rawTarget)
	if targetUsername == "" {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	currentPassword, ok := paramString(m, "current_password")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	lang, _ := paramString(m, "language")

	if targetUsername == actorUsername {
		return http.StatusBadRequest, errors.New("cannot_self_reset_2fa")
	}

	target, err := s.getUser(ctx, targetUsername)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusNotFound, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	if isOwnerLevel(target.Level) && !isOwnerSession(sess) {
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actorUsername,
			Category: AuditCategoryUser,
			Action:   AuditActionUpdate,
			AssetID:  targetUsername,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Denied resetting two-factor authentication for owner %q: insufficient permissions", targetUsername),
		})
		return http.StatusForbidden, errors.New("unauthorized")
	}

	actor, err := s.getUser(ctx, actorUsername)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	if status, err := s.verifyActorPassword(
		w, r, actor, currentPassword, targetUsername,
		fmt.Sprintf("Denied resetting two-factor authentication for %q: invalid current password", targetUsername),
	); err != nil {
		return status, err
	}

	if !target.TwoFactorEnabled {
		return http.StatusBadRequest, errors.New("two_factor_not_enabled")
	}

	if err := s.clearUserTwoFactor(ctx, targetUsername); err != nil {
		return http.StatusInternalServerError, err
	}
	if err := s.deleteUserSessions(ctx, targetUsername); err != nil {
		return http.StatusInternalServerError, err
	}
	s.loginAccountLimiter.Reset(targetUsername)

	if validEmail, emailErr := validateEmail(target.Email); emailErr == nil {
		settings, settingsErr := s.getSettings(ctx, false)
		systemName := ""
		if settingsErr == nil {
			systemName = settings.SystemName
		}
		msg := buildTwoFactorResetEmail(validEmail, targetUsername, systemName, lang)
		if sendErr := s.mailer.Send(ctx, msg); sendErr != nil {
			slog.Error("failed to send 2fa reset notification email", "username", sanitizeLogValue(targetUsername), "err", sendErr)
		}
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   actorUsername,
		Category: AuditCategoryUser,
		Action:   AuditActionUpdate,
		AssetID:  targetUsername,
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Reset two-factor authentication for user %q", targetUsername),
	})

	return writeJSON(w, map[string]any{})
}

func (s *Server) loginTwoFactorHandler(w http.ResponseWriter, r *http.Request, m map[string]any, prevSess *SessionInfo) (int, error) {
	ctx := r.Context()
	rawToken, ok := paramString(m, "challenge_token")
	if !ok || rawToken == "" {
		s.recordAudit(ctx, r, auditEvent{
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			Status:   AuditStatusDenied,
			Message:  "Two-factor login failed: invalid or expired challenge",
		})
		return http.StatusUnauthorized, errors.New("invalid_or_expired_challenge")
	}
	rawCode, ok := paramString(m, "code")
	if !ok || strings.TrimSpace(rawCode) == "" {
		return http.StatusBadRequest, errors.New("missing_parameter")
	}

	useRecovery := false
	if _, hasRecovery := m["use_recovery_code"]; hasRecovery {
		parsed, validBool := paramBool(m, "use_recovery_code")
		if !validBool {
			return http.StatusBadRequest, errors.New("invalid_parameter")
		}
		useRecovery = parsed
	}

	tok, err := s.lookupValidToken(ctx, rawToken, tokenPurposeTwoFactorLogin)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			s.recordAudit(ctx, r, auditEvent{
				Category: AuditCategoryUser,
				Action:   AuditActionLogin,
				Status:   AuditStatusDenied,
				Message:  "Two-factor login failed: invalid or expired challenge",
			})
			return http.StatusUnauthorized, errors.New("invalid_or_expired_challenge")
		}
		return http.StatusInternalServerError, err
	}

	ip := s.clientIP(r)
	accountKey := tok.Username
	ipAccountKey := ip + "\x00" + accountKey
	allowedIP, retryIP := s.loginIPAccountLimiter.Check(ipAccountKey)
	allowedAcc, retryAcc := s.loginAccountLimiter.Check(accountKey)
	if !allowedIP || !allowedAcc {
		setRetryAfterHeader(w, max(retryIP, retryAcc))
		slog.Warn("2fa login rate limited", "username", sanitizeLogValue(accountKey), "remote", sanitizeLogValue(ip))
		return http.StatusTooManyRequests, errors.New("rate_limited")
	}

	recordFailure := func(auditMsg string, errCode string) (int, error) {
		s.loginIPAccountLimiter.Record(ipAccountKey)
		s.loginAccountLimiter.Record(accountKey)
		exhausted, incErr := s.incrementTwoFactorTokenFailure(ctx, tok.TokenHash, tokenPurposeTwoFactorLogin)
		if incErr != nil {
			return http.StatusInternalServerError, incErr
		}
		s.recordAudit(ctx, r, auditEvent{
			UserID:   accountKey,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  accountKey,
			Status:   AuditStatusDenied,
			Message:  auditMsg,
		})
		if exhausted {
			return http.StatusUnauthorized, errors.New("invalid_or_expired_challenge")
		}
		return http.StatusUnauthorized, errors.New(errCode)
	}

	user, err := s.getUser(ctx, accountKey)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusUnauthorized, errors.New("invalid_or_expired_challenge")
		}
		return http.StatusInternalServerError, err
	}
	if user.Disabled {
		_ = s.deleteUserTokens(ctx, user.Username, tokenPurposeTwoFactorLogin)
		s.recordAudit(ctx, r, auditEvent{
			UserID:   user.Username,
			Category: AuditCategoryUser,
			Action:   AuditActionLogin,
			AssetID:  user.Username,
			Status:   AuditStatusDenied,
			Message:  fmt.Sprintf("Two-factor login denied for %q: account disabled", user.Username),
		})
		return http.StatusUnauthorized, errors.New("account_disabled")
	}
	if user.PendingActivation {
		_ = s.deleteUserTokens(ctx, user.Username, tokenPurposeTwoFactorLogin)
		return http.StatusUnauthorized, errors.New("account_not_activated")
	}
	if !user.TwoFactorEnabled || user.TOTPSecret == "" {
		_ = s.deleteUserTokens(ctx, user.Username, tokenPurposeTwoFactorLogin)
		return http.StatusUnauthorized, errors.New("invalid_or_expired_challenge")
	}

	var matchedStep int64
	var matchedRecoveryHash string
	remainingRecoveryCodes := len(user.RecoveryCodeHashes)

	if useRecovery {
		normalized, validFormat := normalizeRecoveryCode(rawCode)
		if !validFormat {
			return recordFailure(
				fmt.Sprintf("Two-factor login failed for %q: invalid recovery code", user.Username),
				"invalid_recovery_code",
			)
		}
		candidateHash := hashRecoveryCode(user.Username, normalized)
		found := false
		for _, storedHash := range user.RecoveryCodeHashes {
			if subtle.ConstantTimeCompare([]byte(candidateHash), []byte(storedHash)) == 1 {
				found = true
			}
		}
		if !found {
			return recordFailure(
				fmt.Sprintf("Two-factor login failed for %q: invalid recovery code", user.Username),
				"invalid_recovery_code",
			)
		}
		matchedRecoveryHash = candidateHash
	} else {
		var valid bool
		matchedStep, valid = verifyTOTPCode(user.TOTPSecret, rawCode, s.currentTime(), user.TOTPLastUsedStep)
		if !valid {
			return recordFailure(
				fmt.Sprintf("Two-factor login failed for %q: invalid authenticator code", user.Username),
				"invalid_two_factor_code",
			)
		}
	}

	if err := s.consumeAuthToken(ctx, rawToken, tokenPurposeTwoFactorLogin); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusUnauthorized, errors.New("invalid_or_expired_challenge")
		}
		return http.StatusInternalServerError, err
	}

	if useRecovery {
		res, err := s.db.Collection("users").UpdateOne(
			ctx,
			bson.M{
				"username":             user.Username,
				"two_factor_enabled":   true,
				"recovery_code_hashes": matchedRecoveryHash,
			},
			bson.M{
				"$pull": bson.M{"recovery_code_hashes": matchedRecoveryHash},
			},
		)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if res.ModifiedCount == 0 {
			return http.StatusUnauthorized, errors.New("invalid_recovery_code")
		}
		remainingRecoveryCodes = max(remainingRecoveryCodes-1, 0)
	} else {
		res, err := s.db.Collection("users").UpdateOne(
			ctx,
			bson.M{
				"username":           user.Username,
				"two_factor_enabled": true,
				"$or": []bson.M{
					{"totp_last_used_step": bson.M{"$exists": false}},
					{"totp_last_used_step": bson.M{"$lt": matchedStep}},
				},
			},
			bson.M{
				"$set": bson.M{"totp_last_used_step": matchedStep},
			},
		)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if res.ModifiedCount == 0 {
			s.recordAudit(ctx, r, auditEvent{
				UserID:   user.Username,
				Category: AuditCategoryUser,
				Action:   AuditActionLogin,
				AssetID:  user.Username,
				Status:   AuditStatusDenied,
				Message:  fmt.Sprintf("Two-factor login failed for %q: replayed authenticator code", user.Username),
			})
			return http.StatusUnauthorized, errors.New("invalid_two_factor_code")
		}
	}

	if prevSess != nil && prevSess.TokenHash != "" {
		if err := s.deleteSessionByHash(ctx, prevSess.TokenHash); err != nil {
			slog.Warn("failed to delete previous session on 2fa login", "err", err)
		}
	}

	if _, err := s.saveSession(w, r, user); err != nil {
		return http.StatusInternalServerError, err
	}

	s.loginIPAccountLimiter.Reset(ipAccountKey)
	s.loginAccountLimiter.Reset(accountKey)

	auditMsg := fmt.Sprintf("User %q logged in with two-factor authentication", user.Username)
	if useRecovery {
		auditMsg = fmt.Sprintf("User %q logged in using a recovery code (%d remaining)", user.Username, remainingRecoveryCodes)
	}
	s.recordAudit(ctx, r, auditEvent{
		UserID:   user.Username,
		Category: AuditCategoryUser,
		Action:   AuditActionLogin,
		AssetID:  user.Username,
		Status:   AuditStatusAllowed,
		Message:  auditMsg,
	})

	return writeJSON(w, user)
}
