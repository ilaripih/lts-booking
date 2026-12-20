package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	sessionName       = "user"
	defaultBcryptCost = 14
	defaultSessionTTL = 30 * 24 * time.Hour
	maxAPIBodyBytes   = 1 << 20 // 1 MiB cap for JSON/form API payloads

	defaultContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
	defaultPermissionsPolicy     = "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
	defaultStrictTransportHeader = "max-age=31536000; includeSubDomains"
)

type authLevel string

const (
	authNone           authLevel = ""
	authPublicCalendar authLevel = "public_calendar"
	authUser           authLevel = "user"
	authAdmin          authLevel = "admin"
	authOwner          authLevel = "owner"
)

type apiHandlerFunc func(http.ResponseWriter, *http.Request, map[string]any, *SessionInfo) (int, error)

type Server struct {
	db                     *mongo.Database
	loc                    *time.Location
	appDir                 string
	bcryptCost             int
	bookMu                 sync.Mutex
	accountMu              sync.Mutex
	mailer                 EmailSender
	stdoutOut              io.Writer
	encryptionKey          []byte
	smtpSenderFactory      func(SMTPConfig) EmailSender
	baseURL                string
	now                    func() time.Time
	sessionTTL             time.Duration
	secureCookies          bool
	activationTTL          time.Duration
	passwordResetTTL       time.Duration
	twoFactorSetupTTL      time.Duration
	twoFactorLoginTTL      time.Duration
	trustedProxies         []netip.Prefix
	emailCooldown          time.Duration
	maxPendingPerEmail     int
	loginIPAccountLimiter  *slidingWindowLimiter
	loginAccountLimiter    *slidingWindowLimiter
	passwordVerifyLimiter  *slidingWindowLimiter
	passwordChangeLimiter  *slidingWindowLimiter
	twoFactorVerifyLimiter *slidingWindowLimiter
	signupIPAttemptLimiter *slidingWindowLimiter
	signupIPCreateLimiter  *slidingWindowLimiter
	forgotEmailLimiter     *slidingWindowLimiter
	bookingMutationLimiter *slidingWindowLimiter
	smtpTestLimiter        *slidingWindowLimiter
}

func NewServer(db *mongo.Database, loc *time.Location, appDir string) *Server {
	s := &Server{
		db:                 db,
		loc:                loc,
		appDir:             appDir,
		bcryptCost:         defaultBcryptCost,
		stdoutOut:          os.Stdout,
		now:                time.Now,
		sessionTTL:         defaultSessionTTL,
		activationTTL:      defaultActivationTokenTTL,
		passwordResetTTL:   defaultPasswordResetTokenTTL,
		twoFactorSetupTTL:  defaultTwoFactorSetupTTL,
		twoFactorLoginTTL:  defaultTwoFactorLoginTTL,
		emailCooldown:      defaultEmailCooldown,
		maxPendingPerEmail: defaultMaxPendingPerEmail,
	}
	clock := s.currentTime
	s.loginIPAccountLimiter = newSlidingWindowLimiter(loginIPAccountMaxFailures, loginFailureWindow, clock)
	s.loginAccountLimiter = newSlidingWindowLimiter(loginAccountMaxFailures, loginFailureWindow, clock)
	s.passwordVerifyLimiter = newSlidingWindowLimiter(passwordVerifyMaxFailures, passwordVerifyWindow, clock)
	s.passwordChangeLimiter = newSlidingWindowLimiter(passwordChangeMaxAttempts, passwordChangeWindow, clock)
	s.twoFactorVerifyLimiter = newSlidingWindowLimiter(twoFactorVerifyMaxFailures, twoFactorVerifyWindow, clock)
	s.signupIPAttemptLimiter = newSlidingWindowLimiter(signupIPAttemptLimit, signupIPAttemptWindow, clock)
	s.signupIPCreateLimiter = newSlidingWindowLimiter(signupIPCreateLimit, signupIPCreateWindow, clock)
	s.forgotEmailLimiter = newSlidingWindowLimiter(forgotPasswordEmailLimit, forgotPasswordEmailWindow, clock)
	s.bookingMutationLimiter = newSlidingWindowLimiter(bookingMutationLimit, bookingMutationWindow, clock)
	s.smtpTestLimiter = newSlidingWindowLimiter(smtpTestLimit, smtpTestWindow, clock)
	return s
}

func (s *Server) Routes() http.Handler {
	apiMux := http.NewServeMux()

	// Authentication & session endpoints
	apiMux.HandleFunc("POST /api/signup", s.apiHandler(s.signupHandler, authNone, "username", "email"))
	apiMux.HandleFunc("POST /api/verify_token", s.apiHandler(s.verifyTokenHandler, authNone, "token", "purpose"))
	apiMux.HandleFunc("POST /api/activate", s.apiHandler(s.activateAccountHandler, authNone, "token", "password"))
	apiMux.HandleFunc("POST /api/forgot_password", s.apiHandler(s.forgotPasswordHandler, authNone, "email"))
	apiMux.HandleFunc("POST /api/reset_password", s.apiHandler(s.resetPasswordHandler, authNone, "token", "password"))
	apiMux.HandleFunc("POST /api/resend_activation", s.apiHandler(s.resendActivationHandler, authAdmin, "username"))
	apiMux.HandleFunc("POST /api/login", s.apiHandler(s.loginHandler, authNone, "username", "password"))
	apiMux.HandleFunc("POST /api/login/2fa", s.apiHandler(s.loginTwoFactorHandler, authNone, "challenge_token", "code"))
	apiMux.HandleFunc("POST /api/logout", s.logoutHandler)
	apiMux.HandleFunc("POST /api/session", s.sessionHandler)

	// Two-factor authentication endpoints
	apiMux.HandleFunc("POST /api/2fa/status", s.apiHandler(s.twoFactorStatusHandler, authUser))
	apiMux.HandleFunc("POST /api/2fa/setup/begin", s.apiHandler(s.twoFactorSetupBeginHandler, authUser, "current_password"))
	apiMux.HandleFunc("POST /api/2fa/setup/confirm", s.apiHandler(s.twoFactorSetupConfirmHandler, authUser, "setup_token", "code"))
	apiMux.HandleFunc("POST /api/2fa/disable", s.apiHandler(s.twoFactorDisableHandler, authUser, "current_password"))
	apiMux.HandleFunc("POST /api/2fa/recovery_codes/regenerate", s.apiHandler(s.twoFactorRegenerateRecoveryCodesHandler, authUser, "current_password"))
	apiMux.HandleFunc("POST /api/2fa/admin_reset", s.apiHandler(s.twoFactorAdminResetHandler, authAdmin, "username", "current_password"))

	// User endpoints
	apiMux.HandleFunc("POST /api/update_user_data", s.apiHandler(s.updateUserHandler, authUser,
		"name", "email", "street_address", "postal_code", "phone_number"))
	apiMux.HandleFunc("POST /api/update_user_password", s.apiHandler(s.updateUserPasswordHandler, authUser, "new_password"))
	apiMux.HandleFunc("POST /api/close_account", s.apiHandler(s.closeAccountHandler, authUser, "current_password"))
	apiMux.HandleFunc("POST /api/user", s.apiHandler(s.userHandler, authAdmin, "username"))
	apiMux.HandleFunc("POST /api/users", s.apiHandler(s.usersHandler, authAdmin))
	apiMux.HandleFunc("GET /api/users", s.apiHandler(s.usersPageHandler, authAdmin))
	apiMux.HandleFunc("POST /api/user_details", s.apiHandler(s.userDetailsHandler, authUser))
	apiMux.HandleFunc("POST /api/update_user_disabled", s.apiHandler(s.updateUserDisabledHandler, authAdmin, "username", "disabled"))
	apiMux.HandleFunc("POST /api/update_user_level", s.apiHandler(s.updateUserLevelHandler, authOwner, "username", "level"))
	apiMux.HandleFunc("POST /api/delete_user", s.apiHandler(s.deleteUserHandler, authAdmin, "username"))
	apiMux.HandleFunc("GET /api/users_csv", s.apiHandler(s.usersCsvHandler, authAdmin))

	// Court endpoints
	apiMux.HandleFunc("POST /api/courts", s.apiHandler(s.courtsHandler, authPublicCalendar))
	apiMux.HandleFunc("POST /api/court", s.apiHandler(s.courtHandler, authPublicCalendar, "_id"))
	apiMux.HandleFunc("POST /api/save_court", s.apiHandler(s.saveCourtHandler, authAdmin,
		"_id", "name", "booking_text", "max_booking_length", "week_days_open", "week_days_close",
		"saturday_open", "saturday_close", "sunday_open", "sunday_close"))
	apiMux.HandleFunc("POST /api/delete_court", s.apiHandler(s.deleteCourtHandler, authAdmin, "_id"))
	apiMux.HandleFunc("POST /api/court_closures", s.apiHandler(s.courtClosuresHandler, authPublicCalendar))
	apiMux.HandleFunc("POST /api/court_closure_conflicts", s.apiHandler(s.courtClosureConflictsHandler, authAdmin,
		"court_ids", "start_date"))
	apiMux.HandleFunc("POST /api/save_court_closure", s.apiHandler(s.saveCourtClosureHandler, authAdmin,
		"court_ids", "start_date"))
	apiMux.HandleFunc("POST /api/delete_court_closure", s.apiHandler(s.deleteCourtClosureHandler, authAdmin, "_id"))

	// Booking endpoints
	apiMux.HandleFunc("POST /api/booking", s.apiHandler(s.bookingHandler, authUser, "_id"))
	apiMux.HandleFunc("POST /api/bookings", s.apiHandler(s.bookingsHandler, authPublicCalendar, "date_begin", "date_end"))
	apiMux.HandleFunc("GET /api/bookings", s.apiHandler(s.bookingsPageHandler, authPublicCalendar))
	apiMux.HandleFunc("POST /api/book_court", s.apiHandler(s.bookHandler, authUser,
		"court_id", "date", "time_begin", "time_end", "recurring"))
	apiMux.HandleFunc("POST /api/cancel_booking", s.apiHandler(s.cancelBookingHandler, authUser, "_id"))
	apiMux.HandleFunc("POST /api/set_booking_payment", s.apiHandler(s.setBookingPaymentHandler, authAdmin,
		"_id", "payment_type"))

	// Statistics endpoints
	apiMux.HandleFunc("POST /api/statistics", s.apiHandler(s.statisticsHandler, authAdmin, "date_begin", "date_end"))

	// Settings & customization endpoints
	apiMux.HandleFunc("POST /api/settings", s.apiHandler(s.settingsHandler, authNone))
	apiMux.HandleFunc("POST /api/update_settings", s.apiHandler(s.updateSettingsHandler, authAdmin))
	apiMux.HandleFunc("GET /api/smtp_settings", s.apiHandler(s.smtpSettingsHandler, authOwner))
	apiMux.HandleFunc("POST /api/update_smtp_settings", s.apiHandler(s.updateSMTPSettingsHandler, authOwner))
	apiMux.HandleFunc("POST /api/test_smtp_settings", s.apiHandler(s.testSMTPSettingsHandler, authOwner))
	apiMux.HandleFunc("GET /api/logo", s.getLogoHandler)
	apiMux.HandleFunc("POST /api/upload_logo", s.uploadLogoHandler)
	apiMux.HandleFunc("POST /api/delete_logo", s.apiHandler(s.deleteLogoHandler, authAdmin))

	// Audit log endpoints
	apiMux.HandleFunc("GET /api/audit_logs", s.apiHandler(s.auditLogsPageHandler, authAdmin))
	apiMux.HandleFunc("GET /api/audit_logs_csv", s.apiHandler(s.auditLogsCsvHandler, authAdmin))

	staticMux := http.NewServeMux()
	fs := http.FileServer(http.Dir(s.appDir))
	staticMux.Handle("GET /app/", staticCacheMiddleware(http.StripPrefix("/app/", fs)))

	spaMux := http.NewServeMux()
	spaMux.HandleFunc("GET /favicon.ico", s.faviconHandler)
	spaMux.HandleFunc("GET /robots.txt", s.robotsTxtHandler)
	spaMux.HandleFunc("GET /", s.serveIndex)

	mux := http.NewServeMux()
	mux.Handle("/api/", apiMux)
	mux.Handle("/app/", staticMux)
	mux.Handle("/", spaMux)

	return s.securityHeadersMiddleware(gzipMiddleware(mux))
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		csp := defaultContentSecurityPolicy
		if s.shouldSetSecureCookie(r) {
			csp += "; upgrade-insecure-requests"
		}
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", defaultPermissionsPolicy)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", defaultStrictTransportHeader)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) robotsTxtHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", staticDefaultCacheControl)
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, robotsTxtBody); err != nil {
		slog.Warn("failed to write robots.txt response", "err", err)
	}
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", indexHTMLCacheControl)
	http.ServeFile(w, r, filepath.Join(s.appDir, "index.html"))
}

func (s *Server) apiHandler(fn apiHandlerFunc, auth authLevel, required ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.loadSession(w, r)
		if auth == authPublicCalendar {
			if sessionUsername(sess) == "" {
				publicCalendar, err := s.isPublicCalendar(r.Context())
				if err != nil {
					slog.Error("failed to check public_calendar setting", "path", sanitizeLogValue(r.URL.Path), "err", err)
					http.Error(w, "internal_error", http.StatusInternalServerError)
					return
				}
				if !publicCalendar {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
		} else if auth != authNone {
			username := sessionUsername(sess)
			if username == "" {
				if cat, act, ok := auditMetaForPath(r.URL.Path); ok {
					s.recordAudit(r.Context(), r, auditEvent{
						Category: cat,
						Action:   act,
						AssetID:  r.URL.Path,
						Status:   AuditStatusDenied,
						Message:  "Unauthenticated access attempt to " + r.URL.Path,
					})
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if (auth == authAdmin && !isAdminSession(sess)) || (auth == authOwner && !isOwnerSession(sess)) {
				if cat, act, ok := auditMetaForPath(r.URL.Path); ok {
					s.recordAudit(r.Context(), r, auditEvent{
						UserID:   username,
						Category: cat,
						Action:   act,
						AssetID:  r.URL.Path,
						Status:   AuditStatusDenied,
						Message:  "Unauthorized access attempt to " + r.URL.Path,
					})
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxAPIBodyBytes)
		defer func() {
			if closeErr := r.Body.Close(); closeErr != nil {
				slog.Error("error closing request body", "path", sanitizeLogValue(r.URL.Path), "err", closeErr)
			}
		}()

		m, err := parseRequestParams(r)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				slog.Warn("request body too large", "path", sanitizeLogValue(r.URL.Path), "remote", r.RemoteAddr)
				http.Error(w, "request_too_large", http.StatusRequestEntityTooLarge)
				return
			}
			slog.Warn("request parsing error", "path", sanitizeLogValue(r.URL.Path), "remote", r.RemoteAddr, "err", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		for _, param := range required {
			if _, ok := m[param]; !ok {
				slog.Warn("missing required parameter", "path", sanitizeLogValue(r.URL.Path), "remote", r.RemoteAddr, "param", param)
				http.Error(w, "missing_parameter", http.StatusBadRequest)
				return
			}
		}

		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("recovered panic in API handler", "path", sanitizeLogValue(r.URL.Path), "remote", r.RemoteAddr, "panic", rec)
				http.Error(w, "internal_error", http.StatusInternalServerError)
			}
		}()

		status, err := fn(w, r, m, sess)
		if err != nil {
			slog.Warn("API handler error", "path", sanitizeLogValue(r.URL.Path), "remote", r.RemoteAddr, "status", status, "err", err)
			var fe *fieldError
			if errors.As(err, &fe) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				if encErr := json.NewEncoder(w).Encode(fe); encErr != nil {
					slog.Error("failed to encode field error response", "path", sanitizeLogValue(r.URL.Path), "err", encErr)
				}
				return
			}
			http.Error(w, err.Error(), status)
			return
		}
	}
}

type fieldError struct {
	Code   string   `json:"error"`
	Fields []string `json:"fields"`
}

func (e *fieldError) Error() string {
	return e.Code
}

func sanitizeLogValue(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\n", "")
}

func parseRequestParams(r *http.Request) (map[string]any, error) {
	var m map[string]any
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err == nil && mediaType == "application/json" {
			if err := json.NewDecoder(r.Body).Decode(&m); err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
		}
	}
	if m == nil {
		m = make(map[string]any)
	}

	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	for key, values := range r.Form {
		if len(values) > 0 {
			m[key] = values[0]
		}
	}

	return m, nil
}

func writeJSON(w http.ResponseWriter, v any) (int, error) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return http.StatusInternalServerError, err
	}
	return http.StatusOK, nil
}

func sessionUsername(sess *SessionInfo) string {
	if sess == nil || sess.User == nil {
		return ""
	}
	return sess.User.Username
}

func isAdminLevel(level string) bool {
	return level == string(authAdmin) || level == string(authOwner)
}

func isOwnerLevel(level string) bool {
	return level == string(authOwner)
}

func isAdminSession(sess *SessionInfo) bool {
	return sess != nil && sess.User != nil && isAdminLevel(sess.User.Level)
}

func isOwnerSession(sess *SessionInfo) bool {
	return sess != nil && sess.User != nil && isOwnerLevel(sess.User.Level)
}

func paramString(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func paramInt(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case string:
		parsed, err := strconv.Atoi(n)
		if err != nil {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

func paramBool(m map[string]any, key string) (bool, bool) {
	v, ok := m[key]
	if !ok {
		return false, false
	}
	switch b := v.(type) {
	case bool:
		return b, true
	case string:
		parsed, err := strconv.ParseBool(b)
		if err != nil {
			return false, false
		}
		return parsed, true
	default:
		return false, false
	}
}
