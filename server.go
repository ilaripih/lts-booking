package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	sessionName       = "user"
	defaultBcryptCost = 14
)

type authLevel string

const (
	authNone  authLevel = ""
	authUser  authLevel = "user"
	authAdmin authLevel = "admin"
)

type apiHandlerFunc func(http.ResponseWriter, *http.Request, map[string]any, *sessions.Session) (int, error)

type Server struct {
	db         *mongo.Database
	store      *sessions.CookieStore
	loc        *time.Location
	appDir     string
	bcryptCost int
	bookMu     sync.Mutex
}

func NewServer(db *mongo.Database, sessionSecret []byte, loc *time.Location, appDir string) *Server {
	store := sessions.NewCookieStore(sessionSecret)
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   86400 * 30,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	return &Server{
		db:         db,
		store:      store,
		loc:        loc,
		appDir:     appDir,
		bcryptCost: defaultBcryptCost,
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Authentication & session endpoints
	mux.HandleFunc("POST /api/signup", s.apiHandler(s.signupHandler, authNone, "username", "password"))
	mux.HandleFunc("POST /api/login", s.apiHandler(s.loginHandler, authNone, "username", "password"))
	mux.HandleFunc("POST /api/logout", s.logoutHandler)
	mux.HandleFunc("POST /api/session", s.sessionHandler)

	// User endpoints
	mux.HandleFunc("POST /api/update_user_data", s.apiHandler(s.updateUserHandler, authUser,
		"name", "email", "street_address", "postal_code", "phone_number"))
	mux.HandleFunc("POST /api/update_user_password", s.apiHandler(s.updateUserPasswordHandler, authUser, "new_password"))
	mux.HandleFunc("POST /api/user", s.apiHandler(s.userHandler, authAdmin, "username"))
	mux.HandleFunc("POST /api/users", s.apiHandler(s.usersHandler, authAdmin))
	mux.HandleFunc("POST /api/user_details", s.apiHandler(s.userDetailsHandler, authUser))
	mux.HandleFunc("POST /api/update_user_disabled", s.apiHandler(s.updateUserDisabledHandler, authAdmin, "username", "disabled"))
	mux.HandleFunc("POST /api/delete_user", s.apiHandler(s.deleteUserHandler, authAdmin, "username"))
	mux.HandleFunc("GET /api/users_csv", s.apiHandler(s.usersCsvHandler, authAdmin))

	// Court endpoints
	mux.HandleFunc("POST /api/courts", s.apiHandler(s.courtsHandler, authNone))
	mux.HandleFunc("POST /api/court", s.apiHandler(s.courtHandler, authNone, "_id"))
	mux.HandleFunc("POST /api/save_court", s.apiHandler(s.saveCourtHandler, authAdmin,
		"_id", "name", "booking_text", "max_booking_length", "week_days_open", "week_days_close",
		"saturday_open", "saturday_close", "sunday_open", "sunday_close"))
	mux.HandleFunc("POST /api/delete_court", s.apiHandler(s.deleteCourtHandler, authAdmin, "_id"))

	// Booking endpoints
	mux.HandleFunc("POST /api/booking", s.apiHandler(s.bookingHandler, authUser, "_id"))
	mux.HandleFunc("POST /api/bookings", s.apiHandler(s.bookingsHandler, authNone, "date_begin", "date_end"))
	mux.HandleFunc("POST /api/book_court", s.apiHandler(s.bookHandler, authUser,
		"court_id", "date", "time_begin", "time_end", "recurring"))
	mux.HandleFunc("POST /api/cancel_booking", s.apiHandler(s.cancelBookingHandler, authUser, "_id"))
	mux.HandleFunc("POST /api/set_booking_payment", s.apiHandler(s.setBookingPaymentHandler, authAdmin,
		"_id", "payment_type"))

	// Settings endpoints
	mux.HandleFunc("POST /api/settings", s.apiHandler(s.settingsHandler, authNone))
	mux.HandleFunc("POST /api/update_settings", s.apiHandler(s.updateSettingsHandler, authAdmin))

	// Unknown API paths return 404 rather than falling through to the SPA index.
	mux.Handle("/api/", http.NotFoundHandler())

	// Static assets and SPA fallback
	fs := http.FileServer(http.Dir(s.appDir))
	mux.Handle("GET /app/", http.StripPrefix("/app/", fs))
	mux.HandleFunc("GET /", s.serveIndex)

	return mux
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(s.appDir, "index.html"))
}

func (s *Server) apiHandler(fn apiHandlerFunc, auth authLevel, required ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.store.Get(r, sessionName)
		if err != nil {
			log.Println(r.URL, r.RemoteAddr, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if auth != authNone {
			if sessionUsername(sess) == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if auth == authAdmin && !isAdminSession(sess) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		defer func() {
			if closeErr := r.Body.Close(); closeErr != nil {
				log.Println(r.URL, r.RemoteAddr, "error closing body:", closeErr)
			}
		}()

		m, err := parseRequestParams(r)
		if err != nil {
			log.Println(r.URL, r.RemoteAddr, "request parsing error:", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		for _, param := range required {
			if _, ok := m[param]; !ok {
				log.Println(r.URL, r.RemoteAddr, "missing_parameter:", param)
				http.Error(w, "missing_parameter", http.StatusBadRequest)
				return
			}
		}

		defer func() {
			if rec := recover(); rec != nil {
				log.Println(r.URL, r.RemoteAddr, "recovered panic:", rec)
				http.Error(w, "internal_error", http.StatusInternalServerError)
			}
		}()

		status, err := fn(w, r, m, sess)
		if err != nil {
			log.Println(r.URL, r.RemoteAddr, err)
			http.Error(w, err.Error(), status)
			return
		}
	}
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

func sessionUsername(sess *sessions.Session) string {
	v, _ := sess.Values["username"].(string)
	return v
}

func isAdminSession(sess *sessions.Session) bool {
	v, _ := sess.Values["level"].(string)
	return v == "admin"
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
