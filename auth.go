package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"golang.org/x/crypto/bcrypt"
)

func (s *Server) hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), s.bcryptCost)
	return string(bytes), err
}

func checkPasswordHash(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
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
	settings, err := s.getSettings(ctx, isAdmin)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if !settings.OpenRegistration && !isAdmin {
		return http.StatusBadRequest, errors.New("open_registration_disallowed")
	}

	rawUsername, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_username")
	}
	password, ok := paramString(m, "password")
	if !ok {
		return http.StatusBadRequest, errors.New("short_password")
	}

	username := strings.TrimSpace(rawUsername)
	if len(username) < 4 {
		return http.StatusBadRequest, errors.New("invalid_username")
	}
	if len(password) < 6 {
		return http.StatusBadRequest, errors.New("short_password")
	}

	c := s.db.Collection("users")
	count, err := c.CountDocuments(ctx, bson.M{"username": username})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if count > 0 {
		return http.StatusBadRequest, errors.New("user_already_exists")
	}

	hashedPassword, err := s.hashPassword(password)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	user := User{
		Username:  username,
		Password:  hashedPassword,
		CreatedAt: time.Now(),
		Level:     "user",
		Custom:    []CustomField{},
	}
	if _, err := c.InsertOne(ctx, &user); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return http.StatusBadRequest, errors.New("user_already_exists")
		}
		return http.StatusInternalServerError, err
	}

	if !isAdmin {
		if err := s.saveSession(w, r, &user); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	return writeJSON(w, &user)
}

func (s *Server) loginHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
	username, ok := paramString(m, "username")
	if !ok {
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}
	password, ok := paramString(m, "password")
	if !ok {
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}

	user, err := s.getUser(r.Context(), username)
	if err != nil || !checkPasswordHash(password, user.Password) {
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}
	if user.Disabled {
		return http.StatusUnauthorized, errors.New("account_disabled")
	}

	if err := s.saveSession(w, r, user); err != nil {
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, user)
}

func (s *Server) logoutHandler(w http.ResponseWriter, r *http.Request) {
	sess, err := s.store.Get(r, sessionName)
	if err != nil {
		log.Println("Could not get user session:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	sess.Values = make(map[any]any)
	sess.Options.MaxAge = -1
	if err := sess.Save(r, w); err != nil {
		log.Println("Could not save user session:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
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
