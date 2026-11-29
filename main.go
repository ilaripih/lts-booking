package main

import (
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/bcrypt"
)

type CustomField struct {
	Name  string `json:"name" bson:"name"`
	Value string `json:"value" bson:"value"`
}

type User struct {
	Username      string        `json:"username" bson:"username"`
	Name          string        `json:"name" bson:"name"`
	Email         string        `json:"email" bson:"email"`
	StreetAddress string        `json:"street_address" bson:"street_address"`
	PostalCode    string        `json:"postal_code" bson:"postal_code"`
	PhoneNumber   string        `json:"phone_number" bson:"phone_number"`
	LtsMember     bool          `json:"lts_member" bson:"lts_member"`
	Level         string        `json:"level" bson:"level"`
	Password      string        `bson:"password" json:"-"`
	CreatedAt     time.Time     `bson:"created_at" json:"created_at"`
	Disabled      bool          `bson:"disabled" json:"disabled"`
	Custom        []CustomField `json:"custom" bson:"custom"`
}

type Court struct {
	Id                 bson.ObjectID   `json:"_id" bson:"_id"`
	Name               string          `json:"name" bson:"name"`
	BookingText        string          `json:"booking_text" bson:"booking_text"`
	MaxBookingLength   int             `json:"max_booking_length" bson:"max_booking_length"`
	MaxBookings        int             `json:"max_bookings" bson:"max_bookings"`
	CancellationPeriod int             `json:"cancellation_period" bson:"cancellation_period"`
	WeekDaysOpen       int             `json:"week_days_open" bson:"week_days_open"`
	WeekDaysClose      int             `json:"week_days_close" bson:"week_days_close"`
	SaturdayOpen       int             `json:"saturday_open" bson:"saturday_open"`
	SaturdayClose      int             `json:"saturday_close" bson:"saturday_close"`
	SundayOpen         int             `json:"sunday_open" bson:"sunday_open"`
	SundayClose        int             `json:"sunday_close" bson:"sunday_close"`
	CreatedAt          time.Time       `bson:"created_at" json:"-"`
	Group              string          `json:"group" bson:"group"`
	Targets            []bson.ObjectID `json:"targets" bson:"targets"`
	HourPrecision      bool            `json:"hour_precision" bson:"hour_precision"`
}

type Cancellation struct {
	Begin time.Time `json:"begin" bson:"begin"`
	End   time.Time `json:"end" bson:"end"`
}

type Booking struct {
	Id            bson.ObjectID  `json:"_id" bson:"_id"`
	UserName      string         `json:"username" bson:"username"`
	Title         string         `json:"title" bson:"title"`
	CourtId       bson.ObjectID  `json:"court_id" bson:"court_id"`
	Begin         time.Time      `json:"begin" bson:"begin"`
	End           time.Time      `json:"end" bson:"end"`
	CreatedAt     time.Time      `bson:"created_at" json:"-"`
	PaidAt        *time.Time     `bson:"paid_at" json:"paid_at"`
	ExpiresAt     *time.Time     `bson:"expires_at" json:"expires_at"`
	PaymentType   string         `bson:"payment_type" json:"payment_type"`
	WeekDay       int            `bson:"weekday" json:"weekday"`
	Parent        *bson.ObjectID `json:"parent" bson:"parent,omitempty"`
	Cancellations []Cancellation `json:"cancellations" bson:"cancellations"`
	ExtraInfo     string         `json:"extra_info" bson:"extra_info"`
}

type UserDetailDependency struct {
	Name  string `json:"name" bson:"name"`
	Value string `json:"value" bson:"value"`
}

type CustomUserDetail struct {
	Name       string                `json:"name" bson:"name"`
	Type       int                   `json:"type" bson:"type"`
	Options    []string              `json:"options" bson:"options"`
	Dependency *UserDetailDependency `json:"dependency" bson:"dependency"`
	Unique     bool                  `json:"unique" bson:"unique"`
	Restricted bool                  `json:"restricted" bson:"restricted"`
}

type Settings struct {
	Id               bson.ObjectID      `json:"_id" bson:"_id"`
	OpenRegistration bool               `json:"open_registration" bson:"open_registration"`
	UserDetails      []CustomUserDetail `json:"user_details" bson:"user_details"`
	Groups           []string           `json:"groups" bson:"groups"`
	HelpText         string             `json:"help_text" bson:"help_text"`
}

var mongoDB *mongo.Database
var appDir = "./app"
var store = sessions.NewCookieStore([]byte("lts-cookie-store"))
var loc *time.Location

func hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), 14)
	return string(bytes), err
}

func checkPasswordHash(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

func getUser(ctx context.Context, username string) (*User, error) {
	c := mongoDB.Collection("users")

	var user User
	err := c.FindOne(ctx, bson.M{"username": username}).Decode(&user)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func saveSession(w http.ResponseWriter, r *http.Request, user *User) error {
	sess, err := store.Get(r, "user")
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

func myHandler(fn func(http.ResponseWriter, *http.Request, map[string]any, *sessions.Session) (int, error), auth string, required ...string) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := store.Get(r, "user")
		if err != nil {
			log.Println(r.URL, r.RemoteAddr, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if auth != "" {
			if _, ok := sess.Values["username"]; !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			if auth == "admin" && sess.Values["level"] != "admin" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		defer r.Body.Close()

		var m map[string]any
		if r.Header.Get("Content-Type") == "application/json" {
			decoder := json.NewDecoder(r.Body)
			if err := decoder.Decode(&m); err != nil {
				log.Println(r.URL, r.RemoteAddr, "JSON decoding error:", err)
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		if m == nil {
			m = make(map[string]any)
		}

		if err := r.ParseForm(); err != nil {
			log.Println(r.URL, r.RemoteAddr, "Could not parse form:", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, param := range required {
			if _, ok := m[param]; !ok {
				formVal := r.FormValue(param)
				if formVal == "" {
					log.Println(r.URL, r.RemoteAddr, "missing_parameter:", param)
					http.Error(w, "missing_parameter", http.StatusBadRequest)
					return
				}
			}
		}
		for key, values := range r.Form {
			if len(values) > 0 {
				m[key] = values[0]
			}
		}

		defer func() {
			if err, ok := recover().(error); ok {
				log.Println(r.URL, r.RemoteAddr, "Recovered panic:", err)
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}()
		status, err := fn(w, r, m, sess)
		if err != nil {
			log.Println(r.URL, r.RemoteAddr, err)
			http.Error(w, err.Error(), status)
			return
		}
	})
}

func getSettings(ctx context.Context, isAdmin bool) (*Settings, error) {
	c := mongoDB.Collection("settings")

	var settings Settings
	if err := c.FindOne(ctx, bson.M{}).Decode(&settings); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			settings.OpenRegistration = true
		} else {
			return nil, err
		}
	}

	// Don't return restricted fields to non-admins
	if !isAdmin {
		var filtered []CustomUserDetail
		for _, s := range settings.UserDetails {
			if !s.Restricted {
				filtered = append(filtered, s)
			}
		}
		settings.UserDetails = filtered
	}

	return &settings, nil
}

func signupHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	isAdmin := (sess.Values["level"] == "admin")
	settings, err := getSettings(ctx, isAdmin)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if !settings.OpenRegistration && !isAdmin {
		return http.StatusBadRequest, errors.New("open_registration_disallowed")
	}

	username := strings.TrimSpace(m["username"].(string))
	password := m["password"].(string)

	if len(username) < 4 {
		return http.StatusBadRequest, errors.New("invalid_username")
	}
	if len(password) < 6 {
		return http.StatusBadRequest, errors.New("short_password")
	}

	c := mongoDB.Collection("users")
	count, err := c.CountDocuments(ctx, bson.M{"username": username})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if count > 0 {
		return http.StatusBadRequest, errors.New("user_already_exists")
	}

	hashedPassword, err := hashPassword(password)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	now := time.Now()
	var user User
	user.Username = username
	user.Password = hashedPassword
	user.CreatedAt = now
	user.Level = "user"
	_, err = c.InsertOne(ctx, &user)
	if err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return http.StatusBadRequest, errors.New("user_already_exists")
		}
		return http.StatusInternalServerError, err
	}

	if !isAdmin {
		if err := saveSession(w, r, &user); err != nil {
			return http.StatusInternalServerError, err
		}
	}
	w.Header().Set("Content-Type", "application/json")

	encoder := json.NewEncoder(w)
	err = encoder.Encode(&user)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func loginHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	username := m["username"].(string)
	password := m["password"].(string)

	user, err := getUser(r.Context(), username)
	if err != nil || !checkPasswordHash(password, user.Password) {
		return http.StatusUnauthorized, errors.New("invalid_credentials")
	}
	if user.Disabled {
		return http.StatusUnauthorized, errors.New("account_disabled")
	}

	if err := saveSession(w, r, user); err != nil {
		return http.StatusInternalServerError, err
	}
	w.Header().Set("Content-Type", "application/json")

	encoder := json.NewEncoder(w)
	err = encoder.Encode(user)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	sess, err := store.Get(r, "user")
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

func sessionHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "user")
	if err != nil {
		log.Println("Could not get user session:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)

	m := make(map[string]any)
	if _, ok := session.Values["username"]; ok {
		for key, value := range session.Values {
			m[key.(string)] = value
		}
	}

	err = encoder.Encode(m)
	if err != nil {
		log.Println("Could not encode JSON:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func checkUniqueField(ctx context.Context, username, key, value string) error {
	settings, err := getSettings(ctx, true)
	if err != nil || len(settings.UserDetails) == 0 {
		return nil
	}
	isUnique := false
	for _, field := range settings.UserDetails {
		if field.Name == key {
			isUnique = field.Unique
			break
		}
	}
	if !isUnique {
		return nil
	}

	c := mongoDB.Collection("users")
	var user User
	if err := c.FindOne(ctx, bson.M{
		"username": bson.M{"$ne": username},
		"custom": bson.M{
			"$elemMatch": bson.M{
				"name":  key,
				"value": value,
			},
		},
	}).Decode(&user); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil
		}
		return err
	}
	return errors.New("value_not_unique")
}

func getRestrictedFields(ctx context.Context) (map[string]bool, error) {
	settings, err := getSettings(ctx, true)
	if err != nil {
		return nil, err
	}
	if len(settings.UserDetails) == 0 {
		return nil, nil
	}

	ret := make(map[string]bool)
	for _, field := range settings.UserDetails {
		ret[field.Name] = field.Restricted
	}

	return ret, nil
}

func addRestrictedFields(ctx context.Context, arr []any, restricted map[string]bool, c *mongo.Collection, username string) ([]any, error) {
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

func updateUserHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	name := m["name"].(string)
	email := m["email"].(string)
	streetAddress := m["street_address"].(string)
	postalCode := m["postal_code"].(string)
	phoneNumber := m["phone_number"].(string)

	restrictedFields, err := getRestrictedFields(ctx)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	isAdmin := (sess.Values["level"] == "admin")

	myUsername := sess.Values["username"].(string)
	reqUsername, ok := m["username"].(string)
	if !ok {
		reqUsername = myUsername
	}
	if reqUsername != myUsername && !isAdmin {
		return http.StatusForbidden, errors.New("unauthorized")
	}

	c := mongoDB.Collection("users")

	updateObj := bson.M{
		"name":           name,
		"email":          email,
		"street_address": streetAddress,
		"postal_code":    postalCode,
		"phone_number":   phoneNumber,
	}
	if val, ok := m["custom"]; ok {
		customArr := val.([]any)
		for _, v := range customArr {
			obj := v.(map[string]any)
			objName := obj["name"].(string)
			objVal := obj["value"].(string)
			if !isAdmin && restrictedFields[objName] {
				return http.StatusForbidden, fmt.Errorf("Only admin can set %q", objName)
			}
			if objVal != "" {
				if err := checkUniqueField(ctx, reqUsername, objName, objVal); err != nil {
					return http.StatusBadRequest, err
				}
			}
		}
		if !isAdmin {
			customArr, err = addRestrictedFields(ctx, customArr, restrictedFields, c, reqUsername)
			if err != nil {
				return http.StatusInternalServerError, err
			}
		}
		updateObj["custom"] = customArr
	}

	res, err := c.UpdateOne(ctx, bson.M{"username": reqUsername}, bson.M{"$set": updateObj})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	if reqUsername == myUsername {
		sess.Values["name"] = name
		sess.Values["email"] = email
		sess.Values["street_address"] = streetAddress
		sess.Values["postal_code"] = postalCode
		sess.Values["phone_number"] = phoneNumber
		if err := sess.Save(r, w); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	return http.StatusOK, nil
}

func updateUserPasswordHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	newPassword := m["new_password"].(string)

	if len(newPassword) < 6 {
		return http.StatusBadRequest, errors.New("short_password")
	}

	c := mongoDB.Collection("users")

	checkCurrentPassword := true
	isAdmin := (sess.Values["level"] == "admin")
	username := sess.Values["username"].(string)
	if isAdmin {
		if val, ok := m["username"]; ok {
			username = val.(string)
			checkCurrentPassword = false
		}
	}

	if checkCurrentPassword {
		currentPassword := m["current_password"].(string)
		var user User
		if err := c.FindOne(ctx, bson.M{"username": username}).Decode(&user); err != nil {
			return http.StatusInternalServerError, err
		}
		if !checkPasswordHash(currentPassword, user.Password) {
			return http.StatusUnauthorized, errors.New("invalid_current_password")
		}
	}

	hashedPassword, err := hashPassword(newPassword)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	res, err := c.UpdateOne(ctx, bson.M{"username": username}, bson.M{
		"$set": bson.M{"password": hashedPassword},
	})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	return http.StatusOK, nil
}

func courtsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	c := mongoDB.Collection("courts")

	opts := options.Find().SetSort(bson.D{{Key: "group", Value: 1}, {Key: "name", Value: 1}})
	cur, err := c.Find(ctx, bson.M{}, opts)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer cur.Close(ctx)

	var courts []Court
	if err := cur.All(ctx, &courts); err != nil {
		return http.StatusInternalServerError, err
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(courts); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func courtHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	idStr := m["_id"].(string)
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	c := mongoDB.Collection("courts")

	var court Court
	if err := c.FindOne(r.Context(), bson.M{"_id": id}).Decode(&court); err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(&court); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func saveCourtHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	c := mongoDB.Collection("courts")

	idStr := m["_id"].(string)
	var id bson.ObjectID
	data := bson.M{
		"name":                m["name"].(string),
		"booking_text":        m["booking_text"].(string),
		"max_booking_length":  int(m["max_booking_length"].(float64)),
		"max_bookings":        int(m["max_bookings"].(float64)),
		"cancellation_period": int(m["cancellation_period"].(float64)),
		"week_days_open":      int(m["week_days_open"].(float64)),
		"week_days_close":     int(m["week_days_close"].(float64)),
		"saturday_open":       int(m["saturday_open"].(float64)),
		"saturday_close":      int(m["saturday_close"].(float64)),
		"sunday_open":         int(m["sunday_open"].(float64)),
		"sunday_close":        int(m["sunday_close"].(float64)),
		"group":               m["group"].(string),
		"hour_precision":      m["hour_precision"].(bool),
	}

	if val, ok := m["targets"]; ok {
		targets := val.([]any)
		newTargets := make([]bson.ObjectID, len(targets))
		for i, target := range targets {
			targetStr := target.(string)
			targetID, err := bson.ObjectIDFromHex(targetStr)
			if err != nil {
				return http.StatusNotFound, errors.New("not_found")
			}
			newTargets[i] = targetID
		}
		data["targets"] = newTargets
	}

	if idStr == "new" {
		id = bson.NewObjectID()
		data["_id"] = id
		now := time.Now()
		data["created_at"] = now
		if _, err := c.InsertOne(ctx, data); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return http.StatusBadRequest, errors.New("already_exists")
			}
			return http.StatusInternalServerError, err
		}
	} else {
		var err error
		id, err = bson.ObjectIDFromHex(idStr)
		if err != nil {
			return http.StatusNotFound, errors.New("not_found")
		}

		res, err := c.UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": data})
		if err != nil {
			if mongo.IsDuplicateKeyError(err) {
				return http.StatusBadRequest, errors.New("already_exists")
			}
			return http.StatusInternalServerError, err
		}
		if res.MatchedCount == 0 {
			return http.StatusNotFound, errors.New("not_found")
		}
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(bson.M{"_id": id}); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func deleteCourtHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	idStr := m["_id"].(string)
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	c := mongoDB.Collection("courts")
	res, err := c.DeleteOne(r.Context(), bson.M{"_id": id})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.DeletedCount == 0 {
		return http.StatusBadRequest, errors.New("not_found")
	}

	return http.StatusOK, nil
}

func bookingHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	idStr := m["_id"].(string)
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	find := bson.M{
		"_id": id,
	}
	if sess.Values["level"] != "admin" {
		find["username"] = sess.Values["username"]
	}

	c := mongoDB.Collection("bookings")

	var booking bson.M
	if err := c.FindOne(r.Context(), find).Decode(&booking); err != nil {
		return http.StatusNotFound, err
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(booking); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func bookingsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	beginStr := m["date_begin"].(string)
	endStr := m["date_end"].(string)
	const shortForm = "2006-01-02 15:04:05"
	begin, err := time.ParseInLocation(shortForm, beginStr+" 00:00:00", loc)
	if err != nil {
		return http.StatusBadRequest, err
	}
	end, err := time.ParseInLocation(shortForm, endStr+" 23:59:59", loc)
	if err != nil {
		return http.StatusBadRequest, err
	}
	recurring := false
	if val, ok := m["recurring"]; ok {
		recurring = val.(bool)
	}

	c := mongoDB.Collection("bookings")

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
		find["begin"] = bson.M{"$gte": begin}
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

	if val, ok := m["booking_type"]; ok {
		bookingType := val.(string)
		switch bookingType {
		case "one-off":
			find["weekday"] = bson.M{"$in": []any{
				nil, false, -1,
			}}
		case "weekly":
			find["weekday"] = bson.M{"$gte": 0}
		default:
			return http.StatusBadRequest, errors.New("invalid booking_type")
		}
	}

	fields := bson.M{
		"_id":        1,
		"court_id":   1,
		"begin":      1,
		"end":        1,
		"title":      1,
		"weekday":    1,
		"parent":     1,
		"expires_at": 1,
		"username":   1,
	}
	if val, ok := m["court_id"]; ok {
		idStr := val.(string)
		courtID, err := bson.ObjectIDFromHex(idStr)
		if err != nil {
			return http.StatusNotFound, errors.New("not_found")
		}
		find["court_id"] = courtID
	}
	isAdmin := (sess.Values["level"] == "admin")
	if isAdmin {
		fields["created_at"] = 1
		fields["paid_at"] = 1
		fields["payment_type"] = 1
		if val, ok := m["username"]; ok {
			idStr := val.(string)
			find["username"] = idStr
		}
	} else if _, ok := m["username"]; ok {
		return http.StatusUnauthorized, errors.New("unauthorized")
	}

	myUsername := sess.Values["username"]
	if val, ok := m["my_bookings"]; ok {
		filterMyBookings := val.(bool)
		if filterMyBookings {
			find["username"] = myUsername
		}
	}

	sortOrder := 1
	if val, ok := m["sort_desc"]; ok {
		sortDesc := val.(bool)
		if sortDesc {
			sortOrder = -1
		}
	}

	opts := options.Find().
		SetSort(bson.D{{Key: "begin", Value: sortOrder}}).
		SetProjection(fields)
	cur, err := c.Find(ctx, find, opts)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer cur.Close(ctx)

	var bookings []bson.M
	if err := cur.All(ctx, &bookings); err != nil {
		return http.StatusInternalServerError, err
	}

	if !isAdmin {
		for i := range bookings {
			if bookings[i]["username"] != myUsername {
				delete(bookings[i], "username")
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(bookings); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func generateTimestamp(date string, t int) (time.Time, error) {
	hours := t / 60
	minutes := t - (hours * 60)

	zeroPad := func(i int) string {
		s := strconv.Itoa(i)
		if len(s) > 1 {
			return s
		}
		return "0" + s
	}
	tsStr := date + " " + zeroPad(hours) + ":" + zeroPad(minutes) + ":00"

	const shortForm = "2006-01-02 15:04:05"
	ts, err := time.ParseInLocation(shortForm, tsStr, loc)
	if err != nil {
		return time.Time{}, err
	}
	return ts, nil
}

func hasFullUserDetails(ctx context.Context, sess *sessions.Session) bool {
	required := []string{
		"username",
		"name",
		"email",
		"street_address",
		"postal_code",
		"phone_number",
	}
	for _, field := range required {
		val, ok := sess.Values[field]
		if !ok || val == "" {
			return false
		}
	}

	settings, err := getSettings(ctx, false)
	if err != nil || len(settings.UserDetails) == 0 {
		return true
	}

	c := mongoDB.Collection("users")
	var user User
	if err := c.FindOne(ctx, bson.M{"username": sess.Values["username"]}).Decode(&user); err != nil {
		return false
	}

	for _, detail := range settings.UserDetails {
		userVal := ""
		for _, val := range user.Custom {
			if val.Name == detail.Name {
				userVal = val.Value
				break
			}
		}

		if detail.Dependency == nil || len(detail.Dependency.Name) == 0 {
			if userVal == "" {
				return false
			}
		} else {
			dependencyVal := ""
			for _, val := range user.Custom {
				if val.Name == detail.Dependency.Name {
					dependencyVal = val.Value
					break
				}
			}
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

func isCourtBooked(ctx context.Context, id bson.ObjectID, begin, end time.Time, c *mongo.Collection) (bool, error) {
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
	defer cur.Close(ctx)

	var bookings []Booking
	if err := cur.All(ctx, &bookings); err != nil {
		return false, err
	}

	tBegin := begin.Hour()*60 + begin.Minute()
	tEnd := end.Hour()*60 + end.Minute()
	for _, b := range bookings {
		bBeginLoc := b.Begin.In(loc)
		bEndLoc := b.End.In(loc)
		bBegin := bBeginLoc.Hour()*60 + bBeginLoc.Minute()
		bEnd := bEndLoc.Hour()*60 + bEndLoc.Minute()
		if tBegin < bEnd && tEnd > bBegin {
			return true, nil
		}
	}

	return false, nil
}

var bookHandlerMutex sync.Mutex

func bookHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	isAdmin := (sess.Values["level"] == "admin")
	if !isAdmin && !hasFullUserDetails(ctx, sess) {
		return http.StatusUnauthorized, errors.New("missing_user_details")
	}

	courtIdStr := m["court_id"].(string)
	dateStr := m["date"].(string)
	beginNum := int(m["time_begin"].(float64))
	endNum := int(m["time_end"].(float64))

	var extraInfo string
	extraInfoRaw, ok := m["extra_info"]
	if ok {
		extraInfo = extraInfoRaw.(string)
	}

	courtId, err := bson.ObjectIDFromHex(courtIdStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	begin, err := generateTimestamp(dateStr, beginNum)
	if err != nil {
		return http.StatusBadRequest, err
	}
	end, err := generateTimestamp(dateStr, endNum)
	if err != nil {
		return http.StatusBadRequest, err
	}

	now := time.Now()

	if !begin.Before(end) || now.After(begin) {
		return http.StatusBadRequest, errors.New("court_unavailable")
	}

	weekDay := begin.Weekday()
	dayPrefix := "week_days"
	if weekDay == time.Saturday {
		dayPrefix = "saturday"
	} else if weekDay == time.Sunday {
		dayPrefix = "sunday"
	}
	fieldOpen := dayPrefix + "_open"
	fieldClose := dayPrefix + "_close"

	courtsCol := mongoDB.Collection("courts")
	bookingsCol := mongoDB.Collection("bookings")

	var court Court
	if err := courtsCol.FindOne(ctx, bson.M{"_id": courtId}).Decode(&court); err != nil {
		return http.StatusNotFound, err
	}
	courtIds := append(append([]bson.ObjectID{}, court.Targets...), courtId)

	dayOfWeek := -1
	title := sess.Values["name"]
	if isAdmin {
		if val, ok := m["title"]; ok {
			title = val.(string)
		}
		recurring := m["recurring"].(bool)
		if recurring {
			dayOfWeek = int(begin.Weekday())
		}
	}

	// Checking that the court is free and inserting the booking needs to be
	// one atomic operation.
	bookHandlerMutex.Lock()
	defer bookHandlerMutex.Unlock()

	for _, cId := range courtIds {
		var targetCourt Court
		if err := courtsCol.FindOne(ctx, bson.M{
			"_id":      cId,
			fieldOpen:  bson.M{"$lte": beginNum},
			fieldClose: bson.M{"$gte": endNum},
		}).Decode(&targetCourt); err != nil {
			return http.StatusBadRequest, errors.New("court_unavailable")
		}

		if !isAdmin && targetCourt.MaxBookingLength*60 < (endNum-beginNum) {
			return http.StatusBadRequest, errors.New("max_booking_length_exceeded")
		}

		isBooked, err := isCourtBooked(ctx, cId, begin, end, bookingsCol)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if isBooked {
			return http.StatusBadRequest, errors.New("court_already_booked")
		}

		if !isAdmin {
			// find number of future bookings to this court
			count, err := bookingsCol.CountDocuments(ctx, bson.M{
				"username": sess.Values["username"],
				"court_id": cId,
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

	parentId := bson.NewObjectID()
	for _, cId := range courtIds {
		booking := bson.M{
			"username":   sess.Values["username"],
			"title":      title,
			"court_id":   cId,
			"begin":      begin,
			"end":        end,
			"created_at": now,
			"weekday":    dayOfWeek,
			"extra_info": extraInfo,
		}
		var id bson.ObjectID
		if cId != courtId {
			id = bson.NewObjectID()
			booking["parent"] = parentId
		} else {
			id = parentId
		}
		booking["_id"] = id
		if _, err := bookingsCol.InsertOne(ctx, booking); err != nil {
			return http.StatusInternalServerError, err
		}
	}

	return http.StatusOK, nil
}

func cancelBookingHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	idStr := m["_id"].(string)
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	bookingsCol := mongoDB.Collection("bookings")

	date, ok := m["date"]
	if ok && sess.Values["level"] == "admin" {
		dateStr := date.(string)
		begin, err := generateTimestamp(dateStr, 0)
		if err != nil {
			return http.StatusBadRequest, err
		}
		end, err := generateTimestamp(dateStr, (24*60)-1)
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

	courtsCol := mongoDB.Collection("courts")
	var court Court
	if err := courtsCol.FindOne(ctx, bson.M{"_id": booking.CourtId}).Decode(&court); err != nil {
		return http.StatusInternalServerError, err
	}

	fields := bson.M{"_id": id}
	if sess.Values["level"] != "admin" {
		fields["username"] = sess.Values["username"]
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

func setBookingPaymentHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	idStr := m["_id"].(string)
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}
	values := bson.M{}

	paymentType := m["payment_type"]
	if paymentType == "not_paid" {
		paymentType = ""
		values["paid_at"] = nil
	} else {
		ts := time.Now()
		values["paid_at"] = ts
	}
	values["payment_type"] = paymentType

	var expiresAtPtr *time.Time
	expiresAtRaw, ok := m["expires_at"]
	if ok {
		expiresAtStr, ok := expiresAtRaw.(string)
		if ok && len(expiresAtStr) > 0 {
			const shortForm = "2006-01-02 15:04:05"
			expiresAt, err := time.ParseInLocation(shortForm, expiresAtStr+" 23:59:59", loc)
			if err != nil {
				return http.StatusBadRequest, err
			}
			expiresAtPtr = &expiresAt
		}
	}
	values["expires_at"] = expiresAtPtr

	c := mongoDB.Collection("bookings")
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

func userHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	username := m["username"].(string)

	c := mongoDB.Collection("users")

	var user User
	if err := c.FindOne(r.Context(), bson.M{"username": username}).Decode(&user); err != nil {
		return http.StatusNotFound, err
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(user); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func usersHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	c := mongoDB.Collection("users")

	cur, err := c.Find(ctx, bson.M{})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer cur.Close(ctx)

	var users []User
	if err := cur.All(ctx, &users); err != nil {
		return http.StatusInternalServerError, err
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(users); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func deleteUserHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	c := mongoDB.Collection("users")

	res, err := c.DeleteOne(r.Context(), bson.M{"username": m["username"].(string)})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.DeletedCount == 0 {
		return http.StatusBadRequest, errors.New("not_found")
	}

	return http.StatusOK, nil
}

func usersCsvHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	c := mongoDB.Collection("users")

	settings, err := getSettings(ctx, true)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	cur, err := c.Find(ctx, bson.M{})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer cur.Close(ctx)

	var users []User
	if err := cur.All(ctx, &users); err != nil {
		return http.StatusInternalServerError, err
	}

	w.Header().Set("Content-Disposition", "attachment; filename=users.csv")
	w.Header().Set("Content-Type", "text/csv")
	csvWriter := csv.NewWriter(w)
	csvWriter.Comma = ';'

	record := []string{
		"Käyttäjänimi",
		"Nimi",
		"Sähköposti",
		"Katuosoite",
		"Postinumero",
		"Puhelinnumero",
		"Luontipäivämäärä",
	}
	for _, f1 := range settings.UserDetails {
		record = append(record, f1.Name)
	}
	if err := csvWriter.Write(record); err != nil {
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
			user.CreatedAt.In(loc).Format("02.01.2006 15:04:05"),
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

func userDetailsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	c := mongoDB.Collection("users")

	myUsername := sess.Values["username"]
	reqUsername, ok := m["username"]
	if !ok {
		reqUsername = myUsername
	} else {
		isAdmin := (sess.Values["level"] == "admin")
		if !isAdmin && reqUsername != myUsername {
			return http.StatusForbidden, errors.New("unauthorized")
		}
	}

	var user User
	if err := c.FindOne(r.Context(), bson.M{"username": reqUsername}).Decode(&user); err != nil {
		return http.StatusNotFound, err
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(user); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func settingsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	isAdmin := (sess.Values["level"] == "admin")
	settings, err := getSettings(r.Context(), isAdmin)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(settings); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func validateGroups(groups any) error {
	values, ok := groups.([]any)
	if !ok {
		return errors.New("Invalid type for groups")
	}

	keys := make(map[string]bool)
	for _, val := range values {
		strVal, ok := val.(string)
		if !ok {
			return errors.New("Invalid type for groups")
		}
		if strVal == "" {
			return errors.New("empty_value")
		}
		_, ok = keys[strVal]
		if ok {
			return errors.New("already_exists")
		}
		keys[strVal] = true
	}

	return nil
}

func updateSettingsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	c := mongoDB.Collection("settings")

	obj := bson.M{}
	if val, ok := m["open_registration"]; ok {
		obj["open_registration"] = val
	}

	if val, ok := m["user_details"]; ok {
		obj["user_details"] = val
	}

	if val, ok := m["groups"]; ok {
		if err := validateGroups(val); err != nil {
			return http.StatusBadRequest, err
		}
		obj["groups"] = val
	}

	if val, ok := m["help_text"]; ok {
		obj["help_text"] = val
	}

	if val, ok := m["unique"]; ok {
		obj["unique"] = val
	}

	if val, ok := m["restricted"]; ok {
		obj["restricted"] = val
	}

	if len(obj) == 0 {
		return http.StatusOK, nil
	}

	if _, err := c.UpdateOne(r.Context(), bson.M{}, bson.M{"$set": obj}, options.UpdateOne().SetUpsert(true)); err != nil {
		return http.StatusInternalServerError, err
	}

	return http.StatusOK, nil
}

func updateUserDisabledHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	c := mongoDB.Collection("users")

	res, err := c.UpdateOne(r.Context(), bson.M{
		"username": m["username"].(string),
	}, bson.M{
		"$set": bson.M{
			"disabled": m["disabled"].(bool),
		},
	})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	return http.StatusOK, nil
}

func serveIndex(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, appDir+"/index.html")
}

func addIndexes(ctx context.Context, db *mongo.Database) error {
	indexes := map[string][]mongo.IndexModel{
		"users": {
			{
				Keys:    bson.D{{Key: "username", Value: 1}},
				Options: options.Index().SetUnique(true),
			},
		},
		"courts": {
			{
				Keys:    bson.D{{Key: "name", Value: 1}},
				Options: options.Index().SetUnique(true),
			},
		},
		"bookings": {
			{
				Keys: bson.D{{Key: "begin", Value: 1}},
			},
			{
				Keys: bson.D{{Key: "end", Value: 1}},
			},
		},
	}

	for colName, models := range indexes {
		if _, err := db.Collection(colName).Indexes().CreateMany(ctx, models); err != nil {
			return err
		}
	}
	return nil
}

func parseMongoURI(rawURI string) (string, string, error) {
	if rawURI == "" {
		rawURI = "mongodb://localhost:27017/lts-booking"
	} else if !strings.Contains(rawURI, "://") {
		rawURI = "mongodb://" + rawURI
	}

	parsed, err := url.Parse(rawURI)
	if err != nil {
		return "", "", err
	}

	dbName := strings.TrimPrefix(parsed.Path, "/")
	if dbName == "" {
		dbName = "lts-booking"
	}
	return rawURI, dbName, nil
}

func main() {
	var err error

	loc, err = time.LoadLocation("Europe/Helsinki")
	if err != nil {
		log.Panic("Unable to set IANA location:", err)
	}

	mongoURI, dbName, err := parseMongoURI(os.Getenv("MONGO_URL"))
	if err != nil {
		log.Panic("Invalid MONGO_URL:", err)
	}
	log.Printf("Connecting to MongoDB at %s (database: %s)", mongoURI, dbName)

	mongoClient, err := mongo.Connect(options.Client().ApplyURI(mongoURI))
	if err != nil {
		log.Panic("Unable to establish MongoDB connection:", err)
	}
	defer func() {
		disconnectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := mongoClient.Disconnect(disconnectCtx); err != nil {
			log.Println("Error disconnecting MongoDB:", err)
		}
	}()

	initCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := mongoClient.Ping(initCtx, nil); err != nil {
		log.Panic("Unable to ping MongoDB:", err)
	}
	mongoDB = mongoClient.Database(dbName)
	log.Println("Connected to MongoDB")

	if err := addIndexes(initCtx, mongoDB); err != nil {
		log.Panic("Unable to add MongoDB index:", err)
	}

	certManager := autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(os.Getenv("LTS_BOOKING_DOMAIN")),
		Cache:      autocert.DirCache("certs"),
	}

	fs := http.FileServer(http.Dir(appDir))
	http.HandleFunc("/", serveIndex)
	http.HandleFunc("/app/", http.StripPrefix("/app/", fs).ServeHTTP)

	http.HandleFunc("/api/signup", myHandler(signupHandler, "", "username", "password"))
	http.HandleFunc("/api/login", myHandler(loginHandler, "", "username", "password"))
	http.HandleFunc("/api/logout", logoutHandler)
	http.HandleFunc("/api/session", sessionHandler)
	http.HandleFunc("/api/update_user_data", myHandler(updateUserHandler, "user",
		"name", "email", "street_address", "postal_code", "phone_number"))
	http.HandleFunc("/api/courts", myHandler(courtsHandler, ""))
	http.HandleFunc("/api/court", myHandler(courtHandler, "", "_id"))
	http.HandleFunc("/api/save_court", myHandler(saveCourtHandler, "admin",
		"_id", "name", "booking_text", "max_booking_length", "week_days_open", "week_days_close",
		"saturday_open", "saturday_close",
		"sunday_open", "sunday_close"))
	http.HandleFunc("/api/delete_court", myHandler(deleteCourtHandler, "admin", "_id"))
	http.HandleFunc("/api/booking", myHandler(bookingHandler, "user", "_id"))
	http.HandleFunc("/api/bookings", myHandler(bookingsHandler, "", "date_begin", "date_end"))
	http.HandleFunc("/api/book_court", myHandler(bookHandler, "user",
		"court_id", "date", "time_begin", "time_end", "recurring"))
	http.HandleFunc("/api/cancel_booking", myHandler(cancelBookingHandler, "user", "_id"))
	http.HandleFunc("/api/set_booking_payment", myHandler(setBookingPaymentHandler, "admin",
		"_id", "payment_type"))
	http.HandleFunc("/api/update_user_password", myHandler(updateUserPasswordHandler, "user", "new_password"))
	http.HandleFunc("/api/user", myHandler(userHandler, "admin", "username"))
	http.HandleFunc("/api/users", myHandler(usersHandler, "admin"))
	http.HandleFunc("/api/user_details", myHandler(userDetailsHandler, "user"))
	http.HandleFunc("/api/settings", myHandler(settingsHandler, ""))
	http.HandleFunc("/api/update_settings", myHandler(updateSettingsHandler, "admin"))
	http.HandleFunc("/api/update_user_disabled", myHandler(updateUserDisabledHandler, "admin", "username", "disabled"))
	http.HandleFunc("/api/users_csv", myHandler(usersCsvHandler, "admin"))
	http.HandleFunc("/api/delete_user", myHandler(deleteUserHandler, "admin", "username"))

	port := os.Getenv("LTS_BOOKING_PORT")
	if port != "" {
		log.Println("Listening at localhost:" + port)
		err = http.ListenAndServe(":"+port, http.DefaultServeMux)
	} else {
		go func() {
			if httpErr := http.ListenAndServe(":http", certManager.HTTPHandler(nil)); httpErr != nil {
				log.Println("HTTP redirect server error:", httpErr)
			}
		}()

		server := &http.Server{
			Addr:    ":https",
			Handler: http.DefaultServeMux,
			TLSConfig: &tls.Config{
				GetCertificate: certManager.GetCertificate,
			},
		}
		log.Println("Listening at port 443, domain", os.Getenv("LTS_BOOKING_DOMAIN"))
		err = server.ListenAndServeTLS("", "")
	}
	if err != nil {
		log.Println(err)
	}
}
