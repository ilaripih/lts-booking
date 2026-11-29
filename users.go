package main

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"

	"github.com/gorilla/sessions"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

func (s *Server) getUser(ctx context.Context, username string) (*User, error) {
	c := s.db.Collection("users")

	var user User
	if err := c.FindOne(ctx, bson.M{"username": username}).Decode(&user); err != nil {
		return nil, err
	}
	return &user, nil
}

func (s *Server) checkUniqueField(ctx context.Context, username, key, value string) error {
	settings, err := s.getSettings(ctx, true)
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

	c := s.db.Collection("users")
	var user User
	err = c.FindOne(ctx, bson.M{
		"username": bson.M{"$ne": username},
		"custom": bson.M{
			"$elemMatch": bson.M{
				"name":  key,
				"value": value,
			},
		},
	}).Decode(&user)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil
		}
		return err
	}
	return errors.New("value_not_unique")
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

func (s *Server) hasFullUserDetails(ctx context.Context, sess *sessions.Session) bool {
	required := []string{
		"username",
		"name",
		"email",
		"street_address",
		"postal_code",
		"phone_number",
	}
	for _, field := range required {
		val, ok := sess.Values[field].(string)
		if !ok || val == "" {
			return false
		}
	}

	settings, err := s.getSettings(ctx, false)
	if err != nil || len(settings.UserDetails) == 0 {
		return true
	}

	c := s.db.Collection("users")
	var user User
	if err := c.FindOne(ctx, bson.M{"username": sessionUsername(sess)}).Decode(&user); err != nil {
		return false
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

func (s *Server) updateUserHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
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
	if reqUsername != myUsername && !isAdmin {
		return http.StatusForbidden, errors.New("unauthorized")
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
				return http.StatusForbidden, fmt.Errorf("only admin can set %q", objName)
			}
			if objVal != "" {
				if err := s.checkUniqueField(ctx, reqUsername, objName, objVal); err != nil {
					return http.StatusBadRequest, err
				}
			}
			customFields = append(customFields, CustomField{Name: objName, Value: objVal})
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

func (s *Server) updateUserPasswordHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	ctx := r.Context()
	newPassword, ok := paramString(m, "new_password")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	if len(newPassword) < 6 {
		return http.StatusBadRequest, errors.New("short_password")
	}

	c := s.db.Collection("users")

	checkCurrentPassword := true
	isAdmin := isAdminSession(sess)
	username := sessionUsername(sess)
	if isAdmin {
		if targetUser, ok := paramString(m, "username"); ok && targetUser != "" {
			username = targetUser
			checkCurrentPassword = false
		}
	}

	if checkCurrentPassword {
		currentPassword, ok := paramString(m, "current_password")
		if !ok {
			return http.StatusBadRequest, errors.New("missing_parameter")
		}
		var user User
		if err := c.FindOne(ctx, bson.M{"username": username}).Decode(&user); err != nil {
			return http.StatusInternalServerError, err
		}
		if !checkPasswordHash(currentPassword, user.Password) {
			return http.StatusUnauthorized, errors.New("invalid_current_password")
		}
	}

	hashedPassword, err := s.hashPassword(newPassword)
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

func (s *Server) userHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
	username, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	user, err := s.getUser(r.Context(), username)
	if err != nil {
		return http.StatusNotFound, err
	}

	return writeJSON(w, user)
}

func (s *Server) usersHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, _ *sessions.Session) (int, error) {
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

func (s *Server) deleteUserHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
	username, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	c := s.db.Collection("users")
	res, err := c.DeleteOne(r.Context(), bson.M{"username": username})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.DeletedCount == 0 {
		return http.StatusBadRequest, errors.New("not_found")
	}

	return http.StatusOK, nil
}

func (s *Server) usersCsvHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, _ *sessions.Session) (int, error) {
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

func (s *Server) userDetailsHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *sessions.Session) (int, error) {
	myUsername := sessionUsername(sess)
	reqUsername, ok := paramString(m, "username")
	if !ok || reqUsername == "" {
		reqUsername = myUsername
	} else if !isAdminSession(sess) && reqUsername != myUsername {
		return http.StatusForbidden, errors.New("unauthorized")
	}

	user, err := s.getUser(r.Context(), reqUsername)
	if err != nil {
		return http.StatusNotFound, err
	}

	return writeJSON(w, user)
}

func (s *Server) updateUserDisabledHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, _ *sessions.Session) (int, error) {
	username, ok := paramString(m, "username")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	disabled, ok := paramBool(m, "disabled")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	c := s.db.Collection("users")
	res, err := c.UpdateOne(r.Context(), bson.M{"username": username}, bson.M{
		"$set": bson.M{"disabled": disabled},
	})
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if res.MatchedCount == 0 {
		return http.StatusNotFound, errors.New("not_found")
	}

	return http.StatusOK, nil
}
