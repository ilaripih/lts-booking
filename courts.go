package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func (s *Server) courtsHandler(w http.ResponseWriter, r *http.Request, _ map[string]any, _ *SessionInfo) (int, error) {
	ctx := r.Context()
	c := s.db.Collection("courts")

	opts := options.Find().SetSort(bson.D{{Key: "group", Value: 1}, {Key: "name", Value: 1}})
	cur, err := c.Find(ctx, bson.M{}, opts)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer func() { _ = cur.Close(ctx) }()

	courts := make([]Court, 0)
	if err := cur.All(ctx, &courts); err != nil {
		return http.StatusInternalServerError, err
	}

	return writeJSON(w, courts)
}

func (s *Server) courtHandler(w http.ResponseWriter, r *http.Request, m map[string]any, _ *SessionInfo) (int, error) {
	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	c := s.db.Collection("courts")
	var court Court
	if err := c.FindOne(r.Context(), bson.M{"_id": id}).Decode(&court); err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	return writeJSON(w, &court)
}

func (s *Server) saveCourtHandler(w http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	c := s.db.Collection("courts")
	actor := sessionUsername(sess)

	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	name, ok := paramString(m, "name")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	bookingText, ok := paramString(m, "booking_text")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	maxBookingLength, ok := paramInt(m, "max_booking_length")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	weekDaysOpen, ok := paramInt(m, "week_days_open")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	weekDaysClose, ok := paramInt(m, "week_days_close")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	saturdayOpen, ok := paramInt(m, "saturday_open")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	saturdayClose, ok := paramInt(m, "saturday_close")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	sundayOpen, ok := paramInt(m, "sunday_open")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}
	sundayClose, ok := paramInt(m, "sunday_close")
	if !ok {
		return http.StatusBadRequest, errors.New("invalid_parameter")
	}

	maxBookings, _ := paramInt(m, "max_bookings")
	cancellationPeriod, _ := paramInt(m, "cancellation_period")
	group, _ := paramString(m, "group")
	hourPrecision, _ := paramBool(m, "hour_precision")

	data := bson.M{
		"name":                name,
		"booking_text":        bookingText,
		"max_booking_length":  maxBookingLength,
		"max_bookings":        maxBookings,
		"cancellation_period": cancellationPeriod,
		"week_days_open":      weekDaysOpen,
		"week_days_close":     weekDaysClose,
		"saturday_open":       saturdayOpen,
		"saturday_close":      saturdayClose,
		"sunday_open":         sundayOpen,
		"sunday_close":        sundayClose,
		"group":               group,
		"hour_precision":      hourPrecision,
	}

	if val, ok := m["targets"]; ok && val != nil {
		targets, ok := val.([]any)
		if !ok {
			return http.StatusBadRequest, errors.New("invalid_parameter")
		}
		newTargets := make([]bson.ObjectID, len(targets))
		for i, target := range targets {
			targetStr, ok := target.(string)
			if !ok {
				return http.StatusBadRequest, errors.New("invalid_parameter")
			}
			targetID, err := bson.ObjectIDFromHex(targetStr)
			if err != nil {
				return http.StatusNotFound, errors.New("not_found")
			}
			newTargets[i] = targetID
		}
		data["targets"] = newTargets
	}

	var id bson.ObjectID
	if idStr == "new" {
		id = bson.NewObjectID()
		data["_id"] = id
		data["created_at"] = time.Now()
		if _, err := c.InsertOne(ctx, data); err != nil {
			if mongo.IsDuplicateKeyError(err) {
				s.recordAudit(ctx, r, auditEvent{
					UserID:   actor,
					Category: AuditCategoryCourt,
					Action:   AuditActionCreate,
					AssetID:  name,
					Status:   AuditStatusDenied,
					Message:  fmt.Sprintf("Failed to create court %q: already exists", name),
				})
				return http.StatusBadRequest, errors.New("already_exists")
			}
			return http.StatusInternalServerError, err
		}
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryCourt,
			Action:   AuditActionCreate,
			AssetID:  id.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Created court %q", name),
		})
	} else {
		var err error
		id, err = bson.ObjectIDFromHex(idStr)
		if err != nil {
			return http.StatusNotFound, errors.New("not_found")
		}

		res, err := c.UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": data})
		if err != nil {
			if mongo.IsDuplicateKeyError(err) {
				s.recordAudit(ctx, r, auditEvent{
					UserID:   actor,
					Category: AuditCategoryCourt,
					Action:   AuditActionUpdate,
					AssetID:  id.Hex(),
					Status:   AuditStatusDenied,
					Message:  fmt.Sprintf("Failed to update court %q: already exists", name),
				})
				return http.StatusBadRequest, errors.New("already_exists")
			}
			return http.StatusInternalServerError, err
		}
		if res.MatchedCount == 0 {
			return http.StatusNotFound, errors.New("not_found")
		}
		s.recordAudit(ctx, r, auditEvent{
			UserID:   actor,
			Category: AuditCategoryCourt,
			Action:   AuditActionUpdate,
			AssetID:  id.Hex(),
			Status:   AuditStatusAllowed,
			Message:  fmt.Sprintf("Updated court %q", name),
		})
	}

	return writeJSON(w, bson.M{"_id": id})
}

func (s *Server) deleteCourtHandler(_ http.ResponseWriter, r *http.Request, m map[string]any, sess *SessionInfo) (int, error) {
	ctx := r.Context()
	idStr, ok := paramString(m, "_id")
	if !ok {
		return http.StatusNotFound, errors.New("not_found")
	}
	id, err := bson.ObjectIDFromHex(idStr)
	if err != nil {
		return http.StatusNotFound, errors.New("not_found")
	}

	c := s.db.Collection("courts")
	var deleted Court
	err = c.FindOneAndDelete(ctx, bson.M{"_id": id}).Decode(&deleted)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return http.StatusBadRequest, errors.New("not_found")
		}
		return http.StatusInternalServerError, err
	}

	closuresCol := s.db.Collection("court_closures")
	if _, err := closuresCol.DeleteMany(ctx, bson.M{"court_ids": bson.A{id}}); err != nil {
		return http.StatusInternalServerError, err
	}
	if _, err := closuresCol.UpdateMany(ctx, bson.M{"court_ids": id}, bson.M{
		"$pull": bson.M{"court_ids": id},
		"$set":  bson.M{"updated_at": s.currentTime()},
	}); err != nil {
		return http.StatusInternalServerError, err
	}

	s.recordAudit(ctx, r, auditEvent{
		UserID:   sessionUsername(sess),
		Category: AuditCategoryCourt,
		Action:   AuditActionDelete,
		AssetID:  id.Hex(),
		Status:   AuditStatusAllowed,
		Message:  fmt.Sprintf("Deleted court %q", deleted.Name),
	})

	return http.StatusOK, nil
}
