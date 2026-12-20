package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const mongoErrDocumentValidationFailure = 121

func assertValidationFailure(t *testing.T, err error, desc string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected document validation failure (code %d), got nil", desc, mongoErrDocumentValidationFailure)
	}
	var serverErr mongo.ServerError
	if !errors.As(err, &serverErr) || !serverErr.HasErrorCode(mongoErrDocumentValidationFailure) {
		t.Fatalf("%s: expected MongoDB validation error code %d, got: %v", desc, mongoErrDocumentValidationFailure, err)
	}
}

func TestIsNamespaceExistsError(t *testing.T) {
	if !isNamespaceExistsError(mongo.CommandError{Code: mongoErrNamespaceExists, Message: "Collection already exists"}) {
		t.Fatal("expected code 48 CommandError to match isNamespaceExistsError")
	}
	if isNamespaceExistsError(mongo.CommandError{Code: mongoErrDocumentValidationFailure, Message: "Document failed validation"}) {
		t.Fatal("expected code 121 CommandError not to match isNamespaceExistsError")
	}
	if isNamespaceExistsError(errors.New("plain error")) {
		t.Fatal("expected non-server error not to match isNamespaceExistsError")
	}
}

func TestEnsureValidatorsIdempotentAndExistingCollections(t *testing.T) {
	client := getTestMongoClient(t)
	dbName := randomDBName(t)
	db := client.Database(dbName)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := db.Drop(ctx); err != nil {
			t.Errorf("drop test database %s: %v", dbName, err)
		}
	})

	ctx := context.Background()

	// Pre-create one collection without a validator (simulating a pre-existing DB or seed script running first).
	if err := db.CreateCollection(ctx, "courts"); err != nil {
		t.Fatalf("pre-create courts collection: %v", err)
	}

	// First call creates missing collections with validators and collMods existing ones.
	if err := ensureValidators(ctx, db); err != nil {
		t.Fatalf("first ensureValidators: %v", err)
	}

	// Second call must be idempotent across all existing collections.
	if err := ensureValidators(ctx, db); err != nil {
		t.Fatalf("second ensureValidators: %v", err)
	}

	// Inspect collection metadata via listCollections.
	cur, err := db.ListCollections(ctx, bson.D{})
	if err != nil {
		t.Fatalf("ListCollections: %v", err)
	}
	defer func() { _ = cur.Close(ctx) }()

	type colMeta struct {
		Name    string `bson:"name"`
		Options struct {
			Validator        bson.M `bson:"validator"`
			ValidationLevel  string `bson:"validationLevel"`
			ValidationAction string `bson:"validationAction"`
		} `bson:"options"`
	}

	var cols []colMeta
	if err := cur.All(ctx, &cols); err != nil {
		t.Fatalf("decode ListCollections: %v", err)
	}
	byName := make(map[string]colMeta, len(cols))
	for _, c := range cols {
		byName[c.Name] = c
	}

	expectedCollections := []string{
		"users",
		"auth_tokens",
		"sessions",
		"courts",
		"court_closures",
		"bookings",
		"settings",
		"assets",
		auditLogCollectionName,
	}
	for _, name := range expectedCollections {
		meta, ok := byName[name]
		if !ok {
			t.Fatalf("missing collection %q after ensureValidators", name)
		}
		if _, hasSchema := meta.Options.Validator["$jsonSchema"]; !hasSchema {
			t.Errorf("collection %q missing $jsonSchema validator: %+v", name, meta.Options.Validator)
		}
		if meta.Options.ValidationLevel != schemaValidationLevel {
			t.Errorf("collection %q validationLevel = %q, want %q", name, meta.Options.ValidationLevel, schemaValidationLevel)
		}
		if meta.Options.ValidationAction != schemaValidationAction {
			t.Errorf("collection %q validationAction = %q, want %q", name, meta.Options.ValidationAction, schemaValidationAction)
		}
	}
}

func TestCollectionSchemaValidators(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	t.Run("users", func(t *testing.T) {
		col := env.db.Collection("users")

		validUser := func(username string) bson.M {
			return bson.M{
				"username":       username,
				"name":           "Matti Meikäläinen",
				"email":          "matti@example.fi",
				"street_address": "Kauppakatu 1",
				"postal_code":    "53100",
				"phone_number":   "0401234567",
				"lts_member":     true,
				"level":          "user",
				"password":       "hashed-password",
				"created_at":     time.Now().UTC(),
				"disabled":       false,
				"custom":         bson.A{bson.M{"name": "Jäsennumero", "value": "LTS-1"}},
			}
		}

		// Valid documents (with and without optional pending_activation).
		if _, err := col.InsertOne(ctx, validUser("valid_user_1")); err != nil {
			t.Fatalf("insert valid user: %v", err)
		}
		pending := validUser("valid_user_2")
		pending["pending_activation"] = true
		pending["password"] = ""
		if _, err := col.InsertOne(ctx, pending); err != nil {
			t.Fatalf("insert valid pending user: %v", err)
		}
		owner := validUser("valid_owner_1")
		owner["level"] = "owner"
		if _, err := col.InsertOne(ctx, owner); err != nil {
			t.Fatalf("insert valid owner user: %v", err)
		}
		twoFactorUser := validUser("valid_2fa_user")
		twoFactorUser["two_factor_enabled"] = true
		twoFactorUser["two_factor_enabled_at"] = time.Now().UTC()
		twoFactorUser["totp_secret"] = "JBSWY3DPEHPK3PXP"
		twoFactorUser["totp_last_used_step"] = int64(123456)
		twoFactorUser["recovery_code_hashes"] = bson.A{strings.Repeat("a", 64)}
		if _, err := col.InsertOne(ctx, twoFactorUser); err != nil {
			t.Fatalf("insert valid 2FA user: %v", err)
		}

		// Updating a valid user into an invalid state must be rejected.
		_, err := col.UpdateOne(ctx, bson.M{"username": "valid_user_1"}, bson.M{"$set": bson.M{"level": "superadmin"}})
		assertValidationFailure(t, err, "update user to invalid level")
		_, err = col.UpdateOne(ctx, bson.M{"username": "valid_user_1"}, bson.M{"$set": bson.M{"unexpected": true}})
		assertValidationFailure(t, err, "update user with unknown field")

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"missing username", func(d bson.M) { delete(d, "username") }},
			{"empty username", func(d bson.M) { d["username"] = "" }},
			{"invalid level", func(d bson.M) { d["level"] = "superadmin" }},
			{"wrong disabled type", func(d bson.M) { d["disabled"] = "no" }},
			{"wrong created_at type", func(d bson.M) { d["created_at"] = "2026-01-01" }},
			{"null custom array", func(d bson.M) { d["custom"] = nil }},
			{"custom item empty name", func(d bson.M) { d["custom"] = bson.A{bson.M{"name": "", "value": "x"}} }},
			{"custom item missing value", func(d bson.M) { d["custom"] = bson.A{bson.M{"name": "k"}} }},
			{"custom item extra field", func(d bson.M) { d["custom"] = bson.A{bson.M{"name": "k", "value": "v", "extra": 1}} }},
			{"invalid recovery_code_hashes format", func(d bson.M) { d["recovery_code_hashes"] = bson.A{"not-a-sha256-hash"} }},
			{"negative totp_last_used_step", func(d bson.M) { d["totp_last_used_step"] = int64(-1) }},
			{"unknown top-level field", func(d bson.M) { d["unknown_field"] = "nope" }},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validUser("bad_" + strings.ReplaceAll(tc.name, " ", "_"))
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("auth_tokens", func(t *testing.T) {
		col := env.db.Collection("auth_tokens")

		validHash := func(prefix byte) string {
			return strings.Repeat(string(prefix), 64)
		}
		now := time.Now().UTC()
		validToken := func(prefix byte) bson.M {
			return bson.M{
				"token_hash": validHash(prefix),
				"username":   "matti",
				"purpose":    string(tokenPurposeActivation),
				"created_at": now,
				"expires_at": now.Add(time.Hour),
			}
		}

		if _, err := col.InsertOne(ctx, validToken('a')); err != nil {
			t.Fatalf("insert valid activation token: %v", err)
		}
		resetTok := validToken('b')
		resetTok["purpose"] = string(tokenPurposePasswordReset)
		resetTok["used_at"] = now
		if _, err := col.InsertOne(ctx, resetTok); err != nil {
			t.Fatalf("insert valid password_reset token with used_at: %v", err)
		}
		setupTok := validToken('d')
		setupTok["purpose"] = string(tokenPurposeTwoFactorSetup)
		setupTok["totp_secret"] = "JBSWY3DPEHPK3PXP"
		setupTok["failed_attempts"] = 0
		if _, err := col.InsertOne(ctx, setupTok); err != nil {
			t.Fatalf("insert valid two_factor_setup token: %v", err)
		}
		loginTok := validToken('e')
		loginTok["purpose"] = string(tokenPurposeTwoFactorLogin)
		loginTok["failed_attempts"] = 2
		if _, err := col.InsertOne(ctx, loginTok); err != nil {
			t.Fatalf("insert valid two_factor_login token: %v", err)
		}
		nullUsedTok := validToken('c')
		nullUsedTok["used_at"] = nil
		if _, err := col.InsertOne(ctx, nullUsedTok); err != nil {
			t.Fatalf("insert valid token with null used_at: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"short token_hash", func(d bson.M) { d["token_hash"] = "deadbeef" }},
			{"uppercase token_hash", func(d bson.M) { d["token_hash"] = strings.Repeat("A", 64) }},
			{"empty username", func(d bson.M) { d["username"] = "" }},
			{"invalid purpose", func(d bson.M) { d["purpose"] = "session" }},
			{"missing expires_at", func(d bson.M) { delete(d, "expires_at") }},
			{"wrong used_at type", func(d bson.M) { d["used_at"] = "now" }},
			{"unknown field", func(d bson.M) { d["extra"] = 1 }},
		}
		for i, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validToken(byte('0' + i))
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("sessions", func(t *testing.T) {
		col := env.db.Collection("sessions")

		now := time.Now().UTC()
		validSession := func(prefix byte) bson.M {
			return bson.M{
				"token_hash": strings.Repeat(string(prefix), 64),
				"username":   "matti",
				"created_at": now,
				"expires_at": now.Add(24 * time.Hour),
			}
		}

		if _, err := col.InsertOne(ctx, validSession('a')); err != nil {
			t.Fatalf("insert valid session: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"short token_hash", func(d bson.M) { d["token_hash"] = "deadbeef" }},
			{"uppercase token_hash", func(d bson.M) { d["token_hash"] = strings.Repeat("A", 64) }},
			{"empty username", func(d bson.M) { d["username"] = "" }},
			{"missing expires_at", func(d bson.M) { delete(d, "expires_at") }},
			{"wrong created_at type", func(d bson.M) { d["created_at"] = "now" }},
			{"unknown field", func(d bson.M) { d["extra"] = true }},
		}
		for i, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validSession(byte('0' + i))
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("courts", func(t *testing.T) {
		col := env.db.Collection("courts")

		validCourt := func(name string) bson.M {
			return bson.M{
				"_id":                 bson.NewObjectID(),
				"name":                name,
				"booking_text":        "Info",
				"max_booking_length":  2,
				"max_bookings":        4,
				"cancellation_period": 12,
				"week_days_open":      420,
				"week_days_close":     1320,
				"saturday_open":       480,
				"saturday_close":      1260,
				"sunday_open":         540,
				"sunday_close":        1200,
				"created_at":          time.Now().UTC(),
				"group":               "Sisäkentät",
				"hour_precision":      false,
			}
		}

		if _, err := col.InsertOne(ctx, validCourt("Court Without Targets")); err != nil {
			t.Fatalf("insert valid court without targets: %v", err)
		}
		withTargets := validCourt("Court With Targets")
		withTargets["targets"] = bson.A{bson.NewObjectID()}
		if _, err := col.InsertOne(ctx, withTargets); err != nil {
			t.Fatalf("insert valid court with targets: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"empty name", func(d bson.M) { d["name"] = "" }},
			{"negative max_booking_length", func(d bson.M) { d["max_booking_length"] = -1 }},
			{"negative max_bookings", func(d bson.M) { d["max_bookings"] = -1 }},
			{"negative cancellation_period", func(d bson.M) { d["cancellation_period"] = -1 }},
			{"week_days_open negative", func(d bson.M) { d["week_days_open"] = -1 }},
			{"week_days_close exceeds day", func(d bson.M) { d["week_days_close"] = 1441 }},
			{"saturday_close exceeds day", func(d bson.M) { d["saturday_close"] = 1500 }},
			{"sunday_open negative", func(d bson.M) { d["sunday_open"] = -10 }},
			{"non-objectId target", func(d bson.M) { d["targets"] = bson.A{"not-an-objectid"} }},
			{"wrong hour_precision type", func(d bson.M) { d["hour_precision"] = 1 }},
			{"unknown field", func(d bson.M) { d["unknown"] = "x" }},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCourt("Bad " + tc.name)
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("court_closures", func(t *testing.T) {
		col := env.db.Collection("court_closures")
		now := time.Now().UTC()

		validClosure := func() bson.M {
			return bson.M{
				"_id":        bson.NewObjectID(),
				"court_ids":  bson.A{bson.NewObjectID()},
				"start_date": "2026-12-03",
				"end_date":   nil,
				"created_at": now,
				"updated_at": now,
			}
		}

		if _, err := col.InsertOne(ctx, validClosure()); err != nil {
			t.Fatalf("insert valid open-ended court closure: %v", err)
		}
		bounded := validClosure()
		bounded["court_ids"] = bson.A{bson.NewObjectID(), bson.NewObjectID()}
		bounded["end_date"] = "2026-12-10"
		if _, err := col.InsertOne(ctx, bounded); err != nil {
			t.Fatalf("insert valid bounded court closure: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"empty court_ids", func(d bson.M) { d["court_ids"] = bson.A{} }},
			{"non-objectId court_ids", func(d bson.M) { d["court_ids"] = bson.A{"not-an-id"} }},
			{"missing start_date", func(d bson.M) { delete(d, "start_date") }},
			{"null start_date", func(d bson.M) { d["start_date"] = nil }},
			{"invalid start_date format", func(d bson.M) { d["start_date"] = "2026-1-3" }},
			{"invalid end_date format", func(d bson.M) { d["end_date"] = "03.12.2026" }},
			{"wrong end_date type", func(d bson.M) { d["end_date"] = 12345 }},
			{"unknown field", func(d bson.M) { d["reason"] = "maintenance" }},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validClosure()
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("bookings", func(t *testing.T) {
		col := env.db.Collection("bookings")

		courtID := bson.NewObjectID()
		now := time.Now().UTC()
		validBooking := func() bson.M {
			return bson.M{
				"_id":          bson.NewObjectID(),
				"username":     "matti",
				"title":        "Matti Meikäläinen",
				"custom_title": false,
				"court_id":     courtID,
				"begin":        now.Add(time.Hour),
				"end":          now.Add(2 * time.Hour),
				"created_at":   now,
				"paid_at":      nil,
				"expires_at":   nil,
				"payment_type": "",
				"weekday":      -1,
				"extra_info":   "Kaksinpeli",
			}
		}

		b1 := validBooking()
		if _, err := col.InsertOne(ctx, b1); err != nil {
			t.Fatalf("insert valid one-off booking: %v", err)
		}

		recurring := validBooking()
		recurring["weekday"] = 6
		recurring["paid_at"] = now
		recurring["expires_at"] = now.Add(30 * 24 * time.Hour)
		recurring["payment_type"] = "mobilepay"
		recurring["parent"] = b1["_id"]
		recurring["cancellations"] = bson.A{bson.M{"begin": now, "end": now.Add(time.Hour)}}
		if _, err := col.InsertOne(ctx, recurring); err != nil {
			t.Fatalf("insert valid recurring booking: %v", err)
		}

		// Valid booking cannot be updated into an invalid state.
		_, err := col.UpdateOne(ctx, bson.M{"_id": b1["_id"]}, bson.M{"$set": bson.M{"weekday": false}})
		assertValidationFailure(t, err, "update valid booking to boolean weekday")

		// Pre-existing legacy document (inserted bypassing validation) can still be updated under moderate validation.
		legacyID := bson.NewObjectID()
		if _, err := col.InsertOne(ctx, bson.M{
			"_id":        legacyID,
			"username":   "matti",
			"title":      "Legacy",
			"court_id":   courtID,
			"begin":      now.Add(time.Hour),
			"end":        now.Add(2 * time.Hour),
			"created_at": now,
			"weekday":    false,
		}, options.InsertOne().SetBypassDocumentValidation(true)); err != nil {
			t.Fatalf("insert legacy booking fixture: %v", err)
		}
		if _, err := col.UpdateOne(ctx, bson.M{"_id": legacyID}, bson.M{
			"$set": bson.M{"paid_at": now, "payment_type": "cash"},
		}); err != nil {
			t.Fatalf("expected moderate validation to allow updating pre-existing legacy booking: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"legacy boolean weekday on insert", func(d bson.M) { d["weekday"] = false }},
			{"weekday below -1", func(d bson.M) { d["weekday"] = -2 }},
			{"weekday above 6", func(d bson.M) { d["weekday"] = 7 }},
			{"empty username", func(d bson.M) { d["username"] = "" }},
			{"wrong court_id type", func(d bson.M) { d["court_id"] = "not-objectid" }},
			{"missing end", func(d bson.M) { delete(d, "end") }},
			{"wrong paid_at type", func(d bson.M) { d["paid_at"] = "today" }},
			{"cancellation missing end", func(d bson.M) { d["cancellations"] = bson.A{bson.M{"begin": now}} }},
			{"cancellation extra field", func(d bson.M) { d["cancellations"] = bson.A{bson.M{"begin": now, "end": now, "reason": "rain"}} }},
			{"unknown field", func(d bson.M) { d["extra"] = true }},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validBooking()
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("settings", func(t *testing.T) {
		col := env.db.Collection("settings")

		// Partial document (as produced by upsert when uploading logo before settings exist).
		if _, err := col.InsertOne(ctx, bson.M{"logo_version": "abc123"}); err != nil {
			t.Fatalf("insert partial settings: %v", err)
		}

		// Full document exercising int32, float64 (JSON decode), null options, and null/object dependency.
		full := bson.M{
			"open_registration": true,
			"public_calendar":   true,
			"groups":            bson.A{"Sisäkentät", "Padel"},
			"help_text":         "Tervetuloa",
			"privacy_policy": bson.M{
				"fi": "Tietosuojaseloste",
				"en": "Privacy policy",
			},
			"system_name":     "LTS Ajanvaraus",
			"primary_color":   "#1e56a0",
			"secondary_color": "",
			"logo_version":    "0123456789abcdef",
			"unique":          false,
			"restricted":      false,
			"user_details": bson.A{
				bson.M{
					"name":       "Jäsenyystyyppi",
					"type":       float64(1),
					"options":    bson.A{"Aikuisjäsen", "Juniorijäsen"},
					"dependency": nil,
					"unique":     false,
					"restricted": false,
				},
				bson.M{
					"name":       "Jäsennumero",
					"type":       int32(0),
					"options":    nil,
					"dependency": bson.M{"name": "Jäsenyystyyppi", "value": "Aikuisjäsen"},
					"unique":     true,
					"restricted": false,
				},
			},
		}
		if _, err := col.InsertOne(ctx, full); err != nil {
			t.Fatalf("insert full settings: %v", err)
		}
		if _, err := col.InsertOne(ctx, bson.M{"privacy_policy": nil}); err != nil {
			t.Fatalf("insert settings with null privacy_policy: %v", err)
		}

		invalidCases := []struct {
			name string
			doc  bson.M
		}{
			{"wrong open_registration type", bson.M{"open_registration": "true"}},
			{"wrong public_calendar type", bson.M{"public_calendar": "true"}},
			{"empty group name", bson.M{"groups": bson.A{"Sisäkentät", ""}}},
			{"privacy_policy wrong type", bson.M{"privacy_policy": "plain text"}},
			{"privacy_policy unsupported language", bson.M{"privacy_policy": bson.M{"sv": "Policy"}}},
			{"privacy_policy non-string value", bson.M{"privacy_policy": bson.M{"fi": 123}}},
			{"privacy_policy too long", bson.M{"privacy_policy": bson.M{"fi": strings.Repeat("a", maxPrivacyPolicyLength+1)}}},
			{"system_name too long", bson.M{"system_name": strings.Repeat("a", maxSystemNameLength+1)}},
			{"invalid primary_color", bson.M{"primary_color": "#fff"}},
			{"invalid secondary_color", bson.M{"secondary_color": "blue"}},
			{"user_detail invalid type int", bson.M{"user_details": bson.A{bson.M{"name": "Field", "type": 2}}}},
			{"user_detail fractional type", bson.M{"user_details": bson.A{bson.M{"name": "Field", "type": 0.5}}}},
			{"user_detail empty name", bson.M{"user_details": bson.A{bson.M{"name": "", "type": 0}}}},
			{"user_detail bad dependency", bson.M{"user_details": bson.A{bson.M{"name": "Field", "type": 0, "dependency": bson.M{"name": "OnlyName"}}}}},
			{"unknown top-level field", bson.M{"unknown_setting": true}},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := col.InsertOne(ctx, tc.doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("assets", func(t *testing.T) {
		col := env.db.Collection("assets")

		validAsset := func(id string) bson.M {
			return bson.M{
				"_id":          id,
				"content_type": "image/png",
				"data":         []byte{0x89, 0x50, 0x4e, 0x47},
				"hash":         "0123456789abcdef0123456789abcdef",
				"updated_at":   time.Now().UTC(),
			}
		}

		if _, err := col.InsertOne(ctx, validAsset("logo")); err != nil {
			t.Fatalf("insert valid png asset: %v", err)
		}
		svg := validAsset("logo_svg")
		svg["content_type"] = "image/svg+xml"
		if _, err := col.InsertOne(ctx, svg); err != nil {
			t.Fatalf("insert valid svg asset: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"objectId _id", func(d bson.M) { d["_id"] = bson.NewObjectID() }},
			{"empty _id", func(d bson.M) { d["_id"] = "" }},
			{"invalid content_type", func(d bson.M) { d["content_type"] = "not-a-mime" }},
			{"string data instead of binData", func(d bson.M) { d["data"] = "plain-string" }},
			{"non-hex hash", func(d bson.M) { d["hash"] = "ZZZZ" }},
			{"missing updated_at", func(d bson.M) { delete(d, "updated_at") }},
			{"unknown field", func(d bson.M) { d["extra"] = 1 }},
		}
		for i, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validAsset("bad_asset_" + string(rune('a'+i)))
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("email_settings", func(t *testing.T) {
		col := env.db.Collection(emailSettingsCollectionName)

		validDoc := func() bson.M {
			return bson.M{
				"_id":                smtpSettingsDocID,
				"host":               "smtp.example.com",
				"port":               "587",
				"username":           "mailer@example.com",
				"encrypted_password": "enc:v1:dGVzdA==",
				"from":               "Booking <noreply@example.com>",
				"tls_mode":           "starttls",
				"updated_at":         time.Now().UTC(),
			}
		}

		if _, err := col.InsertOne(ctx, validDoc()); err != nil {
			t.Fatalf("insert valid email_settings: %v", err)
		}
		if _, err := col.DeleteMany(ctx, bson.M{}); err != nil {
			t.Fatalf("cleanup email_settings: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"invalid _id", func(d bson.M) { d["_id"] = "other" }},
			{"non-numeric port", func(d bson.M) { d["port"] = "abc" }},
			{"invalid tls_mode", func(d bson.M) { d["tls_mode"] = "sslv3" }},
			{"missing encrypted_password", func(d bson.M) { delete(d, "encrypted_password") }},
			{"missing updated_at", func(d bson.M) { delete(d, "updated_at") }},
			{"unknown field", func(d bson.M) { d["plaintext_password"] = "secret" }},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validDoc()
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})

	t.Run("audit_log", func(t *testing.T) {
		col := env.db.Collection(auditLogCollectionName)

		validEntry := func() bson.M {
			return bson.M{
				"_id":        bson.NewObjectID(),
				"timestamp":  time.Now().UTC(),
				"user_agent": "",
				"ip_address": "",
				"user_id":    "",
				"category":   string(AuditCategoryUser),
				"action":     string(AuditActionLogin),
				"asset_id":   "",
				"status":     string(AuditStatusDenied),
				"message":    "Login failed: invalid credentials",
			}
		}

		if _, err := col.InsertOne(ctx, validEntry()); err != nil {
			t.Fatalf("insert valid audit log entry: %v", err)
		}

		invalidCases := []struct {
			name   string
			mutate func(doc bson.M)
		}{
			{"invalid category", func(d bson.M) { d["category"] = "billing" }},
			{"invalid action", func(d bson.M) { d["action"] = "archive" }},
			{"invalid status", func(d bson.M) { d["status"] = "pending" }},
			{"empty message", func(d bson.M) { d["message"] = "" }},
			{"wrong timestamp type", func(d bson.M) { d["timestamp"] = "2026-12-01T00:00:00Z" }},
			{"missing user_agent", func(d bson.M) { delete(d, "user_agent") }},
			{"unknown field", func(d bson.M) { d["extra"] = "unexpected" }},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validEntry()
				tc.mutate(doc)
				_, err := col.InsertOne(ctx, doc)
				assertValidationFailure(t, err, tc.name)
			})
		}
	})
}
