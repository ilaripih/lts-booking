package main

import (
	"context"
	"errors"
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	// Use moderate validation so all new inserts and updates to valid documents
	// are strictly enforced, while pre-existing legacy documents can still be
	// updated during upgrades without failing validation.
	schemaValidationLevel  = "moderate"
	schemaValidationAction = "error"

	mongoErrNamespaceExists = 48
)

type collectionSchema struct {
	name      string
	validator bson.M
}

func nonNegativeIntSchema(description string) bson.M {
	return bson.M{
		"bsonType":    bson.A{"int", "long"},
		"minimum":     0,
		"description": description,
	}
}

func minutesOfDaySchema(description string) bson.M {
	return bson.M{
		"bsonType":    bson.A{"int", "long"},
		"minimum":     0,
		"maximum":     24 * 60,
		"description": description,
	}
}

func collectionSchemas() []collectionSchema {
	return []collectionSchema{
		{
			name: "users",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "User",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"username",
						"name",
						"email",
						"street_address",
						"postal_code",
						"phone_number",
						"lts_member",
						"level",
						"password",
						"created_at",
						"disabled",
						"custom",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"username": bson.M{
							"bsonType":    "string",
							"minLength":   1,
							"description": "Unique login username",
						},
						"name": bson.M{
							"bsonType": "string",
						},
						"email": bson.M{
							"bsonType": "string",
						},
						"street_address": bson.M{
							"bsonType": "string",
						},
						"postal_code": bson.M{
							"bsonType": "string",
						},
						"phone_number": bson.M{
							"bsonType": "string",
						},
						"lts_member": bson.M{
							"bsonType": "bool",
						},
						"level": bson.M{
							"bsonType":    "string",
							"enum":        bson.A{"user", "admin", "owner"},
							"description": "Authorization role",
						},
						"password": bson.M{
							"bsonType":    "string",
							"description": "Bcrypt password hash (empty while pending activation)",
						},
						"created_at": bson.M{
							"bsonType": "date",
						},
						"disabled": bson.M{
							"bsonType": "bool",
						},
						"pending_activation": bson.M{
							"bsonType": "bool",
						},
						"two_factor_enabled": bson.M{
							"bsonType": "bool",
						},
						"two_factor_enabled_at": bson.M{
							"bsonType": bson.A{"date", "null"},
						},
						"totp_secret": bson.M{
							"bsonType":    "string",
							"description": "Base32-encoded TOTP secret",
						},
						"totp_last_used_step": bson.M{
							"bsonType":    bson.A{"int", "long"},
							"minimum":     0,
							"description": "Last accepted 30-second TOTP time step for replay protection",
						},
						"recovery_code_hashes": bson.M{
							"bsonType": bson.A{"array", "null"},
							"items": bson.M{
								"bsonType": "string",
								"pattern":  "^[0-9a-f]{64}$",
							},
							"description": "SHA-256 hashes of unused single-use recovery codes",
						},
						"custom": bson.M{
							"bsonType": "array",
							"items": bson.M{
								"bsonType":             "object",
								"additionalProperties": false,
								"required":             bson.A{"name", "value"},
								"properties": bson.M{
									"name": bson.M{
										"bsonType":  "string",
										"minLength": 1,
									},
									"value": bson.M{
										"bsonType": "string",
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "auth_tokens",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "AuthToken",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"token_hash",
						"username",
						"purpose",
						"created_at",
						"expires_at",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"token_hash": bson.M{
							"bsonType":    "string",
							"pattern":     "^[0-9a-f]{64}$",
							"description": "Lowercase hex SHA-256 hash of the single-use token",
						},
						"username": bson.M{
							"bsonType":  "string",
							"minLength": 1,
						},
						"purpose": bson.M{
							"bsonType": "string",
							"enum": bson.A{
								string(tokenPurposeActivation),
								string(tokenPurposePasswordReset),
								string(tokenPurposeTwoFactorSetup),
								string(tokenPurposeTwoFactorLogin),
							},
						},
						"totp_secret": bson.M{
							"bsonType":    "string",
							"description": "Pending Base32-encoded TOTP secret during 2FA setup",
						},
						"failed_attempts": nonNegativeIntSchema("Number of failed verification attempts for a 2FA token"),
						"created_at": bson.M{
							"bsonType": "date",
						},
						"expires_at": bson.M{
							"bsonType": "date",
						},
						"used_at": bson.M{
							"bsonType": bson.A{"date", "null"},
						},
					},
				},
			},
		},
		{
			name: "sessions",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "Session",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"token_hash",
						"username",
						"created_at",
						"expires_at",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"token_hash": bson.M{
							"bsonType":    "string",
							"pattern":     "^[0-9a-f]{64}$",
							"description": "Lowercase hex SHA-256 hash of the opaque session token",
						},
						"username": bson.M{
							"bsonType":  "string",
							"minLength": 1,
						},
						"created_at": bson.M{
							"bsonType": "date",
						},
						"expires_at": bson.M{
							"bsonType": "date",
						},
					},
				},
			},
		},
		{
			name: "courts",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "Court",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"name",
						"booking_text",
						"max_booking_length",
						"max_bookings",
						"cancellation_period",
						"week_days_open",
						"week_days_close",
						"saturday_open",
						"saturday_close",
						"sunday_open",
						"sunday_close",
						"created_at",
						"group",
						"hour_precision",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"name": bson.M{
							"bsonType":  "string",
							"minLength": 1,
						},
						"booking_text": bson.M{
							"bsonType": "string",
						},
						"max_booking_length":  nonNegativeIntSchema("Maximum booking length in hours"),
						"max_bookings":        nonNegativeIntSchema("Maximum concurrent future bookings per user"),
						"cancellation_period": nonNegativeIntSchema("Minimum hours before start required for user cancellation"),
						"week_days_open":      minutesOfDaySchema("Weekday opening time in minutes from midnight"),
						"week_days_close":     minutesOfDaySchema("Weekday closing time in minutes from midnight"),
						"saturday_open":       minutesOfDaySchema("Saturday opening time in minutes from midnight"),
						"saturday_close":      minutesOfDaySchema("Saturday closing time in minutes from midnight"),
						"sunday_open":         minutesOfDaySchema("Sunday opening time in minutes from midnight"),
						"sunday_close":        minutesOfDaySchema("Sunday closing time in minutes from midnight"),
						"created_at": bson.M{
							"bsonType": "date",
						},
						"group": bson.M{
							"bsonType": "string",
						},
						"targets": bson.M{
							"bsonType": "array",
							"items": bson.M{
								"bsonType": "objectId",
							},
						},
						"hour_precision": bson.M{
							"bsonType": "bool",
						},
					},
				},
			},
		},
		{
			name: "court_closures",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "CourtClosure",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"court_ids",
						"start_date",
						"created_at",
						"updated_at",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"court_ids": bson.M{
							"bsonType": "array",
							"minItems": 1,
							"items": bson.M{
								"bsonType": "objectId",
							},
							"description": "One or more court IDs affected by this closure",
						},
						"start_date": bson.M{
							"bsonType":    "string",
							"pattern":     "^\\d{4}-\\d{2}-\\d{2}$",
							"description": "Inclusive closure start date (YYYY-MM-DD in Europe/Helsinki)",
						},
						"end_date": bson.M{
							"bsonType":    bson.A{"string", "null"},
							"pattern":     "^\\d{4}-\\d{2}-\\d{2}$",
							"description": "Inclusive closure end date (YYYY-MM-DD in Europe/Helsinki), or null if open-ended",
						},
						"created_at": bson.M{
							"bsonType": "date",
						},
						"updated_at": bson.M{
							"bsonType": "date",
						},
					},
				},
			},
		},
		{
			name: "bookings",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "Booking",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"username",
						"title",
						"court_id",
						"begin",
						"end",
						"created_at",
						"weekday",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"username": bson.M{
							"bsonType":  "string",
							"minLength": 1,
						},
						"title": bson.M{
							"bsonType": "string",
						},
						"custom_title": bson.M{
							"bsonType": "bool",
						},
						"court_id": bson.M{
							"bsonType": "objectId",
						},
						"begin": bson.M{
							"bsonType": "date",
						},
						"end": bson.M{
							"bsonType": "date",
						},
						"created_at": bson.M{
							"bsonType": "date",
						},
						"paid_at": bson.M{
							"bsonType": bson.A{"date", "null"},
						},
						"expires_at": bson.M{
							"bsonType": bson.A{"date", "null"},
						},
						"payment_type": bson.M{
							"bsonType": "string",
						},
						"weekday": bson.M{
							"bsonType":    bson.A{"int", "long"},
							"minimum":     -1,
							"maximum":     6,
							"description": "-1 for one-off bookings, 0 (Sunday) through 6 (Saturday) for weekly recurring bookings",
						},
						"parent": bson.M{
							"bsonType": bson.A{"objectId", "null"},
						},
						"cancellations": bson.M{
							"bsonType": "array",
							"items": bson.M{
								"bsonType":             "object",
								"additionalProperties": false,
								"required":             bson.A{"begin", "end"},
								"properties": bson.M{
									"begin": bson.M{
										"bsonType": "date",
									},
									"end": bson.M{
										"bsonType": "date",
									},
								},
							},
						},
						"extra_info": bson.M{
							"bsonType": "string",
						},
					},
				},
			},
		},
		{
			name: "settings",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "Settings",
					"bsonType":             "object",
					"additionalProperties": false,
					"required":             bson.A{"_id"},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"open_registration": bson.M{
							"bsonType": "bool",
						},
						"public_calendar": bson.M{
							"bsonType": "bool",
						},
						"user_details": bson.M{
							"bsonType": bson.A{"array", "null"},
							"items": bson.M{
								"bsonType":             "object",
								"additionalProperties": false,
								"required":             bson.A{"name", "type"},
								"properties": bson.M{
									"name": bson.M{
										"bsonType":  "string",
										"minLength": 1,
									},
									"type": bson.M{
										"bsonType":    bson.A{"int", "long", "double"},
										"enum":        bson.A{0, 1},
										"description": "0 for text field, 1 for select dropdown",
									},
									"options": bson.M{
										"bsonType": bson.A{"array", "null"},
										"items": bson.M{
											"bsonType": "string",
										},
									},
									"dependency": bson.M{
										"bsonType":             bson.A{"object", "null"},
										"additionalProperties": false,
										"required":             bson.A{"name", "value"},
										"properties": bson.M{
											"name": bson.M{
												"bsonType": "string",
											},
											"value": bson.M{
												"bsonType": "string",
											},
										},
									},
									"unique": bson.M{
										"bsonType": "bool",
									},
									"restricted": bson.M{
										"bsonType": "bool",
									},
								},
							},
						},
						"groups": bson.M{
							"bsonType": bson.A{"array", "null"},
							"items": bson.M{
								"bsonType":  "string",
								"minLength": 1,
							},
						},
						"help_text": bson.M{
							"bsonType": "string",
						},
						"privacy_policy": bson.M{
							"bsonType":             bson.A{"object", "null"},
							"additionalProperties": false,
							"properties": bson.M{
								"fi": bson.M{
									"bsonType":  "string",
									"maxLength": maxPrivacyPolicyLength,
								},
								"en": bson.M{
									"bsonType":  "string",
									"maxLength": maxPrivacyPolicyLength,
								},
							},
						},
						"system_name": bson.M{
							"bsonType":  "string",
							"maxLength": maxSystemNameLength,
						},
						"primary_color": bson.M{
							"bsonType": "string",
							"pattern":  "^(|#[0-9a-fA-F]{6})$",
						},
						"secondary_color": bson.M{
							"bsonType": "string",
							"pattern":  "^(|#[0-9a-fA-F]{6})$",
						},
						"logo_version": bson.M{
							"bsonType": "string",
						},
						"unique": bson.M{
							"bsonType": "bool",
						},
						"restricted": bson.M{
							"bsonType": "bool",
						},
					},
				},
			},
		},
		{
			name: "assets",
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "Asset",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"content_type",
						"data",
						"hash",
						"updated_at",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType":  "string",
							"minLength": 1,
						},
						"content_type": bson.M{
							"bsonType": "string",
							"pattern":  "^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+$",
						},
						"data": bson.M{
							"bsonType": "binData",
						},
						"hash": bson.M{
							"bsonType": "string",
							"pattern":  "^[0-9a-f]+$",
						},
						"updated_at": bson.M{
							"bsonType": "date",
						},
					},
				},
			},
		},
		{
			name: emailSettingsCollectionName,
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "EmailSettings",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"host",
						"port",
						"username",
						"encrypted_password",
						"from",
						"tls_mode",
						"updated_at",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "string",
							"enum":     bson.A{smtpSettingsDocID},
						},
						"host": bson.M{
							"bsonType":  "string",
							"maxLength": maxSMTPHostLength,
						},
						"port": bson.M{
							"bsonType": "string",
							"pattern":  "^(|[0-9]{1,5})$",
						},
						"username": bson.M{
							"bsonType":  "string",
							"maxLength": maxSMTPFieldLength,
						},
						"encrypted_password": bson.M{
							"bsonType":  "string",
							"maxLength": maxEncryptedPasswordLength,
						},
						"from": bson.M{
							"bsonType":  "string",
							"maxLength": maxSMTPFieldLength,
						},
						"tls_mode": bson.M{
							"bsonType": "string",
							"enum":     bson.A{"", "starttls", "tls", "none"},
						},
						"updated_at": bson.M{
							"bsonType": "date",
						},
					},
				},
			},
		},
		{
			name: auditLogCollectionName,
			validator: bson.M{
				"$jsonSchema": bson.M{
					"title":                "AuditLogEntry",
					"bsonType":             "object",
					"additionalProperties": false,
					"required": bson.A{
						"_id",
						"timestamp",
						"user_agent",
						"ip_address",
						"user_id",
						"category",
						"action",
						"asset_id",
						"status",
						"message",
					},
					"properties": bson.M{
						"_id": bson.M{
							"bsonType": "objectId",
						},
						"timestamp": bson.M{
							"bsonType": "date",
						},
						"user_agent": bson.M{
							"bsonType": "string",
						},
						"ip_address": bson.M{
							"bsonType": "string",
						},
						"user_id": bson.M{
							"bsonType": "string",
						},
						"category": bson.M{
							"bsonType": "string",
							"enum": bson.A{
								string(AuditCategoryUser),
								string(AuditCategoryCourt),
								string(AuditCategoryCourtCategory),
								string(AuditCategoryBooking),
								string(AuditCategoryOrg),
							},
						},
						"action": bson.M{
							"bsonType": "string",
							"enum": bson.A{
								string(AuditActionLogin),
								string(AuditActionLogout),
								string(AuditActionCreate),
								string(AuditActionUpdate),
								string(AuditActionDelete),
								string(AuditActionMove),
							},
						},
						"asset_id": bson.M{
							"bsonType": "string",
						},
						"status": bson.M{
							"bsonType": "string",
							"enum": bson.A{
								string(AuditStatusAllowed),
								string(AuditStatusDenied),
							},
						},
						"message": bson.M{
							"bsonType":  "string",
							"minLength": 1,
						},
					},
				},
			},
		},
	}
}

func isNamespaceExistsError(err error) bool {
	var serverErr mongo.ServerError
	return errors.As(err, &serverErr) && serverErr.HasErrorCode(mongoErrNamespaceExists)
}

func applyCollectionValidator(ctx context.Context, db *mongo.Database, colName string, validator bson.M) error {
	cmd := bson.D{
		{Key: "collMod", Value: colName},
		{Key: "validator", Value: validator},
		{Key: "validationLevel", Value: schemaValidationLevel},
		{Key: "validationAction", Value: schemaValidationAction},
	}
	return db.RunCommand(ctx, cmd).Err()
}

func ensureValidators(ctx context.Context, db *mongo.Database) error {
	existingNames, err := db.ListCollectionNames(ctx, bson.D{})
	if err != nil {
		return fmt.Errorf("list collections: %w", err)
	}
	existing := make(map[string]bool, len(existingNames))
	for _, name := range existingNames {
		existing[name] = true
	}

	for _, spec := range collectionSchemas() {
		if !existing[spec.name] {
			createOpts := options.CreateCollection().
				SetValidator(spec.validator).
				SetValidationLevel(schemaValidationLevel).
				SetValidationAction(schemaValidationAction)
			err := db.CreateCollection(ctx, spec.name, createOpts)
			if err == nil {
				continue
			}
			if !isNamespaceExistsError(err) {
				return fmt.Errorf("create collection %s with validator: %w", spec.name, err)
			}
		}

		if err := applyCollectionValidator(ctx, db, spec.name, spec.validator); err != nil {
			return fmt.Errorf("apply validator to collection %s: %w", spec.name, err)
		}
	}

	return nil
}
