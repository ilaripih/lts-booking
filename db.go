package main

import (
	"context"
	"net/url"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	defaultMongoURI = "mongodb://localhost:27017/lts-booking"
	defaultDBName   = "lts-booking"
)

func parseMongoURI(rawURI string) (string, string, error) {
	if rawURI == "" {
		rawURI = defaultMongoURI
	} else if !strings.Contains(rawURI, "://") {
		rawURI = "mongodb://" + rawURI
	}

	parsed, err := url.Parse(rawURI)
	if err != nil {
		return "", "", err
	}

	dbName := strings.TrimPrefix(parsed.Path, "/")
	if dbName == "" {
		dbName = defaultDBName
	}
	return rawURI, dbName, nil
}

func connectMongo(ctx context.Context, rawURI string) (*mongo.Client, *mongo.Database, error) {
	mongoURI, dbName, err := parseMongoURI(rawURI)
	if err != nil {
		return nil, nil, err
	}

	client, err := mongo.Connect(options.Client().ApplyURI(mongoURI))
	if err != nil {
		return nil, nil, err
	}

	if err := client.Ping(ctx, nil); err != nil {
		_ = client.Disconnect(ctx)
		return nil, nil, err
	}

	return client, client.Database(dbName), nil
}

func ensureIndexes(ctx context.Context, db *mongo.Database) error {
	indexes := map[string][]mongo.IndexModel{
		"users": {
			// Primary lookup & uniqueness constraint for authentication and profile operations.
			{
				Keys:    bson.D{{Key: "username", Value: 1}},
				Options: options.Index().SetUnique(true),
			},
			// Optimizes cursor-paginated user listings sorted by (name, username).
			{
				Keys: bson.D{
					{Key: "name", Value: 1},
					{Key: "username", Value: 1},
				},
			},
			// Optimizes cursor-paginated user listings sorted by (created_at, username).
			{
				Keys: bson.D{
					{Key: "created_at", Value: -1},
					{Key: "username", Value: -1},
				},
			},
			// Multikey compound index for unique custom field validation ($elemMatch on custom.name + custom.value).
			{
				Keys: bson.D{
					{Key: "custom.name", Value: 1},
					{Key: "custom.value", Value: 1},
				},
			},
			// Non-unique index to speed up email lookups for password reset requests.
			{
				Keys: bson.D{{Key: "email", Value: 1}},
			},
		},
		"auth_tokens": {
			// Unique lookup by SHA-256 hash of single-use activation and password reset tokens.
			{
				Keys:    bson.D{{Key: "token_hash", Value: 1}},
				Options: options.Index().SetUnique(true),
			},
			// Optimizes invalidation/cleanup of prior tokens for a user and purpose.
			{
				Keys: bson.D{
					{Key: "username", Value: 1},
					{Key: "purpose", Value: 1},
				},
			},
			// Automatically garbage-collects expired tokens.
			{
				Keys:    bson.D{{Key: "expires_at", Value: 1}},
				Options: options.Index().SetExpireAfterSeconds(0),
			},
		},
		"sessions": {
			// Unique lookup by SHA-256 hash of opaque session tokens.
			{
				Keys:    bson.D{{Key: "token_hash", Value: 1}},
				Options: options.Index().SetUnique(true),
			},
			// Optimizes revoking all active sessions for a user on disable, delete, or password change/reset.
			{
				Keys: bson.D{{Key: "username", Value: 1}},
			},
			// Automatically garbage-collects expired sessions.
			{
				Keys:    bson.D{{Key: "expires_at", Value: 1}},
				Options: options.Index().SetExpireAfterSeconds(0),
			},
		},
		"courts": {
			// Enforces unique court names.
			{
				Keys:    bson.D{{Key: "name", Value: 1}},
				Options: options.Index().SetUnique(true),
			},
			// Matches courtsHandler sort order ({group: 1, name: 1}) to avoid in-memory sorting.
			{
				Keys: bson.D{
					{Key: "group", Value: 1},
					{Key: "name", Value: 1},
				},
			},
		},
		"court_closures": {
			// Multikey index for court-scoped lookups (booking checks, statistics, deleteCourt cleanup).
			{
				Keys: bson.D{
					{Key: "court_ids", Value: 1},
					{Key: "start_date", Value: 1},
					{Key: "end_date", Value: 1},
				},
			},
			// Optimizes date-range queries across all courts (Calendar page).
			{
				Keys: bson.D{
					{Key: "start_date", Value: 1},
					{Key: "end_date", Value: 1},
				},
			},
		},
		"bookings": {
			// Optimizes isCourtBooked overlap checks and court-filtered booking queries.
			{
				Keys: bson.D{
					{Key: "court_id", Value: 1},
					{Key: "begin", Value: 1},
					{Key: "end", Value: 1},
				},
			},
			// Optimizes cursor-paginated court-filtered booking listings (All Bookings) sorted by (begin, _id).
			{
				Keys: bson.D{
					{Key: "court_id", Value: 1},
					{Key: "begin", Value: -1},
					{Key: "_id", Value: -1},
				},
			},
			// Optimizes user booking listings (sorted by begin) and future max-bookings counts per court.
			{
				Keys: bson.D{
					{Key: "username", Value: 1},
					{Key: "begin", Value: 1},
					{Key: "court_id", Value: 1},
				},
			},
			// Optimizes cursor-paginated user-scoped booking listings (My Bookings & User Details) sorted by (begin, _id).
			{
				Keys: bson.D{
					{Key: "username", Value: 1},
					{Key: "begin", Value: -1},
					{Key: "_id", Value: -1},
				},
			},
			// Optimizes date-range queries (Calendar & All Bookings) and satisfies sort on begin.
			{
				Keys: bson.D{
					{Key: "begin", Value: 1},
					{Key: "end", Value: 1},
				},
			},
			// Optimizes cursor-paginated bookings queries sorted by (begin, _id) without in-memory sorting.
			{
				Keys: bson.D{
					{Key: "begin", Value: -1},
					{Key: "_id", Value: -1},
				},
			},
			// Optimizes recurring weekly booking queries ($or branch in calendar and booking_type=weekly).
			{
				Keys: bson.D{
					{Key: "weekday", Value: 1},
					{Key: "end", Value: 1},
				},
			},
			// Sparse index for linked-court child booking lookups, cancellations, and payment updates.
			{
				Keys:    bson.D{{Key: "parent", Value: 1}},
				Options: options.Index().SetSparse(true),
			},
		},
		auditLogCollectionName: {
			// Automatically expires audit log entries after 365 days.
			{
				Keys:    bson.D{{Key: "timestamp", Value: 1}},
				Options: options.Index().SetExpireAfterSeconds(auditLogRetentionSecs),
			},
			// Optimizes cursor-paginated audit log listings sorted by (timestamp, _id).
			{
				Keys: bson.D{
					{Key: "timestamp", Value: -1},
					{Key: "_id", Value: -1},
				},
			},
			// Optimizes user-filtered cursor-paginated audit log queries.
			{
				Keys: bson.D{
					{Key: "user_id", Value: 1},
					{Key: "timestamp", Value: -1},
					{Key: "_id", Value: -1},
				},
			},
			// Optimizes category-filtered cursor-paginated audit log queries.
			{
				Keys: bson.D{
					{Key: "category", Value: 1},
					{Key: "timestamp", Value: -1},
					{Key: "_id", Value: -1},
				},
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
