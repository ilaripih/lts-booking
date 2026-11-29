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
