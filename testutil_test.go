package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"golang.org/x/crypto/bcrypt"
)

var (
	sharedMongoOnce   sync.Once
	sharedMongoClient *mongo.Client
	sharedMongoErr    error
)

func getTestMongoClient(t *testing.T) *mongo.Client {
	t.Helper()

	sharedMongoOnce.Do(func() {
		uri := os.Getenv("TEST_MONGO_URL")
		if uri == "" {
			uri = "mongodb://127.0.0.1:27017/lts-booking-test"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		sharedMongoClient, _, sharedMongoErr = connectMongo(ctx, uri)
	})
	if sharedMongoErr != nil {
		t.Fatalf("failed to connect to test MongoDB (set TEST_MONGO_URL): %v", sharedMongoErr)
	}
	return sharedMongoClient
}

type testEnv struct {
	t      *testing.T
	db     *mongo.Database
	srv    *Server
	ts     *httptest.Server
	loc    *time.Location
	appDir string
}

func randomDBName(t *testing.T) string {
	t.Helper()
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "lts_test_" + hex.EncodeToString(buf[:])
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	client := getTestMongoClient(t)
	dbName := randomDBName(t)
	db := client.Database(dbName)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := ensureIndexes(ctx, db); err != nil {
		t.Fatalf("ensureIndexes: %v", err)
	}

	loc, err := time.LoadLocation("Europe/Helsinki")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}

	appDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(appDir, "index.html"), []byte("<html><body>LTS Booking</body></html>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "asset.txt"), []byte("static-asset-content"), 0o600); err != nil {
		t.Fatalf("write asset.txt: %v", err)
	}

	srv := NewServer(db, []byte("test-session-secret-key"), loc, appDir)
	srv.bcryptCost = bcrypt.MinCost

	ts := httptest.NewServer(srv.Routes())

	t.Cleanup(func() {
		ts.Close()
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		if err := db.Drop(dropCtx); err != nil {
			t.Errorf("drop test database %s: %v", dbName, err)
		}
	})

	return &testEnv{
		t:      t,
		db:     db,
		srv:    srv,
		ts:     ts,
		loc:    loc,
		appDir: appDir,
	}
}

type testClient struct {
	t    *testing.T
	base string
	http *http.Client
}

func (e *testEnv) newClient() *testClient {
	e.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatalf("cookiejar.New: %v", err)
	}
	return &testClient{
		t:    e.t,
		base: e.ts.URL,
		http: &http.Client{Jar: jar},
	}
}

type testResponse struct {
	StatusCode int
	Header     http.Header
}

func (c *testClient) do(method, path string, body io.Reader, contentType string) (testResponse, string) {
	c.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, c.base+path, body)
	if err != nil {
		c.t.Fatalf("NewRequest: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("http.Do %s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("ReadAll: %v", err)
	}
	return testResponse{StatusCode: resp.StatusCode, Header: resp.Header}, string(raw)
}

func (c *testClient) postJSON(path string, payload any) (testResponse, string) {
	c.t.Helper()
	var buf bytes.Buffer
	if payload != nil {
		if err := json.NewEncoder(&buf).Encode(payload); err != nil {
			c.t.Fatalf("json.Encode: %v", err)
		}
	}
	return c.do(http.MethodPost, path, &buf, "application/json")
}

func (c *testClient) get(path string) (testResponse, string) {
	c.t.Helper()
	return c.do(http.MethodGet, path, nil, "")
}

func (c *testClient) login(username, password string) {
	c.t.Helper()
	resp, body := c.postJSON("/api/login", map[string]any{
		"username": username,
		"password": password,
	})
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("login(%q) failed with %d: %s", username, resp.StatusCode, body)
	}
}

func (e *testEnv) seedUser(u User, rawPassword string) {
	e.t.Helper()
	hash, err := e.srv.hashPassword(rawPassword)
	if err != nil {
		e.t.Fatalf("hashPassword: %v", err)
	}
	u.Password = hash
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now()
	}
	if u.Level == "" {
		u.Level = "user"
	}
	if u.Custom == nil {
		u.Custom = []CustomField{}
	}
	if _, err := e.db.Collection("users").InsertOne(context.Background(), &u); err != nil {
		e.t.Fatalf("seedUser(%s): %v", u.Username, err)
	}
}

func (e *testEnv) seedCourt(c Court) Court {
	e.t.Helper()
	if c.ID.IsZero() {
		c.ID = bson.NewObjectID()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now()
	}
	if c.Targets == nil {
		c.Targets = []bson.ObjectID{}
	}
	if _, err := e.db.Collection("courts").InsertOne(context.Background(), &c); err != nil {
		e.t.Fatalf("seedCourt(%s): %v", c.Name, err)
	}
	return c
}

func (e *testEnv) seedSettings(st Settings) {
	e.t.Helper()
	if st.ID.IsZero() {
		st.ID = bson.NewObjectID()
	}
	if _, err := e.db.Collection("settings").InsertOne(context.Background(), &st); err != nil {
		e.t.Fatalf("seedSettings: %v", err)
	}
}

func (e *testEnv) seedBooking(b Booking) Booking {
	e.t.Helper()
	if b.ID.IsZero() {
		b.ID = bson.NewObjectID()
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now()
	}
	if _, err := e.db.Collection("bookings").InsertOne(context.Background(), &b); err != nil {
		e.t.Fatalf("seedBooking: %v", err)
	}
	return b
}
