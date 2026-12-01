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
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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

	sharedTestDBOnce sync.Once
	sharedTestDB     *mongo.Database
	sharedTestDBErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedTestDB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = sharedTestDB.Drop(ctx)
		cancel()
	}
	if sharedMongoClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = sharedMongoClient.Disconnect(ctx)
		cancel()
	}
	os.Exit(code)
}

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

func getSharedTestDB(t *testing.T) *mongo.Database {
	t.Helper()

	client := getTestMongoClient(t)
	sharedTestDBOnce.Do(func() {
		dbName := randomDBName(t)
		db := client.Database(dbName)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := ensureValidators(ctx, db); err != nil {
			sharedTestDBErr = err
			return
		}
		if err := ensureIndexes(ctx, db); err != nil {
			sharedTestDBErr = err
			return
		}
		sharedTestDB = db
	})
	if sharedTestDBErr != nil {
		t.Fatalf("initialize shared test database: %v", sharedTestDBErr)
	}
	return sharedTestDB
}

func clearTestCollections(ctx context.Context, db *mongo.Database) error {
	for _, spec := range collectionSchemas() {
		if _, err := db.Collection(spec.name).DeleteMany(ctx, bson.M{}); err != nil {
			return err
		}
	}
	return nil
}

type recordingEmailSender struct {
	mu       sync.Mutex
	messages []EmailMessage
	failErr  error
}

func (r *recordingEmailSender) Send(_ context.Context, msg EmailMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failErr != nil {
		return r.failErr
	}
	r.messages = append(r.messages, msg)
	return nil
}

func (r *recordingEmailSender) all() []EmailMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]EmailMessage, len(r.messages))
	copy(out, r.messages)
	return out
}

func (r *recordingEmailSender) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = nil
}

func (r *recordingEmailSender) last(t *testing.T) EmailMessage {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.messages) == 0 {
		t.Fatalf("expected at least one sent email, got 0")
	}
	return r.messages[len(r.messages)-1]
}

var testTokenLinkPattern = regexp.MustCompile(`https?://[^\s]+`)

func extractTokenFromEmail(t *testing.T, msg EmailMessage) string {
	t.Helper()
	rawLink := testTokenLinkPattern.FindString(msg.Body)
	if rawLink == "" {
		t.Fatalf("no URL found in email body:\n%s", msg.Body)
	}
	parsed, err := url.Parse(rawLink)
	if err != nil {
		t.Fatalf("parse email URL %q: %v", rawLink, err)
	}
	tok := parsed.Query().Get("token")
	if tok == "" {
		t.Fatalf("no token query param in URL %q", rawLink)
	}
	return tok
}

type testEnv struct {
	t      *testing.T
	db     *mongo.Database
	srv    *Server
	ts     *httptest.Server
	loc    *time.Location
	appDir string
	mailer *recordingEmailSender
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

	db := getSharedTestDB(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := clearTestCollections(ctx, db); err != nil {
		t.Fatalf("clearTestCollections: %v", err)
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

	mailer := &recordingEmailSender{}
	srv := NewServer(db, []byte("test-session-secret-key"), loc, appDir)
	srv.bcryptCost = bcrypt.MinCost
	srv.mailer = mailer
	srv.baseURL = "https://booking.example.fi"

	ts := httptest.NewServer(srv.Routes())

	t.Cleanup(func() {
		ts.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		if err := clearTestCollections(cleanCtx, db); err != nil {
			t.Errorf("clearTestCollections cleanup: %v", err)
		}
	})

	return &testEnv{
		t:      t,
		db:     db,
		srv:    srv,
		ts:     ts,
		loc:    loc,
		appDir: appDir,
		mailer: mailer,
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
