# Backend Modernization & Dev Stack Upgrade Plan

Upgrade the `lts-booking` Go backend and development stack to MongoDB 9 and Go 1.27, replace unmaintained/outdated dependencies, leverage Go 1.22+ `net/http` routing enhancements, split the monolithic `main.go` into cohesive modules, optimize MongoDB indexes, achieve >= 80% backend test coverage, and add Go testing, linting, and vulnerability scanning to GitHub Actions CI.

## Target Stack

- **Database**: MongoDB 9 (`mongo:9` with `mongosh`)
- **Language / Runtime**: Go `1.27.4` (latest stable 1.27 release)
- **Go Dependencies**:
  - `go.mongodb.org/mongo-driver/v2` (`v2.10.1`) — replacing unmaintained `gopkg.in/mgo.v2`
  - `github.com/gorilla/sessions` (`v1.4.0`) — latest release using stdlib `r.Context()`, dropping deprecated `github.com/gorilla/context`
  - `golang.org/x/crypto` (`v0.59.0`) — latest `bcrypt` and `acme/autocert`
- **Routing**: Standard library `http.ServeMux` (Go 1.22+ method-aware routing patterns, explicit `http.NewServeMux()`, zero third-party router dependencies)
- **Quality & Security Tooling**:
  - `go test -race -cover` with >= 80% backend statement coverage enforced in CI (backed by MongoDB 9)
  - `golangci-lint` (v2) with `.golangci.yml`
  - `govulncheck` for known Go standard library & module vulnerability scanning

## Milestones & Checklist

- [x] **1. Upgrade Dev Stack to Go 1.27.4 & MongoDB 9**
  - Upgrade `go.mod` to Go `1.27.4`.
  - Upgrade `Dockerfile` (from EOL Ubuntu 20.04 + Go 1.24.3) and `Dockerfile.dev` (from `golang:1.24-bookworm`) to `golang:1.27.4-trixie`, copying all Go source files cleanly.
  - Upgrade `docker-compose.yml` from `mongo:4.4.17` (`mongo` shell) to `mongo:9` (`mongosh` CLI).
  - Update `mock-data/seed.js` for `mongosh` compatibility (`countDocuments()` instead of deprecated `count()`).
  - Update `.dockerignore` for plan/test files.

- [x] **2. Upgrade & Replace Go Dependencies (`mongo-driver/v2`, `gorilla/sessions`, `x/crypto`)**
  - Replace unmaintained `gopkg.in/mgo.v2` with official `go.mongodb.org/mongo-driver/v2` (`v2.10.1`).
  - Upgrade `github.com/gorilla/sessions` to `v1.4.0` and remove deprecated `github.com/gorilla/context` (`context.ClearHandler`).
  - Upgrade `golang.org/x/crypto` to `v0.59.0`.
  - Handle `mgo` -> `mongo-driver/v2` behavioral differences carefully (`mongo.ErrNoDocuments`, `MatchedCount`/`DeletedCount` checks, `bson.ObjectID`, `MONGO_URL` URI normalization and database name extraction).

- [x] **3. Split `main.go`, Adopt Go 1.22+ Routing Enhancements & Fix Backend Bugs**
  - Split monolithic `main.go` into cohesive `.go` files:
    - `main.go` (entrypoint, config, server startup & shutdown)
    - `server.go` (`Server` struct without globals, `http.NewServeMux()` with Go 1.22+ method patterns, JSON/auth middleware)
    - `models.go` (domain models & request/response types)
    - `db.go` (MongoDB connection & index management)
    - `auth.go` (password hashing, sessions, signup/login/logout/session handlers)
    - `users.go` (user CRUD, profile update, password update, disabled flag, CSV export)
    - `courts.go` (court CRUD handlers)
    - `bookings.go` (booking queries, availability checks, booking creation, cancellation, payment/expiry)
    - `settings.go` (settings retrieval, group validation, settings updates)
  - Adopt Go 1.22+ `http.ServeMux` enhancements: explicit `http.NewServeMux()`, method-specific route patterns (`POST /api/...`, `GET /api/users_csv`, `GET /app/`, `GET /`), and `404` fallback for unknown `/api/` routes.
  - Fix backend bugs discovered during audit:
    - `updateUserHandler`: pass target `reqUsername` (not admin's own username) to `checkUniqueField`, skip empty unique values, and save session only after DB update succeeds.
    - `usersCsvHandler`: always emit a cell (empty string when missing) for every configured custom field so CSV columns stay aligned, and check `csvWriter.Error()`.
    - `bookHandler`: reject zero-duration (`begin == end`) bookings (`!begin.Before(end)`).
    - `myHandler` / request parsing: parse `Content-Type` media type via `mime.ParseMediaType` (accepting `; charset=utf-8`), allow empty JSON bodies, and avoid runtime panics on invalid/missing field types.
    - `updateSettingsHandler`: guard against empty `$set` updates.
    - `CustomUserDetail`: add explicit `bson:"restricted"` tag.
    - `saveSession` / `logoutHandler`: check and handle `sess.Save` errors; support configurable `SESSION_SECRET` env var with safe cookie defaults.
    - `signupHandler` / `saveCourtHandler`: handle `mongo.IsDuplicateKeyError` cleanly.

- [x] **4. Optimize MongoDB Indexes**
  - `users`: unique `{ username: 1 }`; compound multikey `{ "custom.name": 1, "custom.value": 1 }` for unique custom field validation.
  - `courts`: unique `{ name: 1 }`; compound `{ group: 1, name: 1 }` matching `courtsHandler` sort order.
  - `bookings`:
    - `{ court_id: 1, begin: 1, end: 1 }` for `isCourtBooked` overlap checks and court-filtered calendar queries.
    - `{ username: 1, begin: 1, court_id: 1 }` for user booking listings (sorted by `begin`) and max-future-bookings count checks.
    - `{ begin: 1, end: 1 }` for general date-range booking queries and `begin` sorting.
    - `{ weekday: 1, end: 1 }` for recurring weekly booking queries (`$or` branch and `booking_type: "weekly"`).
    - Sparse `{ parent: 1 }` (`sparse: true`) for linked-court child booking updates and cancellations.
  - Verify indexes are created idempotently on startup and exercised properly on MongoDB 9 (`explain()` verified `IXSCAN` across all key queries).

- [x] **5. Backend Test Suite (>= 80% Coverage)**
  - Build isolated test harness (`testutil_test.go`) running against MongoDB 9.
  - Add thorough unit and HTTP integration tests across `auth_test.go`, `users_test.go`, `courts_test.go`, `bookings_test.go`, `settings_test.go`, and `server_test.go` (including regression tests for all fixed bugs, routing method enforcement, permissions, linked/recurring bookings, cancellations, CSV export, and index creation).
  - Verify `go test -race -cover ./...` passes with >= 80% total statement coverage (achieved `84.8%`).

- [x] **6. Linting, Vulnerability Scanning & GitHub Actions CI**
  - Add `.golangci.yml` (golangci-lint v2 configuration) and fix all lint findings (`0 issues`).
  - Run `govulncheck ./...` and verify zero vulnerabilities (`No vulnerabilities found`).
  - Update `.github/workflows/ci.yml` to add backend CI jobs:
    - Go test suite against `mongo:9` service container with `-race` and >= 80% coverage threshold enforcement.
    - `golangci-lint` check.
    - `govulncheck` vulnerability check.
  - Update `README.md` with backend stack, testing, linting, and MongoDB 9 upgrade notes.

- [x] **7. Full End-to-End Verification**
  - Run Go tests (`-race` + coverage check >= 80%, `84.8%`), `golangci-lint` (`0 issues`), and `govulncheck` (`No vulnerabilities found`).
  - Verify both prod (`Dockerfile`) and dev (`Dockerfile.dev`) images build cleanly on `golang:1.27.4-trixie`.
  - Run `docker compose up --build` (MongoDB 9 + seeding + Go 1.27.4 backend + Vite frontend) and verify full Playwright E2E suite (7/7 passed) and frontend checks (Oxfmt, Oxlint, TypeScript, Vitest 30/30, Vite build) pass cleanly.
  - Push all commits and verify GitHub Actions CI passes on the branch.
