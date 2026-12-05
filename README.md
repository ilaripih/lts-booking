# lts-booking

Court booking system for Lappeenrannan Tennisseura Ry.

## Development Quick Start

Start MongoDB 9 (with automatic mock data seeding), the Go 1.27 backend (with live reload via [Air](https://github.com/air-verse/air)), and the Vite + React 19 + MUI 9 frontend with a single command:

```bash
docker compose up --build
```

Then open http://localhost:8080 (or http://localhost:8080/login) in your browser. Edits to Go backend files and frontend files under `app/` automatically reload without restarting the stack.

### Seeded Mock Accounts

| Role  | Username | Password      | Notes                                   |
| ----- | -------- | ------------- | --------------------------------------- |
| Owner | `owner`  | `owner123`    | Full admin access + admin role control  |
| Admin | `admin`  | `admin123`    | Full admin access                       |
| User  | `matti`  | `password123` | Complete profile + bookings             |
| User  | `liisa`  | `password123` | Complete profile + bookings             |
| User  | `pekka`  | `password123` | Incomplete profile                      |
| User  | `vanha`  | `password123` | Disabled account                        |

To reset the database back to fresh mock data (also required when upgrading from an older MongoDB volume):

```bash
docker compose down -v
docker compose up --build
```

## Backend Stack

- **Go 1.27** (`go 1.27.4`) with standard library `net/http` (`http.ServeMux` method-aware routing)
- **MongoDB 9** via the official `go.mongodb.org/mongo-driver/v2` driver with `$jsonSchema` collection validators and optimized compound & sparse indexes
- **Sessions & Crypto**: MongoDB-backed server-side sessions (opaque SHA-256-hashed cookies with TTL indexes and immediate revocation) and `golang.org/x/crypto`

### Permission Levels & Production Owner Migration

Users have one of three roles: `user`, `admin`, or `owner`. Owners have all admin permissions, can promote users to `admin` or demote admins to `user`, and cannot be modified by admins.

On startup, the backend automatically updates the MongoDB `users` `$jsonSchema` validator via `collMod` to allow the `owner` level. To promote an existing administrator to `owner` in production after deploying, run in `mongosh`:

```js
db.users.updateOne({ username: "<admin-username>" }, { $set: { level: "owner" } });
```

### Email (SMTP & Dev Mode)

Account activation and password reset emails are sent via SMTP when `SMTP_HOST` is configured. When `SMTP_HOST` is unset (such as in the default `docker compose` dev setup), outgoing emails — including activation and password reset links — are printed directly to the backend stdout.

| Environment Variable   | Default                                     | Description                                                        |
| ---------------------- | ------------------------------------------- | ------------------------------------------------------------------ |
| `LTS_BOOKING_BASE_URL` | `https://<LTS_BOOKING_DOMAIN>` or request   | Public base URL used for activation and password reset links       |
| `SMTP_HOST`            | *(unset — prints to stdout)*                | SMTP server hostname                                               |
| `SMTP_PORT`            | `587`                                       | SMTP server port                                                   |
| `SMTP_USERNAME`        | *(unset)*                                   | Optional SMTP authentication username                              |
| `SMTP_PASSWORD`        | *(unset)*                                   | Optional SMTP authentication password                              |
| `SMTP_FROM`            | `noreply@<LTS_BOOKING_DOMAIN>` or localhost | Sender address (e.g. `LTS Ajanvaraus <noreply@example.fi>`)        |
| `SMTP_TLS`             | `tls` on port `465`, otherwise `starttls`   | TLS mode: `starttls`, `tls` (implicit TLS/SMTPS), or `none`        |
| `TRUSTED_PROXIES`      | Loopback + private CIDRs (HTTP proxy mode), none (direct TLS) | Comma-separated proxy IPs/CIDRs allowed to supply `X-Forwarded-For` / `X-Real-IP` (`none` to disable) |

### Backend Tests, Linting & Security Checks

Run the backend test suite (requires a running MongoDB 9 instance, configurable via `TEST_MONGO_URL`):

```bash
TEST_MONGO_URL=mongodb://127.0.0.1:27017/lts-booking-test go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```

Run linting and vulnerability scanning:

```bash
golangci-lint run ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

## Frontend Stack (`app/`)

- **Vite 8** + **React 19** + **TypeScript 7**
- **MUI 9** (`@mui/material`, `@mui/icons-material`, `@mui/x-data-grid` MIT, `@mui/x-date-pickers` MIT)
- **Oxc Toolchain**: Oxc React Compiler (`@vitejs/plugin-react` + `oxc-transform-react`), Oxlint (with React Compiler & type-aware rules via `oxlint-tsgolint`), and Oxfmt
