# lts-booking

[![CI](https://img.shields.io/github/actions/workflow/status/ilaripih/lts-booking/ci.yml?branch=master&label=CI&logo=githubactions&logoColor=white)](https://github.com/ilaripih/lts-booking/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/ilaripih/lts-booking/codeql.yml?branch=master&label=CodeQL&logo=github&logoColor=white)](https://github.com/ilaripih/lts-booking/actions/workflows/codeql.yml)
[![Backend Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Filaripih%2Flts-booking%2Fbadges%2Fbackend-coverage.json)](https://github.com/ilaripih/lts-booking/actions/workflows/ci.yml)
[![Frontend Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Filaripih%2Flts-booking%2Fbadges%2Ffrontend-coverage.json)](https://github.com/ilaripih/lts-booking/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/ilaripih/lts-booking?label=Go&logo=go&logoColor=white)](go.mod)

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

- **Go 1.27** (`go 1.27.5`) with standard library `net/http` (`http.ServeMux` method-aware routing)
- **MongoDB 9** via the official `go.mongodb.org/mongo-driver/v2` driver with `$jsonSchema` collection validators and optimized compound & sparse indexes
- **Sessions & Crypto**: MongoDB-backed server-side sessions (opaque SHA-256-hashed cookies with TTL indexes and immediate revocation) and `golang.org/x/crypto`

### Permission Levels & Production Owner Migration

Users have one of three roles: `user`, `admin`, or `owner`. Owners have all admin permissions, can promote users to `admin` or demote admins to `user`, can configure whether the calendar is visible to unauthenticated visitors (private by default), and cannot be modified by admins.

On startup, the backend automatically updates the MongoDB `users` `$jsonSchema` validator via `collMod` to allow the `owner` level. To promote an existing administrator to `owner` in production after deploying, run in `mongosh`:

```js
db.users.updateOne({ username: "<admin-username>" }, { $set: { level: "owner" } });
```

If a sole `owner` loses access to both their authenticator app and recovery codes, disable their 2FA via `mongosh` and clear their sessions:

```js
db.users.updateOne(
  { username: "<owner-username>" },
  {
    $set: { two_factor_enabled: false },
    $unset: { two_factor_enabled_at: "", totp_secret: "", totp_last_used_step: "", recovery_code_hashes: "" }
  }
);
db.sessions.deleteMany({ username: "<owner-username>" });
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

## Production Deployment Behind Nginx

In production, run the application with [docker-compose.prod.yml](docker-compose.prod.yml) (which binds the Go server to `127.0.0.1:8081` by default) and terminate TLS in Nginx:

```bash
LTS_BOOKING_BASE_URL=https://booking.example.com \
  docker compose -f docker-compose.prod.yml up -d --build
```

Set `LTS_BOOKING_BASE_URL` to your public `https://` URL so activation/password-reset links and `Secure` session cookies always use HTTPS.

### Rate-Limit Zones (`/etc/nginx/conf.d/lts-booking-ratelimit.conf`)

Place the `limit_req_zone` definitions in Nginx's `http` context (for example, in `/etc/nginx/conf.d/lts-booking-ratelimit.conf` or inside `http { ... }` in `/etc/nginx/nginx.conf`):

```nginx
limit_req_zone $binary_remote_addr zone=lts_api:10m rate=120r/m;
limit_req_zone $binary_remote_addr zone=lts_login:10m rate=10r/m;
limit_req_zone $binary_remote_addr zone=lts_auth_sensitive:10m rate=5r/m;
```

### Site Configuration (`/etc/nginx/sites-available/booking.example.com`)

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name booking.example.com www.booking.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name booking.example.com www.booking.example.com;

    ssl_certificate /etc/letsencrypt/live/booking.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/booking.example.com/privkey.pem;
    include /etc/letsencrypt/options-ssl-nginx.conf;
    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    # Optional: enable a WAF such as ModSecurity if installed.
    # modsecurity on;
    # modsecurity_rules_file /etc/nginx/modsec/lts-booking.conf;

    client_max_body_size 1m;
    limit_req_status 429;

    # Inherited by all proxy locations below.
    proxy_http_version    1.1;
    proxy_read_timeout    90;
    proxy_connect_timeout 90;
    proxy_redirect        off;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    # Use $remote_addr when Nginx is directly internet-facing so clients cannot
    # spoof X-Forwarded-For. If placed behind an upstream CDN/proxy, configure
    # Nginx set_real_ip_from / real_ip_header and TRUSTED_PROXIES accordingly.
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    # The Go backend handles gzip compression and Cache-Control headers. If you
    # enable Brotli/Zstd compression in Nginx instead, uncomment the line below
    # so Go sends uncompressed responses over loopback for Nginx to compress:
    # proxy_set_header Accept-Encoding "";

    location ~ ^/api/login(/2fa)?$ {
        limit_req zone=lts_login burst=5 nodelay;
        proxy_pass http://127.0.0.1:8081;
    }

    location ~ ^/api/(forgot_password|verify_token|activate|reset_password)$ {
        limit_req zone=lts_auth_sensitive burst=5 nodelay;
        proxy_pass http://127.0.0.1:8081;
    }

    # /api/signup intentionally uses the general API zone here so admins
    # provisioning multiple accounts are not blocked; non-admin signup limits
    # and per-email pending caps are enforced in the Go backend.
    location /api/ {
        limit_req zone=lts_api burst=40 nodelay;
        proxy_pass http://127.0.0.1:8081;
    }

    location / {
        proxy_pass http://127.0.0.1:8081;
    }
}
```

### How Nginx & Backend Protections Complement Each Other

- **Nginx (edge):** Enforces coarse per-IP rate limits (protecting `/api/login` bcrypt cost-14 CPU usage and unauthenticated endpoints before requests reach Go), TLS/HSTS, request body size caps, and optional WAF filtering. The frontend automatically translates Nginx `429` and `413` responses into localized error alerts.
- **Go backend (application-aware):** Enforces per-user/per-email email resend cooldowns (via `auth_tokens.created_at`), per-account failed-login backoff, non-admin signup limits (exempting admins), per-user password-verification and booking-mutation limits, date-range caps on `POST /api/bookings`, and trusted-proxy IP extraction (`TRUSTED_PROXIES`).

## Frontend Stack (`app/`)

- **Vite 8** + **React 19** + **TypeScript 7**
- **MUI 9** (`@mui/material`, `@mui/icons-material`, `@mui/x-data-grid` MIT, `@mui/x-date-pickers` MIT)
- **Oxc Toolchain**: Oxc React Compiler (`@vitejs/plugin-react` + `oxc-transform-react`), Oxlint (with React Compiler & type-aware rules via `oxlint-tsgolint`), and Oxfmt
