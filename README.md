# lts-booking

Court booking system for Lappeenrannan Tennisseura Ry.

## Development Quick Start

Start MongoDB (with automatic mock data seeding), the Go backend, and the Vite + React 19 + MUI 9 frontend with a single command:

```bash
docker compose up --build
```

Then open http://localhost:8080 (or http://localhost:8080/login) in your browser.

### Seeded Mock Accounts

| Role  | Username | Password      | Notes                       |
| ----- | -------- | ------------- | --------------------------- |
| Admin | `admin`  | `admin123`    | Full admin access           |
| User  | `matti`  | `password123` | Complete profile + bookings |
| User  | `liisa`  | `password123` | Complete profile + bookings |
| User  | `pekka`  | `password123` | Incomplete profile          |
| User  | `vanha`  | `password123` | Disabled account            |

To reset the database back to fresh mock data:

```bash
docker compose down -v
docker compose up --build
```

## Frontend Stack (`app/`)

- **Vite 8** + **React 19** + **TypeScript 7**
- **MUI 9** (`@mui/material`, `@mui/icons-material`, `@mui/x-data-grid` MIT, `@mui/x-date-pickers` MIT)
- **Oxc Toolchain**: Oxc React Compiler (`@vitejs/plugin-react` + `oxc-transform-react`), Oxlint (with React Compiler & type-aware rules via `oxlint-tsgolint`), and Oxfmt
