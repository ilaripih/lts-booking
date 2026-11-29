# lts-booking Frontend

React 19 + MUI 9 + Vite 8 + Oxc frontend for the `lts-booking` court booking system.

## Quick Start (Recommended)

From the repository root:

```bash
docker compose up --build
```

Then open http://localhost:8080 (or http://localhost:8080/login).

### Seeded Development Accounts

| Role  | Username | Password      | Notes                       |
| ----- | -------- | ------------- | --------------------------- |
| Admin | `admin`  | `admin123`    | Full admin access           |
| User  | `matti`  | `password123` | Complete profile + bookings |
| User  | `liisa`  | `password123` | Complete profile + bookings |
| User  | `pekka`  | `password123` | Incomplete profile          |
| User  | `vanha`  | `password123` | Disabled account            |

## Local Frontend Scripts

Run inside `app/`:

- `npm run dev` — Start Vite dev server on port 8080
- `npm run build` — Build production bundle (with Oxc React Compiler)
- `npm run lint` — Run Oxlint (including React Compiler & type-aware rules)
- `npm run format` — Format code with Oxfmt
- `npm run format:check` — Verify formatting with Oxfmt
- `npm run typecheck` — Type-check with TypeScript 7
- `npm run test` — Run unit & component tests with Vitest
- `npm run test:e2e` — Run Playwright E2E tests (expects `docker compose up --build` running on port 8080)
