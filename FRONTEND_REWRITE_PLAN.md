# Frontend Rewrite & Dev Environment Plan

Complete rewrite of the `lts-booking` frontend from deprecated Polymer to a modern React 19 + MUI 9 + Vite 8 + Oxc stack, along with a zero-friction `docker compose up --build` development environment and seeded mock data.

## Target Stack

- **Build Tool**: Vite 8 (`@vitejs/plugin-react` + `oxc-transform-react`)
- **UI Framework**: React 19 + TypeScript 7
- **UI Components**: MUI 9 (`@mui/material`, `@mui/icons-material`, `@mui/x-data-grid` MIT, `@mui/x-date-pickers` MIT — free/MIT components only)
- **Oxc Tooling (recommended config)**:
  - Oxc React Compiler (`@vitejs/plugin-react` with `compiler: true` + `oxc-transform-react`)
  - Oxlint + `oxlint-tsgolint` (recommended correctness + React Compiler + type-aware rules)
  - Oxfmt (recommended formatting config)
- **Routing**: React Router
- **Date/Time**: `dayjs` (with `fi` locale and `Europe/Helsinki` timezone handling)

## Milestones

- [x] **1. Dev Environment (Backend & MongoDB) & Mock Data**
  - Add idempotent MongoDB mock data seeding (`mock-data/seed.js`) with realistic Finnish users (`admin`/`admin123`, `matti`/`password123`, `liisa`/`password123`, `pekka`/`password123`, `vanha`/`password123`), courts (with groups, hour precision, linked targets), custom user details (including dropdown, dependency, unique, restricted), settings, and dynamic relative-date one-off + weekly recurring bookings.
  - Add `Dockerfile.dev` and update `docker-compose.yml` so MongoDB, automatic mock seeding, and the Go backend start cleanly with healthchecks.
- [x] **2. Frontend Scaffold, Docker Dev Service & Oxc Tooling Setup**
  - Replace legacy Polymer/Bower/ESLint files in `app/` with a clean Vite 8 + React 19 + TypeScript + MUI 9 scaffold (keeping existing brand image assets in `app/public/`).
  - Add `app/Dockerfile.dev` and wire the `frontend` Vite dev service into `docker-compose.yml` on `http://localhost:8080` with `/api` proxying and HMR.
  - Configure Oxc React Compiler (`@vitejs/plugin-react` `{ compiler: true }` + `oxc-transform-react`), Oxlint (`.oxlintrc.json` with `oxlint-tsgolint` type-aware & React Compiler rules), and Oxfmt (`.oxfmtrc.json`).
  - Verify `npm run lint`, `npm run format:check`, and `npm run build` pass cleanly.
- [x] **3. Core Foundation: API Client, Localization, Date/Time Utils, Auth & App Shell**
  - Typed API client for all Go backend endpoints (handling exact `Content-Type: application/json`, Go `null` slices, and plain-text error keys).
  - Localization context/hook preserving all Finnish strings from `locales.json`, plus MUI/MUI X Finnish localization.
  - Timezone-safe (`Europe/Helsinki`) date/time/duration helpers fixing legacy UTC date-parsing bugs.
  - Auth & Courts context providers (fixing premature redirect before `/api/session` resolves).
  - Responsive MUI 9 AppBar + Drawer shell, theme, routing, route guards, and 404 page.
- [x] **4. Auth & Profile Views (Login, Settings, Change Password, Help)**
  - `LoginPage`: login & open-registration signup, Enter key submit, validation, fix missing `email` check on post-login profile redirect.
  - `SettingsPage`: standard fields + dynamic custom user details with dependency visibility and validation, fix admin overwriting own session user when editing another user, fix null `user.custom` crash, fix `/settings` without username param, only show Change Password link for own profile.
  - `ChangePasswordPage`: fix minimum password length mismatch (6 chars to match backend).
  - `HelpPage`: read-only view for users, editable multiline form for admins.
- [x] **5. Calendar & Booking Flow (Calendar, Book Court, Edit Booking, My Bookings)**
  - `CalendarPage`: group filter (with "All" option), MUI X DatePicker, responsive 30-min booking grid, linked-court blocking, hour-precision handling, 20s auto-refresh with proper cleanup, fix UTC date comparison & empty-courts edge cases.
  - `BookPage`: duration calculation accounting for opening hours, max booking length, linked courts, and overlapping bookings; admin customer title & weekly recurring toggle; user booking text & extra info; fix crash when courts aren't loaded yet.
  - `EditBookingPage`: booking info display, admin payment type & recurring expiry date editing, cancellation with confirmation dialog, fix non-admin `/user/:username` link and post-deletion button state.
  - `MyBookingsPage`: admin weekly bookings + one-off bookings tables, cancellation with confirmation dialog, fix filtered-index splice bug when cancelling with child bookings.
- [x] **6. Admin Views (Courts, Court Editor, Users, User Detail, Create User, Required User Details, All Bookings)**
  - `CourtsPage` & `CourtPage`: manage groups and courts, multi-select linked target courts, opening hours validation (`HH:MM`), numeric field validation, fix stale group add/delete state and re-fetch sorted courts after save.
  - `UsersPage`: MUI X DataGrid with sorting/filtering, open registration toggle (sending only `{ open_registration }` to avoid Go `groups: null` error), show/hide disabled toggle, per-user enabled toggle updating local state, CSV export link, FAB to `/create-user`.
  - `UserPage` & `CreateUserPage`: user details + bookings list, edit/reset password/delete user with MUI dialogs, fix post-delete handling and password min length.
  - `RequiredUserDetailsPage`: MUI X DataGrid for custom fields + add-field editor, fix dependency field indexing bug (`dropdownFields` vs `fields`) and missing `event` param bug.
  - `AllBookingsPage`: begin/end MUI X DatePickers, result count, MUI X DataGrid with sorting & filtering, reactive court name mapping.
- [x] **7. Verification, Bug Fixes & End-to-End Testing**
  - Run Oxlint (including type-aware & React Compiler rules), Oxfmt check, and Vite production build (`npm run build`).
  - Run `docker compose up --build` and verify full end-to-end flow: MongoDB seeding, Go backend API, Vite frontend serving on `http://localhost:8080`, login as admin and regular user, calendar, booking, editing, courts, users, and settings.
  - Open Pull Request against `master`.
- [x] **8. Vitest Unit & Component Tests**
  - Configure Vitest (`vitest.config.ts`) with `jsdom`, `@testing-library/react`, `@testing-library/user-event`, and `@testing-library/jest-dom`.
  - Add unit tests for `dateTime.ts`, `localize.ts`, and `api/client.ts`.
  - Add component tests for `LoginPage`, `CalendarPage`, `BookPage`, `CourtPage`, `SettingsPage`, `RequiredUserDetailsPage`, and `MyBookingsPage` (including regression tests for fixed bugs).
- [ ] **9. Playwright E2E Test Suite**
  - Configure `@playwright/test` (`app/playwright.config.ts`) and add comprehensive E2E specs under `app/e2e/`.
  - Verify full E2E suite runs cleanly against `docker compose up --build`.
- [ ] **10. GitHub Actions CI Workflow**
  - Add `.github/workflows/ci.yml` running Oxlint, Oxfmt check, TypeScript typecheck, Vite build, Vitest unit/component tests, and Playwright E2E tests against Docker Compose.
