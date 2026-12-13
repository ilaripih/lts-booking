import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { QueryClientProvider } from "@tanstack/react-query";
import { Outlet, RouterProvider, useNavigate } from "@tanstack/react-router";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RequireAuth } from "../../components/RouteGuards";
import { AppProvider, useApp } from "../../context/AppContext";
import { CourtPage } from "../../pages/CourtPage";
import { CourtsPage } from "../../pages/CourtsPage";
import { CustomizationPage } from "../../pages/CustomizationPage";
import { HelpPage } from "../../pages/HelpPage";
import { LoginPage } from "../../pages/LoginPage";
import { RequiredUserDetailsPage } from "../../pages/RequiredUserDetailsPage";
import { SettingsPage } from "../../pages/SettingsPage";
import { SignUpPage } from "../../pages/SignUpPage";
import { UsersPage } from "../../pages/UsersPage";
import {
  createTestQueryClient,
  createTestRouter,
  makeSettings,
  renderWithProviders,
  renderWithRoutes,
} from "../../test/renderWithProviders";
import type { Court, SessionUser, Settings, User } from "../../types/api";
import { FI_LOCALE_NAME } from "../../utils/dateTime";
import { api } from "../client";
import { createQueryClient } from "../queryClient";
import { queryKeys } from "../queryKeys";
import { SETTINGS_STALE_TIME_MS, patchSettingsCache, settingsQueryOptions } from "./core";

const ADMIN_SESSION: SessionUser = {
  username: "admin",
  name: "Ylläpitäjä",
  email: "admin@lts.fi",
  street_address: "Tenniskatu 1",
  postal_code: "53100",
  phone_number: "040 100 0000",
  level: "admin",
};

const ADMIN_USER: User = {
  ...ADMIN_SESSION,
  created_at: "2026-01-01T10:00:00Z",
  disabled: false,
  custom: [{ name: "Jäsennumero", value: "LTS-001" }],
};

const SAMPLE_COURT: Court = {
  _id: "c1",
  name: "Kenttä 1",
  booking_text: "",
  max_booking_length: 2,
  max_bookings: 4,
  cancellation_period: 12,
  week_days_open: 420,
  week_days_close: 1320,
  saturday_open: 480,
  saturday_close: 1260,
  sunday_open: 540,
  sunday_close: 1200,
  group: "Sisäkentät",
  targets: [],
  hour_precision: false,
};

function NavigationLayout() {
  const navigate = useNavigate();
  const { setUser } = useApp();

  return (
    <div>
      <nav aria-label="test-nav">
        <button type="button" onClick={() => void navigate({ to: "/login" })}>
          go-login
        </button>
        <button type="button" onClick={() => void navigate({ to: "/signup" })}>
          go-signup
        </button>
        <button type="button" onClick={() => void navigate({ to: "/help" })}>
          go-help
        </button>
        <button type="button" onClick={() => setUser(ADMIN_SESSION)}>
          set-admin
        </button>
        <button type="button" onClick={() => void navigate({ to: "/users" })}>
          go-users
        </button>
        <button type="button" onClick={() => void navigate({ to: "/courts" })}>
          go-courts
        </button>
        <button
          type="button"
          onClick={() => void navigate({ to: "/court/$courtId", params: { courtId: "new" } })}
        >
          go-court-new
        </button>
        <button type="button" onClick={() => void navigate({ to: "/customization" })}>
          go-customization
        </button>
        <button type="button" onClick={() => void navigate({ to: "/required-user-details" })}>
          go-required-details
        </button>
        <button
          type="button"
          onClick={() =>
            void navigate({ to: "/settings/$username", params: { username: "admin" } })
          }
        >
          go-settings
        </button>
      </nav>
      <Outlet />
    </div>
  );
}

function AppContextHarness() {
  const ctx = useApp();
  return (
    <div>
      <div data-testid="user">{ctx.user?.username ?? "none"}</div>
      <div data-testid="public-calendar">{String(ctx.publicCalendar)}</div>
      <div data-testid="system-name">{ctx.customization.system_name}</div>
      <div data-testid="courts-count">{ctx.courts.length}</div>
      <div data-testid="courts-loading">{String(ctx.courtsLoading)}</div>
      <button type="button" onClick={() => ctx.setUser(ADMIN_SESSION)}>
        login-admin
      </button>
      <button type="button" onClick={() => ctx.setUser(null)}>
        clear-user
      </button>
      <button type="button" onClick={() => void ctx.logout()}>
        do-logout
      </button>
    </div>
  );
}

describe("core queries & AppContext migration", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("configures a longer staleTime on settingsQueryOptions", () => {
    expect(settingsQueryOptions().staleTime).toBe(SETTINGS_STALE_TIME_MS);
    expect(SETTINGS_STALE_TIME_MS).toBeGreaterThan(30_000);
  });

  it("deduplicates /api/settings across AppProvider and all 9 pages during navigation", async () => {
    const getSettingsSpy = vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        open_registration: true,
        groups: ["Sisäkentät"],
        help_text: "Tervetuloa ohjesivulle",
        system_name: "LTS Ajanvaraus",
        user_details: [
          {
            name: "Jäsennumero",
            type: 0,
            options: [],
            dependency: null,
            unique: false,
            restricted: false,
          },
        ],
      }),
    );
    vi.spyOn(api, "getSession").mockResolvedValue(null);
    vi.spyOn(api, "getCourts").mockResolvedValue([SAMPLE_COURT]);
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    vi.spyOn(api, "getUsersPage").mockResolvedValue({
      users: [ADMIN_USER],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });
    vi.spyOn(api, "getUserDetails").mockResolvedValue(ADMIN_USER);
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });

    const queryClient = createTestQueryClient();
    const user = userEvent.setup();
    const router = createTestRouter(
      [
        { path: "/login", element: <LoginPage /> },
        { path: "/signup", element: <SignUpPage /> },
        { path: "/help", element: <HelpPage /> },
        { path: "/users", element: <UsersPage /> },
        { path: "/courts", element: <CourtsPage /> },
        { path: "/court/$courtId", element: <CourtPage /> },
        { path: "/customization", element: <CustomizationPage /> },
        { path: "/required-user-details", element: <RequiredUserDetailsPage /> },
        { path: "/settings/$username", element: <SettingsPage /> },
      ],
      ["/login"],
      NavigationLayout,
    );

    render(
      <QueryClientProvider client={queryClient}>
        <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={FI_LOCALE_NAME}>
          <AppProvider>
            <RouterProvider router={router} />
          </AppProvider>
        </LocalizationProvider>
      </QueryClientProvider>,
    );

    // 1. LoginPage
    expect(await screen.findByRole("link", { name: "Rekisteröidy" })).toBeInTheDocument();

    // 2. SignUpPage
    await user.click(screen.getByRole("button", { name: "go-signup" }));
    expect(
      await screen.findByRole("heading", { name: "Rekisteröi käyttäjätunnus" }),
    ).toBeInTheDocument();

    // 3. HelpPage (public)
    await user.click(screen.getByRole("button", { name: "go-help" }));
    expect(await screen.findByText("Tervetuloa ohjesivulle")).toBeInTheDocument();

    // Log in as admin to visit admin & user settings pages
    await user.click(screen.getByRole("button", { name: "set-admin" }));

    // 4. UsersPage
    await user.click(screen.getByRole("button", { name: "go-users" }));
    expect(await screen.findByRole("link", { name: "admin" })).toBeInTheDocument();

    // 5. CourtsPage
    await user.click(screen.getByRole("button", { name: "go-courts" }));
    expect(await screen.findByRole("button", { name: "Poista Sisäkentät" })).toBeInTheDocument();

    // 6. CourtPage
    await user.click(screen.getByRole("button", { name: "go-court-new" }));
    expect(await screen.findByRole("heading", { name: "Luo uusi kohde" })).toBeInTheDocument();

    // 7. CustomizationPage
    await user.click(screen.getByRole("button", { name: "go-customization" }));
    expect(await screen.findByLabelText("Järjestelmän nimi")).toHaveValue("LTS Ajanvaraus");

    // 8. RequiredUserDetailsPage
    await user.click(screen.getByRole("button", { name: "go-required-details" }));
    expect(await screen.findByText("Jäsennumero")).toBeInTheDocument();

    // 9. SettingsPage
    await user.click(screen.getByRole("button", { name: "go-settings" }));
    expect(await screen.findByLabelText(/Jäsennumero/i)).toHaveValue("LTS-001");

    // 1 initial public fetch (shared across Login, SignUp, Help) + 1 refresh on admin login
    // (shared across Users, Courts, Court, Customization, RequiredUserDetails, Settings).
    expect(getSettingsSpy).toHaveBeenCalledTimes(2);
  });

  it("wires AppContext selectors, courts gating, settings cache updates, and logout cache cleanup to QueryClient", async () => {
    vi.spyOn(api, "getSession").mockResolvedValue(null);
    const getSettingsSpy = vi
      .spyOn(api, "getSettings")
      .mockResolvedValueOnce(makeSettings({ public_calendar: false, system_name: "Alku" }))
      .mockResolvedValueOnce(makeSettings({ public_calendar: false, system_name: "Alku" }))
      .mockResolvedValueOnce(makeSettings({ public_calendar: false, system_name: "Päivitetty" }))
      .mockResolvedValue(makeSettings({ public_calendar: false, system_name: "Päivitetty" }));
    const getCourtsSpy = vi
      .spyOn(api, "getCourts")
      .mockResolvedValueOnce([SAMPLE_COURT])
      .mockResolvedValueOnce([SAMPLE_COURT, { ...SAMPLE_COURT, _id: "c2", name: "Kenttä 2" }]);
    const logoutSpy = vi.spyOn(api, "logout").mockResolvedValue(undefined);

    const queryClient = createQueryClient({ queries: { retry: false, gcTime: Infinity } });
    const user = userEvent.setup();

    render(
      <QueryClientProvider client={queryClient}>
        <AppProvider>
          <AppContextHarness />
        </AppProvider>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("system-name")).toHaveTextContent("Alku");
    });
    // Courts are NOT fetched when unauthenticated and public_calendar is false.
    expect(getCourtsSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("courts-count")).toHaveTextContent("0");

    // Enabling public calendar in settings cache enables courts query.
    act(() => {
      patchSettingsCache(queryClient, { public_calendar: true });
    });
    await waitFor(() => {
      expect(screen.getByTestId("courts-count")).toHaveTextContent("1");
    });
    expect(getCourtsSpy).toHaveBeenCalledTimes(1);

    // Disabling public calendar while unauthenticated hides and removes courts cache.
    act(() => {
      patchSettingsCache(queryClient, { public_calendar: false });
    });
    await waitFor(() => {
      expect(screen.getByTestId("courts-count")).toHaveTextContent("0");
    });
    expect(queryClient.getQueryData(queryKeys.courts)).toBeUndefined();

    // Logging in admin fetches courts and refreshes settings for admin-only fields.
    await user.click(screen.getByRole("button", { name: "login-admin" }));
    await waitFor(() => {
      expect(screen.getByTestId("user")).toHaveTextContent("admin");
      expect(screen.getByTestId("courts-count")).toHaveTextContent("2");
      expect(getSettingsSpy).toHaveBeenCalledTimes(2);
    });

    // Patching settings cache updates AppContext selectors synchronously.
    act(() => {
      patchSettingsCache(queryClient, {
        system_name: "Uusi seura",
        primary_color: "#112233",
        secondary_color: "#445566",
        logo_version: "v2",
      });
    });
    await waitFor(() => {
      expect(screen.getByTestId("system-name")).toHaveTextContent("Uusi seura");
    });
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.system_name).toBe("Uusi seura");

    // Invalidating settings refetches and updates AppContext.
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    });
    await waitFor(() => {
      expect(screen.getByTestId("system-name")).toHaveTextContent("Päivitetty");
    });
    expect(getSettingsSpy).toHaveBeenCalledTimes(3);

    // Invalidating courts refetches and updates AppContext.
    getCourtsSpy.mockResolvedValueOnce([SAMPLE_COURT]);
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.courts });
    });
    await waitFor(() => {
      expect(screen.getByTestId("courts-count")).toHaveTextContent("1");
    });

    // Seed user-scoped queries, then logout -> clears user-scoped queries, keeps settings.
    queryClient.setQueryData(queryKeys.bookings.all, [{ _id: "b1" }]);
    queryClient.setQueryData(queryKeys.usersPage.all, { users: [] });
    await user.click(screen.getByRole("button", { name: "do-logout" }));

    await waitFor(() => {
      expect(screen.getByTestId("user")).toHaveTextContent("none");
    });
    expect(logoutSpy).toHaveBeenCalledTimes(1);
    expect(queryClient.getQueryData(queryKeys.session)).toBeNull();
    expect(queryClient.getQueryData(queryKeys.courts)).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.bookings.all)).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.usersPage.all)).toBeUndefined();
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.system_name).toBe("Päivitetty");

    // Clearing user via setUser(null) also clears user-scoped caches cleanly.
    await user.click(screen.getByRole("button", { name: "login-admin" }));
    await waitFor(() => {
      expect(screen.getByTestId("user")).toHaveTextContent("admin");
    });
    queryClient.setQueryData(queryKeys.twoFactorStatus, {
      enabled: true,
      enabled_at: null,
      recovery_codes_remaining: 3,
    });
    await user.click(screen.getByRole("button", { name: "clear-user" }));
    await waitFor(() => {
      expect(screen.getByTestId("user")).toHaveTextContent("none");
    });
    expect(queryClient.getQueryData(queryKeys.twoFactorStatus)).toBeUndefined();
  });

  it("preserves unsaved local edits in CustomizationPage when settings refetch in the background", async () => {
    vi.spyOn(api, "getSettings")
      .mockResolvedValueOnce(
        makeSettings({ system_name: "Alkuperäinen", primary_color: "#004488" }),
      )
      .mockResolvedValueOnce(
        makeSettings({ system_name: "Palvelimen uusi nimi", primary_color: "#990000" }),
      );
    vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<CustomizationPage />, {
      appContext: { isAdmin: true },
    });

    const nameInput = await screen.findByLabelText("Järjestelmän nimi");
    await user.clear(nameInput);
    await user.type(nameInput, "Oma luonnos");

    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    });

    // Unedited field reflects latest server value after refetch settles.
    await waitFor(() => {
      expect(screen.getByLabelText("Pääväri")).toHaveValue("#990000");
    });
    // Unsaved draft input must NOT be overwritten by background refetch.
    expect(nameInput).toHaveValue("Oma luonnos");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));
    await waitFor(() => {
      expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.system_name).toBe(
        "Oma luonnos",
      );
    });
  });

  it("preserves unsaved field edits in RequiredUserDetailsPage when settings refetch in the background", async () => {
    vi.spyOn(api, "getSettings")
      .mockResolvedValueOnce(
        makeSettings({
          user_details: [
            {
              name: "Syntymävuosi",
              type: 0,
              options: [],
              dependency: null,
              unique: false,
              restricted: false,
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        makeSettings({
          user_details: [
            {
              name: "Palvelimen kenttä",
              type: 0,
              options: [],
              dependency: null,
              unique: false,
              restricted: false,
            },
          ],
        }),
      );
    vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<RequiredUserDetailsPage />, {
      appContext: { isAdmin: true },
    });

    await screen.findByText("Syntymävuosi");
    await user.type(screen.getByLabelText("Nimi"), "Paikallinen kenttä");
    await user.click(screen.getByRole("button", { name: "Lisää" }));
    expect(screen.getByText("Paikallinen kenttä")).toBeInTheDocument();

    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    });

    expect(screen.getByText("Paikallinen kenttä")).toBeInTheDocument();
    expect(screen.queryByText("Palvelimen kenttä")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Tallenna" }));
    await waitFor(() => {
      expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.user_details).toEqual(
        expect.arrayContaining([expect.objectContaining({ name: "Paikallinen kenttä" })]),
      );
    });
  });

  it("preserves unsaved help text in HelpPage when settings refetch in the background", async () => {
    vi.spyOn(api, "getSettings")
      .mockResolvedValueOnce(makeSettings({ help_text: "Vanha ohje" }))
      .mockResolvedValueOnce(makeSettings({ help_text: "Palvelimen uusi ohje" }));
    vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<HelpPage />, {
      appContext: { isAdmin: true },
    });

    const input = await screen.findByLabelText("Ohjeistus-teksti");
    expect(input).toHaveValue("Vanha ohje");

    await user.clear(input);
    await user.type(input, "Keskeneräinen ohjeteksti");

    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    });

    expect(input).toHaveValue("Keskeneräinen ohjeteksti");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));
    await waitFor(() => {
      expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.help_text).toBe(
        "Keskeneräinen ohjeteksti",
      );
    });
  });

  it("preserves unsaved standard and custom edits in SettingsPage when settings refetch in the background", async () => {
    vi.spyOn(api, "getUserDetails").mockResolvedValue(ADMIN_USER);
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });
    vi.spyOn(api, "getSettings")
      .mockResolvedValueOnce(
        makeSettings({
          user_details: [
            {
              name: "Jäsennumero",
              type: 0,
              options: [],
              dependency: null,
              unique: false,
              restricted: false,
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        makeSettings({
          help_text: "Updated elsewhere",
          user_details: [
            {
              name: "Jäsennumero",
              type: 0,
              options: [],
              dependency: null,
              unique: false,
              restricted: false,
            },
          ],
        }),
      );

    const user = userEvent.setup();
    const { queryClient } = renderWithRoutes(
      [{ path: "/settings/$username", element: <SettingsPage /> }],
      {
        initialEntries: ["/settings/admin"],
        appContext: { user: ADMIN_SESSION, isAdmin: true },
      },
    );

    const nameInput = await screen.findByLabelText(/^Nimi/i);
    const customInput = screen.getByLabelText(/Jäsennumero/i);

    await user.clear(nameInput);
    await user.type(nameInput, "Muokattu Nimi");
    await user.clear(customInput);
    await user.type(customInput, "LTS-999");

    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    });

    expect(nameInput).toHaveValue("Muokattu Nimi");
    expect(customInput).toHaveValue("LTS-999");
  });

  it("updates settings and courts caches on mutations in UsersPage and CourtsPage", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({ open_registration: false, groups: ["Sisäkentät"] }),
    );
    vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);
    vi.spyOn(api, "getUsersPage").mockResolvedValue({
      users: [ADMIN_USER],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    vi.spyOn(api, "deleteCourt").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { queryClient, unmount } = renderWithProviders(<UsersPage />, {
      appContext: { isAdmin: true },
    });

    const toggle = await screen.findByRole("switch", {
      name: "Kuka tahansa voi rekisteröidä tunnuksen",
    });
    await user.click(toggle);
    await waitFor(() => {
      expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.open_registration).toBe(true);
    });
    unmount();

    const courtsClient = createQueryClient({ queries: { retry: false, gcTime: Infinity } });
    courtsClient.setQueryData(queryKeys.courts, [SAMPLE_COURT]);
    courtsClient.setQueryData(queryKeys.court.detail(SAMPLE_COURT._id), SAMPLE_COURT);

    renderWithProviders(<CourtsPage />, {
      appContext: { isAdmin: true, courts: [SAMPLE_COURT], courtsLoading: false },
      queryClient: courtsClient,
    });

    // Delete group -> updates settings cache.
    const deleteGroupBtn = await screen.findByRole("button", { name: "Poista Sisäkentät" });
    await user.click(deleteGroupBtn);
    const groupDialog = await screen.findByRole("dialog");
    await user.click(within(groupDialog).getByRole("button", { name: "Poista" }));

    await waitFor(() => {
      expect(courtsClient.getQueryData<Settings>(queryKeys.settings)?.groups).toEqual([]);
    });
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    // Delete court -> invalidates courts cache and removes court detail entry.
    const deleteCourtBtn = screen.getByRole("button", { name: "Poista Kenttä 1" });
    await user.click(deleteCourtBtn);
    const courtDialog = await screen.findByRole("dialog");
    await user.click(within(courtDialog).getByRole("button", { name: "Poista" }));

    await waitFor(() => {
      expect(courtsClient.getQueryState(queryKeys.courts)?.isInvalidated).toBe(true);
    });
    expect(courtsClient.getQueryData(queryKeys.court.detail(SAMPLE_COURT._id))).toBeUndefined();
  });

  it("preserves the account-closed notice and clears user-scoped cache through real AppProvider and RequireAuth", async () => {
    vi.spyOn(api, "getSession").mockResolvedValue(ADMIN_SESSION);
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: true }));
    vi.spyOn(api, "getCourts").mockResolvedValue([SAMPLE_COURT]);
    vi.spyOn(api, "getUserDetails").mockResolvedValue(ADMIN_USER);
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });
    vi.spyOn(api, "closeAccount").mockResolvedValue(undefined);

    const queryClient = createQueryClient({ queries: { retry: false, gcTime: Infinity } });
    queryClient.setQueryData(queryKeys.bookings.all, [{ _id: "b1" }]);
    const user = userEvent.setup();
    const router = createTestRouter(
      [
        {
          path: "/settings/$username",
          element: (
            <RequireAuth>
              <SettingsPage />
            </RequireAuth>
          ),
        },
        { path: "/login", element: <LoginPage /> },
      ],
      ["/settings/admin"],
    );

    render(
      <QueryClientProvider client={queryClient}>
        <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={FI_LOCALE_NAME}>
          <AppProvider>
            <RouterProvider router={router} />
          </AppProvider>
        </LocalizationProvider>
      </QueryClientProvider>,
    );

    await user.click(await screen.findByRole("button", { name: "Sulje tili" }));
    const dialog = await screen.findByRole("dialog", { name: "Sulje tili" });
    await user.type(within(dialog).getByLabelText(/Nykyinen salasana/i), "password123");
    await user.click(within(dialog).getByRole("button", { name: "Sulje tili" }));

    expect(await screen.findByRole("heading", { level: 1, name: "Kirjaudu sisään" })).toBeVisible();
    expect(await screen.findByRole("alert")).toHaveTextContent("Käyttäjätilisi on suljettu.");
    await waitFor(() => {
      expect(queryClient.getQueryData(queryKeys.session)).toBeNull();
    });
    expect(queryClient.getQueryData(queryKeys.courts)).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.bookings.all)).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.settings)).toBeDefined();
  });

  it("refetches settings when an admin/owner logs in so restricted user details appear without refresh, and strips them on logout", async () => {
    const publicDetail = {
      name: "Jäsennumero",
      type: 0 as const,
      options: [],
      dependency: null,
      unique: true,
      restricted: false,
    };
    const restrictedDetail = {
      name: "Avainkortin numero",
      type: 0 as const,
      options: [],
      dependency: null,
      unique: true,
      restricted: true,
    };

    vi.spyOn(api, "getSession").mockResolvedValue(null);
    const getSettingsSpy = vi
      .spyOn(api, "getSettings")
      .mockResolvedValueOnce(
        makeSettings({
          system_name: "LTS",
          open_registration: true,
          user_details: [publicDetail],
        }),
      )
      .mockResolvedValueOnce(
        makeSettings({
          system_name: "LTS",
          open_registration: true,
          user_details: [publicDetail, restrictedDetail],
        }),
      );
    vi.spyOn(api, "getCourts").mockResolvedValue([SAMPLE_COURT]);
    vi.spyOn(api, "login").mockResolvedValue({
      ...ADMIN_USER,
      username: "owner",
      level: "owner",
    });
    vi.spyOn(api, "logout").mockResolvedValue(undefined);

    function CalendarWithLogout() {
      const { logout } = useApp();
      return (
        <button type="button" onClick={() => void logout()}>
          Logout now
        </button>
      );
    }

    const queryClient = createQueryClient({ queries: { retry: false, gcTime: Infinity } });
    const user = userEvent.setup();
    const router = createTestRouter(
      [
        { path: "/login", element: <LoginPage /> },
        { path: "/calendar", element: <CalendarWithLogout /> },
      ],
      ["/login"],
    );

    render(
      <QueryClientProvider client={queryClient}>
        <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={FI_LOCALE_NAME}>
          <AppProvider>
            <RouterProvider router={router} />
          </AppProvider>
        </LocalizationProvider>
      </QueryClientProvider>,
    );

    const usernameInput = await screen.findByLabelText(/Käyttäjätunnus/i);
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.user_details).toEqual([
      publicDetail,
    ]);

    await user.type(usernameInput, "owner");
    await user.type(screen.getByLabelText(/Salasana/i), "owner123");
    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    // Admin/owner login invalidates settings so restricted fields are loaded without a page reload.
    await waitFor(() => {
      expect(getSettingsSpy).toHaveBeenCalledTimes(2);
    });
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.user_details).toEqual([
      publicDetail,
      restrictedDetail,
    ]);

    // Logging out strips restricted fields while keeping public settings cached.
    await user.click(await screen.findByRole("button", { name: "Logout now" }));
    await waitFor(() => {
      expect(queryClient.getQueryData(queryKeys.session)).toBeNull();
    });
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)).toEqual(
      expect.objectContaining({
        system_name: "LTS",
        user_details: [publicDetail],
      }),
    );
  });
});
