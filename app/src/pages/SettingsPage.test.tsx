import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { createQueryClient } from "../api/queryClient";
import { queryKeys } from "../api/queryKeys";
import { RequireAuth } from "../components/RouteGuards";
import { makeSettings, renderWithRoutes } from "../test/renderWithProviders";
import type { SessionUser, Settings, User } from "../types/api";
import { LoginPage } from "./LoginPage";
import { SettingsPage } from "./SettingsPage";

const SETTINGS_WITH_DEPENDENCY: Settings = makeSettings({
  open_registration: true,
  groups: [],
  help_text: "",
  user_details: [
    {
      name: "Jäsenyystyyppi",
      type: 1,
      options: ["Aikuisjäsen", "Juniorijäsen"],
      dependency: null,
      unique: false,
      restricted: false,
    },
    {
      name: "Jäsennumero",
      type: 0,
      options: [],
      dependency: { name: "Jäsenyystyyppi", value: "Aikuisjäsen" },
      unique: true,
      restricted: false,
    },
  ],
});

const MATTI_USER: User = {
  username: "matti",
  name: "Matti Meikäläinen",
  email: "matti@example.fi",
  street_address: "Kauppakatu 12",
  postal_code: "53100",
  phone_number: "040 123 4567",
  level: "user",
  created_at: "2026-01-01T10:00:00Z",
  disabled: false,
  custom: [
    { name: "Jäsenyystyyppi", value: "Aikuisjäsen" },
    { name: "Jäsennumero", value: "LTS-101" },
  ],
};

const MATTI_SESSION: SessionUser = {
  username: "matti",
  name: "Matti Meikäläinen",
  email: "matti@example.fi",
  street_address: "Kauppakatu 12",
  postal_code: "53100",
  phone_number: "040 123 4567",
  level: "user",
};

const ADMIN_SESSION: SessionUser = {
  username: "admin",
  name: "Ylläpitäjä",
  email: "admin@lts.fi",
  street_address: "Tenniskatu 1",
  postal_code: "53100",
  phone_number: "040 100 0000",
  level: "admin",
};

describe("SettingsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows dependent custom fields dynamically and hides change password and close account when admin edits another user", async () => {
    vi.spyOn(api, "getUserDetails").mockResolvedValue(MATTI_USER);
    vi.spyOn(api, "getSettings").mockResolvedValue(SETTINGS_WITH_DEPENDENCY);
    const updateSpy = vi.spyOn(api, "updateUserData").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { appContext } = renderWithRoutes(
      [{ path: "/settings/$username", element: <SettingsPage /> }],
      {
        initialEntries: ["/settings/matti"],
        appContext: { user: ADMIN_SESSION, isAdmin: true },
      },
    );

    expect(await screen.findByLabelText(/Jäsennumero/i)).toHaveValue("LTS-101");
    expect(screen.queryByRole("link", { name: "Vaihda salasana" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sulje tili" })).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Kaksivaiheinen tunnistautuminen" }),
    ).not.toBeInTheDocument();

    // Switch dropdown to Juniorijäsen -> dependent Jäsennumero disappears
    await user.click(screen.getByRole("combobox", { name: "Jäsenyystyyppi" }));
    await user.click(await screen.findByRole("option", { name: "Juniorijäsen" }));

    expect(screen.queryByLabelText(/Jäsennumero/i)).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: "matti",
          custom: [{ name: "Jäsenyystyyppi", value: "Juniorijäsen" }],
        }),
      );
    });
    // Regression check: admin editing matti must NOT overwrite admin's own session user.
    expect(appContext.setUser).not.toHaveBeenCalled();
  });

  it("allows closing own account with current password confirmation, displays errors, and redirects to login", async () => {
    vi.spyOn(api, "getUserDetails").mockResolvedValue(MATTI_USER);
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: true }));
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });
    const closeSpy = vi
      .spyOn(api, "closeAccount")
      .mockRejectedValueOnce(new ApiError(401, "invalid_current_password"))
      .mockRejectedValueOnce(new ApiError(400, "last_admin_cannot_close"))
      .mockResolvedValueOnce(undefined);

    const user = userEvent.setup();
    const queryClient = createQueryClient({ queries: { retry: false, gcTime: Infinity } });
    queryClient.setQueryData(queryKeys.bookings.all, [{ _id: "b1" }]);
    queryClient.setQueryData(queryKeys.twoFactorStatus, {
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });
    renderWithRoutes(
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
      {
        initialEntries: ["/settings/matti"],
        appContext: { user: MATTI_SESSION },
        queryClient,
      },
    );

    const openButton = await screen.findByRole("button", { name: "Sulje tili" });
    await user.click(openButton);

    const dialog = await screen.findByRole("dialog", { name: "Sulje tili" });
    const confirmButton = within(dialog).getByRole("button", { name: "Sulje tili" });

    // Submitting without password shows validation error without calling API.
    await user.click(confirmButton);
    expect(within(dialog).getByRole("alert")).toHaveTextContent(
      "Pakollinen kenttä jäi täyttämättä",
    );
    expect(closeSpy).not.toHaveBeenCalled();

    // Wrong current password displays server error inside dialog.
    const passwordInput = within(dialog).getByLabelText(/Nykyinen salasana/i);
    await user.type(passwordInput, "wrong-password");
    await user.click(confirmButton);
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Väärä nykyinen salasana");

    // Last-admin error is translated clearly inside dialog.
    await user.click(confirmButton);
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      "Ainoaa aktiivista pääkäyttäjätiliä ei voi sulkea",
    );

    // Valid password closes account, clears session and user-scoped cache, and redirects to login with success notice.
    await user.clear(passwordInput);
    await user.type(passwordInput, "password123");
    await user.click(confirmButton);

    await waitFor(() => {
      expect(closeSpy).toHaveBeenLastCalledWith("password123");
    });
    expect(await screen.findByRole("heading", { level: 1, name: "Kirjaudu sisään" })).toBeVisible();
    expect(screen.getByRole("alert")).toHaveTextContent("Käyttäjätilisi on suljettu.");
    expect(queryClient.getQueryData(queryKeys.session)).toBeNull();
    expect(queryClient.getQueryData(queryKeys.bookings.all)).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.twoFactorStatus)).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.settings)).toBeDefined();
  });

  it("blocks admins from editing an owner's settings", async () => {
    vi.spyOn(api, "getUserDetails").mockResolvedValue({
      ...MATTI_USER,
      username: "owner",
      name: "Seuran Omistaja",
      level: "owner",
    });
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());

    renderWithRoutes([{ path: "/settings/$username", element: <SettingsPage /> }], {
      initialEntries: ["/settings/owner"],
      appContext: { user: ADMIN_SESSION, isAdmin: true, isOwner: false },
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("Ei riittäviä oikeuksia");
    expect(screen.queryByRole("button", { name: "Tallenna" })).not.toBeInTheDocument();
  });

  it("preserves unsaved local edits when userDetails refetches in the background", async () => {
    vi.spyOn(api, "getUserDetails")
      .mockResolvedValueOnce(MATTI_USER)
      .mockResolvedValueOnce({
        ...MATTI_USER,
        name: "Palvelimen Nimi",
        phone_number: "040 999 9999",
      });
    vi.spyOn(api, "getSettings").mockResolvedValue(SETTINGS_WITH_DEPENDENCY);

    const user = userEvent.setup();
    const { queryClient } = renderWithRoutes(
      [{ path: "/settings/$username", element: <SettingsPage /> }],
      {
        initialEntries: ["/settings/matti"],
        appContext: { user: ADMIN_SESSION, isAdmin: true },
      },
    );

    const nameInput = await screen.findByLabelText(/^Nimi/i);
    await user.clear(nameInput);
    await user.type(nameInput, "Oma Muokkaus");

    await queryClient.invalidateQueries({ queryKey: queryKeys.userDetails.detail("matti") });

    // Unedited field picks up refreshed server value; edited draft stays intact.
    await waitFor(() => {
      expect(screen.getByLabelText(/Puhelinnumero/i)).toHaveValue("040 999 9999");
    });
    expect(nameInput).toHaveValue("Oma Muokkaus");
  });

  it("shows localized field-level Zod validation errors for invalid email and empty visible custom field", async () => {
    vi.spyOn(api, "getUserDetails").mockResolvedValue(MATTI_USER);
    vi.spyOn(api, "getSettings").mockResolvedValue(SETTINGS_WITH_DEPENDENCY);
    const updateSpy = vi.spyOn(api, "updateUserData").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithRoutes([{ path: "/settings/$username", element: <SettingsPage /> }], {
      initialEntries: ["/settings/matti"],
      appContext: { user: ADMIN_SESSION, isAdmin: true },
    });

    const emailInput = await screen.findByLabelText(/Sähköposti/i);
    await user.clear(emailInput);
    await user.type(emailInput, "not-an-email");

    const memberNumberInput = screen.getByLabelText(/Jäsennumero/i);
    await user.clear(memberNumberInput);

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(emailInput).toBeInvalid();
    });
    expect(emailInput).toHaveAccessibleDescription("Virheellinen sähköpostiosoite");
    expect(memberNumberInput).toBeInvalid();
    expect(memberNumberInput).toHaveAccessibleDescription("Pakollinen kenttä jäi täyttämättä");
    expect(updateSpy).not.toHaveBeenCalled();
  });

  it("renders admin-restricted custom fields as read-only for non-admins and omits them from submission", async () => {
    const settingsWithRestricted = makeSettings({
      user_details: [
        {
          name: "Avainkoodi",
          type: 0,
          options: [],
          dependency: null,
          unique: false,
          restricted: true,
        },
        {
          name: "Jäsennumero",
          type: 0,
          options: [],
          dependency: null,
          unique: false,
          restricted: false,
        },
      ],
    });
    vi.spyOn(api, "getUserDetails").mockResolvedValue({
      ...MATTI_USER,
      custom: [
        { name: "Avainkoodi", value: "KEY-99" },
        { name: "Jäsennumero", value: "LTS-101" },
      ],
    });
    vi.spyOn(api, "getSettings").mockResolvedValue(settingsWithRestricted);
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });
    const updateSpy = vi.spyOn(api, "updateUserData").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithRoutes([{ path: "/settings/$username", element: <SettingsPage /> }], {
      initialEntries: ["/settings/matti"],
      appContext: { user: MATTI_SESSION, isAdmin: false },
    });

    const restrictedInput = await screen.findByLabelText(/Avainkoodi/i);
    expect(restrictedInput).toBeDisabled();
    expect(restrictedInput).toHaveValue("KEY-99");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          username: "matti",
          custom: [{ name: "Jäsennumero", value: "LTS-101" }],
        }),
      );
    });
  });

  it("highlights offending custom field and names it in the alert when server returns value_not_unique", async () => {
    vi.spyOn(api, "getUserDetails").mockResolvedValue(MATTI_USER);
    vi.spyOn(api, "getSettings").mockResolvedValue(SETTINGS_WITH_DEPENDENCY);
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });
    vi.spyOn(api, "updateUserData")
      .mockRejectedValueOnce(new ApiError(400, "value_not_unique", undefined, ["Jäsennumero"]))
      .mockResolvedValueOnce(undefined);

    const user = userEvent.setup();
    renderWithRoutes([{ path: "/settings/$username", element: <SettingsPage /> }], {
      initialEntries: ["/settings/matti"],
      appContext: { user: MATTI_SESSION, isAdmin: false },
    });

    const memberNumberInput = await screen.findByLabelText(/Jäsennumero/i);
    await user.clear(memberNumberInput);
    await user.type(memberNumberInput, "LTS-102");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(memberNumberInput).toBeInvalid();
    });
    expect(memberNumberInput).toHaveAccessibleDescription("Arvo ei ole uniikki");
    expect(screen.getByText("Arvo ei ole uniikki: Jäsennumero")).toBeInTheDocument();

    // Editing the offending field clears its server error automatically and lets retry succeed.
    await user.clear(memberNumberInput);
    await user.type(memberNumberInput, "LTS-999");
    await waitFor(() => {
      expect(memberNumberInput).toBeValid();
    });

    await user.click(screen.getByRole("button", { name: "Tallenna" }));
    expect(await screen.findByText("Tiedot tallennettiin onnistuneesti")).toBeInTheDocument();
  });
});
