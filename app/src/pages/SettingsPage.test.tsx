import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { createQueryClient } from "../api/queryClient";
import { queryKeys } from "../api/queryKeys";
import { RequireAuth } from "../components/RouteGuards";
import {
  AppContext,
  DEFAULT_CUSTOMIZATION,
  isAdminLevel,
  isOwnerLevel,
  type AppContextValue,
} from "../context/AppContext";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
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

function StatefulSessionHarness({ initialUser }: { initialUser: SessionUser }) {
  const [user, setUser] = useState<SessionUser | null>(initialUser);
  const ctx: AppContextValue = {
    user,
    isAdmin: isAdminLevel(user?.level),
    isOwner: isOwnerLevel(user?.level),
    sessionLoading: false,
    settingsLoading: false,
    publicCalendar: false,
    courts: [],
    courtsLoading: false,
    customization: DEFAULT_CUSTOMIZATION,
    setUser,
    logout: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
  };

  return (
    <AppContext value={ctx}>
      <Routes>
        <Route
          path="/settings/:username"
          element={
            <RequireAuth>
              <SettingsPage />
            </RequireAuth>
          }
        />
        <Route path="/login" element={<LoginPage />} />
      </Routes>
    </AppContext>
  );
}

describe("SettingsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows dependent custom fields dynamically and hides change password and close account when admin edits another user", async () => {
    vi.spyOn(api, "getUserDetails").mockResolvedValue(MATTI_USER);
    vi.spyOn(api, "getSettings").mockResolvedValue(SETTINGS_WITH_DEPENDENCY);
    const updateSpy = vi.spyOn(api, "updateUserData").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { appContext } = renderWithProviders(
      <Routes>
        <Route path="/settings/:username" element={<SettingsPage />} />
      </Routes>,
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
    renderWithProviders(<StatefulSessionHarness initialUser={MATTI_SESSION} />, {
      initialEntries: ["/settings/matti"],
      queryClient,
    });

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

    renderWithProviders(
      <Routes>
        <Route path="/settings/:username" element={<SettingsPage />} />
      </Routes>,
      {
        initialEntries: ["/settings/owner"],
        appContext: { user: ADMIN_SESSION, isAdmin: true, isOwner: false },
      },
    );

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
    const { queryClient } = renderWithProviders(
      <Routes>
        <Route path="/settings/:username" element={<SettingsPage />} />
      </Routes>,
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
});
