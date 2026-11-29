import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
import type { SessionUser, Settings, User } from "../types/api";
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

  it("shows dependent custom fields dynamically and hides change password when admin edits another user", async () => {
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
});
