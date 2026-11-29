import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { User } from "../types/api";
import { LoginPage } from "./LoginPage";

function makeUser(overrides?: Partial<User>): User {
  return {
    username: "matti",
    name: "Matti Meikäläinen",
    email: "matti@example.fi",
    street_address: "Kauppakatu 12",
    postal_code: "53100",
    phone_number: "040 123 4567",
    level: "user",
    created_at: "2026-01-01T10:00:00Z",
    disabled: false,
    custom: [],
    ...overrides,
  };
}

describe("LoginPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows signup button only when open_registration is enabled", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue({
      open_registration: true,
      groups: [],
      user_details: [],
      help_text: "",
    });

    renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    expect(await screen.findByRole("button", { name: "Rekisteröidy" })).toBeInTheDocument();
  });

  it("shows localized validation error when fields are empty", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue({
      open_registration: false,
      groups: [],
      user_details: [],
      help_text: "",
    });

    const user = userEvent.setup();
    renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Pakollinen kenttä jäi täyttämättä");
  });

  it("redirects to /settings/:username when user email is missing", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue({
      open_registration: false,
      groups: [],
      user_details: [],
      help_text: "",
    });
    vi.spyOn(api, "login").mockResolvedValue(makeUser({ username: "pekka", email: "" }));

    const user = userEvent.setup();
    const { appContext } = renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/settings/:username" element={<div>Settings Redirect Target</div>} />
        <Route path="/calendar" element={<div>Calendar Redirect Target</div>} />
      </Routes>,
      { initialEntries: ["/login"] },
    );

    await user.type(screen.getByLabelText(/Käyttäjätunnus/i), "pekka");
    await user.type(screen.getByLabelText(/Salasana/i), "password123");
    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    expect(await screen.findByText("Settings Redirect Target")).toBeInTheDocument();
    expect(appContext.setUser).toHaveBeenCalledWith(expect.objectContaining({ username: "pekka" }));
  });

  it("displays backend error when account is disabled", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue({
      open_registration: false,
      groups: [],
      user_details: [],
      help_text: "",
    });
    vi.spyOn(api, "login").mockRejectedValue(new ApiError(401, "account_disabled"));

    const user = userEvent.setup();
    renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    await user.type(screen.getByLabelText(/Käyttäjätunnus/i), "vanha");
    await user.type(screen.getByLabelText(/Salasana/i), "password123");
    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Käyttäjätili on lukittu. Vain pääkäyttäjä voi avata tilin.",
      );
    });
  });
});
