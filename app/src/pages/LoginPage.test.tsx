import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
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

function RedirectTarget() {
  const location = useLocation();
  const returnTo =
    typeof location.state === "object" && location.state !== null && "returnTo" in location.state
      ? String(location.state.returnTo)
      : "";
  return <div data-testid="redirect-target">{`${location.pathname}|${returnTo}`}</div>;
}

describe("LoginPage", () => {
  afterEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it("shows signup link only when open_registration is enabled and always shows forgot password link", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: true }));

    renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    expect(await screen.findByRole("link", { name: "Rekisteröidy" })).toHaveAttribute(
      "href",
      "/signup",
    );
    expect(screen.getByRole("link", { name: "Unohditko salasanan?" })).toHaveAttribute(
      "href",
      "/forgot-password",
    );
  });

  it("renders custom logo on login page when logo_version is set", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));

    renderWithProviders(<LoginPage />, {
      initialEntries: ["/login"],
      appContext: {
        customization: {
          system_name: "LTS ajanvaraus",
          primary_color: "",
          secondary_color: "",
          logo_version: "abc123",
        },
      },
    });

    const img = await screen.findByRole("img", { name: "LTS ajanvaraus" });
    expect(img).toHaveAttribute("src", "/api/logo?v=abc123");
  });

  it("shows localized validation error when fields are empty", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));

    const user = userEvent.setup();
    renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Pakollinen kenttä jäi täyttämättä");
  });

  it("redirects to /settings/:username when user email is missing", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));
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

  it("preserves redirect target state after login", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));
    vi.spyOn(api, "login").mockResolvedValue(makeUser());

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/edit-booking/:bookingId" element={<RedirectTarget />} />
      </Routes>,
      {
        initialEntries: [
          {
            pathname: "/login",
            state: {
              from: "/edit-booking/b1",
              fromState: { returnTo: "/calendar?date=2026-12-05&group=Padel" },
            },
          },
        ],
      },
    );

    await user.type(screen.getByLabelText(/Käyttäjätunnus/i), "matti");
    await user.type(screen.getByLabelText(/Salasana/i), "password123");
    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    expect(await screen.findByTestId("redirect-target")).toHaveTextContent(
      "/edit-booking/b1|/calendar?date=2026-12-05&group=Padel",
    );
  });

  it("displays backend error when account is disabled", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));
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

  it("handles 2FA challenge with authenticator code and recovery code toggle", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));
    vi.spyOn(api, "login").mockResolvedValue({
      two_factor_required: true,
      challenge_token: "chal-123",
    });
    const login2faSpy = vi
      .spyOn(api, "loginTwoFactor")
      .mockRejectedValueOnce(new ApiError(401, "invalid_two_factor_code"))
      .mockResolvedValueOnce(makeUser({ two_factor_enabled: true }));

    const user = userEvent.setup();
    const { appContext } = renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/calendar" element={<div>Calendar Redirect Target</div>} />
      </Routes>,
      { initialEntries: ["/login"] },
    );

    await user.type(screen.getByLabelText(/Käyttäjätunnus/i), "matti");
    await user.type(screen.getByLabelText(/Salasana/i), "password1234");
    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    expect(
      await screen.findByRole("heading", { name: "Kaksivaiheinen vahvistus" }),
    ).toBeInTheDocument();

    // Invalid authenticator code shows localized error.
    await user.type(screen.getByLabelText(/6-numeroinen vahvistuskoodi/i), "000000");
    await user.click(screen.getByRole("button", { name: "Vahvista" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Virheellinen vahvistuskoodi");
    expect(login2faSpy).toHaveBeenNthCalledWith(1, "chal-123", "000000", false);

    // Switch to recovery code mode and succeed.
    await user.click(screen.getByRole("button", { name: "Käytä palautuskoodia" }));
    await user.type(screen.getByLabelText(/Palautuskoodi/i), "ABCD-EFGH-JKLM");
    await user.click(screen.getByRole("button", { name: "Vahvista" }));

    await waitFor(() => {
      expect(login2faSpy).toHaveBeenNthCalledWith(2, "chal-123", "ABCD-EFGH-JKLM", true);
    });
    expect(await screen.findByText("Calendar Redirect Target")).toBeInTheDocument();
    expect(appContext.setUser).toHaveBeenCalledWith(expect.objectContaining({ username: "matti" }));
  });

  it("returns to password step when 2FA challenge expires", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));
    vi.spyOn(api, "login").mockResolvedValue({
      two_factor_required: true,
      challenge_token: "chal-expired",
    });
    vi.spyOn(api, "loginTwoFactor").mockRejectedValue(
      new ApiError(401, "invalid_or_expired_challenge"),
    );

    const user = userEvent.setup();
    renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    await user.type(screen.getByLabelText(/Käyttäjätunnus/i), "matti");
    await user.type(screen.getByLabelText(/Salasana/i), "password1234");
    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    await user.type(await screen.findByLabelText(/6-numeroinen vahvistuskoodi/i), "123456");
    await user.click(screen.getByRole("button", { name: "Vahvista" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Vahvistusistunto vanheni. Kirjaudu sisään uudelleen.",
    );
    expect(screen.getByLabelText(/Salasana/i)).toBeInTheDocument();
    expect(window.sessionStorage.getItem("lts-booking-2fa-challenge")).toBeNull();
  });

  it("restores pending 2FA challenge from sessionStorage across page reloads and clears it on success", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));
    vi.spyOn(api, "login").mockResolvedValue({
      two_factor_required: true,
      challenge_token: "chal-persist",
    });
    const login2faSpy = vi
      .spyOn(api, "loginTwoFactor")
      .mockResolvedValue(makeUser({ two_factor_enabled: true }));

    const user = userEvent.setup();
    const firstRender = renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    await user.type(screen.getByLabelText(/Käyttäjätunnus/i), "matti");
    await user.type(screen.getByLabelText(/Salasana/i), "password1234");
    await user.click(screen.getByRole("button", { name: "Kirjaudu sisään" }));

    expect(
      await screen.findByRole("heading", { name: "Kaksivaiheinen vahvistus" }),
    ).toBeInTheDocument();
    expect(window.sessionStorage.getItem("lts-booking-2fa-challenge")).toContain("chal-persist");

    // Simulate a mobile tab reload or Vite HMR full reload by unmounting and remounting.
    firstRender.unmount();

    const { appContext } = renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/calendar" element={<div>Calendar Redirect Target</div>} />
      </Routes>,
      { initialEntries: ["/login"] },
    );

    expect(
      await screen.findByRole("heading", { name: "Kaksivaiheinen vahvistus" }),
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/6-numeroinen vahvistuskoodi/i), "654321");
    await user.click(screen.getByRole("button", { name: "Vahvista" }));

    await waitFor(() => {
      expect(login2faSpy).toHaveBeenCalledWith("chal-persist", "654321", false);
    });
    expect(await screen.findByText("Calendar Redirect Target")).toBeInTheDocument();
    expect(appContext.setUser).toHaveBeenCalledWith(expect.objectContaining({ username: "matti" }));
    expect(window.sessionStorage.getItem("lts-booking-2fa-challenge")).toBeNull();
  });

  it("discards expired stored 2FA challenge and shows password login", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));
    window.sessionStorage.setItem(
      "lts-booking-2fa-challenge",
      JSON.stringify({
        challengeToken: "chal-old",
        expiresAt: Date.now() - 1000,
        useRecoveryCode: false,
      }),
    );

    renderWithProviders(<LoginPage />, { initialEntries: ["/login"] });

    expect(await screen.findByLabelText(/Salasana/i)).toBeInTheDocument();
    expect(window.sessionStorage.getItem("lts-booking-2fa-challenge")).toBeNull();
  });
});
