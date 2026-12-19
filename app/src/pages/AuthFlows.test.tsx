import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { verifyTokenQueryOptions } from "../api/queries/auth";
import { createQueryClient } from "../api/queryClient";
import { queryKeys } from "../api/queryKeys";
import { AppProvider } from "../context/AppContext";
import {
  createTestQueryClient,
  createTestRouter,
  makeSettings,
  renderWithProviders,
  renderWithRoutes,
} from "../test/renderWithProviders";
import type { User } from "../types/api";
import { ActivateAccountPage } from "./ActivateAccountPage";
import { ChangePasswordPage } from "./ChangePasswordPage";
import { CreateUserPage } from "./CreateUserPage";
import { ForgotPasswordPage } from "./ForgotPasswordPage";
import { LogoutPage } from "./LogoutPage";
import { ResetPasswordPage } from "./ResetPasswordPage";
import { SignUpPage } from "./SignUpPage";

function makeUser(overrides?: Partial<User>): User {
  return {
    username: "uusi",
    name: "",
    email: "uusi@example.fi",
    street_address: "",
    postal_code: "",
    phone_number: "",
    level: "user",
    created_at: "2026-12-01T10:00:00Z",
    disabled: false,
    pending_activation: true,
    custom: [],
    ...overrides,
  };
}

describe("SignUpPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("creates an account with username and email and shows activation email confirmation", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: true }));
    const signupSpy = vi.spyOn(api, "signup").mockResolvedValue(makeUser());

    const user = userEvent.setup();
    renderWithProviders(<SignUpPage />, { initialEntries: ["/signup"] });

    await user.type(await screen.findByLabelText(/Käyttäjätunnus/i), "uusi");
    expect(screen.getByRole("link", { name: "tietosuojaselosteesta" })).toHaveAttribute(
      "href",
      "/privacy",
    );
    await user.type(screen.getByLabelText(/Sähköposti/i), "uusi@example.fi");
    await user.click(screen.getByRole("button", { name: "Rekisteröidy" }));

    await waitFor(() => {
      expect(signupSpy).toHaveBeenCalledWith("uusi", "uusi@example.fi", "fi");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Aktivointilinkki on lähetetty osoitteeseen uusi@example.fi",
    );
  });

  it("shows info alert when open registration is disabled", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: false }));

    renderWithProviders(<SignUpPage />, { initialEntries: ["/signup"] });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Vain pääkäyttäjä voi luoda uusia tunnuksia",
    );
  });
});

describe("ActivateAccountPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("verifies token, enforces 12-char password and matching confirmation, and activates account", async () => {
    const verifySpy = vi.spyOn(api, "verifyToken").mockResolvedValue({ username: "uusi" });
    const activateSpy = vi
      .spyOn(api, "activateAccount")
      .mockResolvedValue(makeUser({ pending_activation: false }));

    const user = userEvent.setup();
    renderWithRoutes([{ path: "/activate", element: <ActivateAccountPage /> }], {
      initialEntries: ["/activate?token=tok123"],
    });

    expect(await screen.findByText(/käyttäjätilille uusi/i)).toBeInTheDocument();
    expect(verifySpy).toHaveBeenCalledWith("tok123", "activation", expect.any(AbortSignal));

    // Rejects < 12 character password client-side.
    await user.type(screen.getByLabelText(/Uusi salasana/i), "short11char");
    await user.type(screen.getByLabelText(/Vahvista salasana/i), "short11char");
    await user.click(screen.getByRole("button", { name: "Aktivoi tili" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("vähintään 12 merkkiä");
    expect(activateSpy).not.toHaveBeenCalled();

    // Rejects mismatched confirmation.
    await user.clear(screen.getByLabelText(/Uusi salasana/i));
    await user.clear(screen.getByLabelText(/Vahvista salasana/i));
    await user.type(screen.getByLabelText(/Uusi salasana/i), "strongpassword12");
    await user.type(screen.getByLabelText(/Vahvista salasana/i), "differentpass12");
    await user.click(screen.getByRole("button", { name: "Aktivoi tili" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Salasanat eivät täsmää");
    expect(activateSpy).not.toHaveBeenCalled();

    // Succeeds with valid matching >= 12 character password.
    await user.clear(screen.getByLabelText(/Vahvista salasana/i));
    await user.type(screen.getByLabelText(/Vahvista salasana/i), "strongpassword12");
    await user.click(screen.getByRole("button", { name: "Aktivoi tili" }));

    await waitFor(() => {
      expect(activateSpy).toHaveBeenCalledWith("tok123", "strongpassword12");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Käyttäjätilisi on nyt aktivoitu! Voit nyt kirjautua sisään.",
    );
  });

  it("shows error when token is invalid or expired without retrying verification", async () => {
    const options = verifyTokenQueryOptions("expired", "activation");
    expect(options.retry).toBe(false);
    expect(options.staleTime).toBe(Number.POSITIVE_INFINITY);

    const verifySpy = vi
      .spyOn(api, "verifyToken")
      .mockRejectedValue(new ApiError(500, "invalid_or_expired_token"));

    renderWithRoutes([{ path: "/activate", element: <ActivateAccountPage /> }], {
      initialEntries: ["/activate?token=expired"],
      queryClient: createQueryClient({ queries: { gcTime: 0 } }),
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Linkki on virheellinen tai vanhentunut.",
    );
    expect(verifySpy).toHaveBeenCalledTimes(1);
  });
});

describe("ForgotPasswordPage & ResetPasswordPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("submits email and shows generic non-enumerating confirmation message", async () => {
    const forgotSpy = vi.spyOn(api, "forgotPassword").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(<ForgotPasswordPage />, { initialEntries: ["/forgot-password"] });

    await user.type(await screen.findByLabelText(/Sähköposti/i), "matti@example.fi");
    await user.click(screen.getByRole("button", { name: "Lähetä" }));

    await waitFor(() => {
      expect(forgotSpy).toHaveBeenCalledWith("matti@example.fi", "fi");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Jos antamallasi sähköpostiosoitteella löytyy käyttäjätili",
    );
  });

  it("verifies reset token and updates password with 12-char requirement", async () => {
    vi.spyOn(api, "verifyToken").mockResolvedValue({ username: "matti" });
    const resetSpy = vi.spyOn(api, "resetPassword").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithRoutes([{ path: "/reset-password", element: <ResetPasswordPage /> }], {
      initialEntries: ["/reset-password?token=reset123"],
    });

    expect(await screen.findByText(/matti/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/Uusi salasana/i), "newstrongpass12");
    await user.type(screen.getByLabelText(/Vahvista salasana/i), "newstrongpass12");
    await user.click(screen.getByRole("button", { name: "Vaihda salasana" }));

    await waitFor(() => {
      expect(resetSpy).toHaveBeenCalledWith("reset123", "newstrongpass12");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("Salasanasi on vaihdettu.");
  });
});

describe("ChangePasswordPage & CreateUserPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("enforces 12-char new password while allowing shorter legacy current password", async () => {
    const updateSpy = vi.spyOn(api, "updateUserPassword").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(<ChangePasswordPage />, {
      initialEntries: ["/change-password"],
      appContext: {
        user: {
          username: "matti",
          name: "Matti",
          email: "matti@example.fi",
          street_address: "Katu 1",
          postal_code: "53100",
          phone_number: "040",
          level: "user",
        },
      },
    });

    await user.type(await screen.findByLabelText(/Nykyinen salasana/i), "short6");
    await user.type(screen.getByLabelText(/Uusi salasana/i), "too-short11");
    await user.type(screen.getByLabelText(/Vahvista salasana/i), "too-short11");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("vähintään 12 merkkiä");
    expect(updateSpy).not.toHaveBeenCalled();

    await user.clear(screen.getByLabelText(/Uusi salasana/i));
    await user.clear(screen.getByLabelText(/Vahvista salasana/i));
    await user.type(screen.getByLabelText(/Uusi salasana/i), "strongpassword12");
    await user.type(screen.getByLabelText(/Vahvista salasana/i), "strongpassword12");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        current_password: "short6",
        new_password: "strongpassword12",
      });
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Salasana päivitettiin onnistuneesti",
    );
  });

  it("allows admin to create a user with username and email and sends activation link", async () => {
    const signupSpy = vi.spyOn(api, "signup").mockResolvedValue(makeUser());

    const user = userEvent.setup();
    renderWithProviders(<CreateUserPage />, {
      initialEntries: ["/create-user"],
      appContext: { isAdmin: true },
    });

    await user.type(await screen.findByLabelText(/Käyttäjätunnus/i), "uusi");
    await user.type(screen.getByLabelText(/Sähköposti/i), "uusi@example.fi");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(signupSpy).toHaveBeenCalledWith("uusi", "uusi@example.fi", "fi");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Käyttäjä uusi luotu. Aktivointilinkki on lähetetty osoitteeseen uusi@example.fi.",
    );
  });
});

describe("LogoutPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends only a single logout request under React StrictMode, clears user-scoped queries, and navigates to /login", async () => {
    vi.spyOn(api, "getSession").mockResolvedValue({
      username: "matti",
      name: "Matti",
      email: "matti@example.fi",
      street_address: "",
      postal_code: "",
      phone_number: "",
      level: "user",
    });
    vi.spyOn(api, "getCourts").mockResolvedValue([]);
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    const logoutSpy = vi.spyOn(api, "logout").mockResolvedValue();
    const queryClient = createTestQueryClient();
    queryClient.setQueryData(queryKeys.twoFactorStatus, {
      enabled: true,
      enabled_at: "2026-01-01T00:00:00Z",
      recovery_codes_remaining: 5,
    });
    queryClient.setQueryData(queryKeys.userDetails.detail("matti"), makeUser());

    const router = createTestRouter(
      [
        { path: "/logout", element: <LogoutPage /> },
        { path: "/login", element: <div>Login destination</div> },
      ],
      ["/logout"],
    );

    render(
      <StrictMode>
        <QueryClientProvider client={queryClient}>
          <AppProvider>
            <RouterProvider router={router} />
          </AppProvider>
        </QueryClientProvider>
      </StrictMode>,
    );

    expect(await screen.findByText("Login destination")).toBeInTheDocument();
    expect(logoutSpy).toHaveBeenCalledTimes(1);
    expect(queryClient.getQueryData(queryKeys.session)).toBeNull();
    expect(queryClient.getQueryData(queryKeys.twoFactorStatus)).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.userDetails.detail("matti"))).toBeUndefined();
    expect(queryClient.getQueryData(queryKeys.settings)).toBeDefined();
  });
});
