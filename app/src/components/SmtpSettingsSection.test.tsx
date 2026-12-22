import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { SessionUser, SmtpSettings } from "../types/api";
import { SmtpSettingsSection } from "./SmtpSettingsSection";

const ownerUser: SessionUser = {
  username: "owner",
  name: "Owner",
  email: "owner@example.com",
  street_address: "",
  postal_code: "",
  phone_number: "",
  level: "owner",
};

function makeSmtpSettings(overrides: Partial<SmtpSettings> = {}): SmtpSettings {
  return {
    host: "",
    port: "",
    username: "",
    has_password: false,
    from: "",
    tls_mode: "",
    encryption_key_configured: true,
    ...overrides,
  };
}

describe("SmtpSettingsSection", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("saves SMTP settings with password, clears password input after save, and never displays saved password", async () => {
    vi.spyOn(api, "getSmtpSettings").mockResolvedValue(makeSmtpSettings());
    const updateSpy = vi.spyOn(api, "updateSmtpSettings").mockResolvedValue(
      makeSmtpSettings({
        host: "smtp.example.com",
        port: "587",
        tls_mode: "starttls",
        from: "Club Booking <noreply@example.com>",
        username: "mailer@example.com",
        has_password: true,
      }),
    );

    const user = userEvent.setup();
    renderWithProviders(<SmtpSettingsSection />, {
      appContext: {
        user: ownerUser,
        isAdmin: true,
        isOwner: true,
      },
    });

    const hostInput = await screen.findByLabelText("SMTP-palvelin");
    await user.type(hostInput, "smtp.example.com");
    await user.type(
      screen.getByLabelText("Lähettäjäosoite (From)"),
      "Club Booking <noreply@example.com>",
    );
    await user.type(screen.getByLabelText("SMTP-käyttäjätunnus"), "mailer@example.com");
    const passwordInput = screen.getByLabelText("SMTP-salasana");
    await user.type(passwordInput, "super-secret-password");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        host: "smtp.example.com",
        port: "587",
        tls_mode: "starttls",
        from: "Club Booking <noreply@example.com>",
        username: "mailer@example.com",
        password: "super-secret-password",
      });
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Sähköpostiasetukset tallennettiin onnistuneesti",
    );
    expect(passwordInput).toHaveValue("");
    expect(screen.getByRole("button", { name: "Poista tallennettu salasana" })).toBeInTheDocument();
  });

  it("preserves or clears saved password and sends test email", async () => {
    vi.spyOn(api, "getSmtpSettings").mockResolvedValue(
      makeSmtpSettings({
        host: "smtp.example.com",
        port: "587",
        tls_mode: "starttls",
        from: "noreply@example.com",
        username: "mailer@example.com",
        has_password: true,
      }),
    );
    const updateSpy = vi.spyOn(api, "updateSmtpSettings").mockResolvedValue(
      makeSmtpSettings({
        host: "smtp.example.com",
        port: "587",
        tls_mode: "starttls",
        from: "noreply@example.com",
        username: "mailer@example.com",
        has_password: false,
      }),
    );
    const testSpy = vi
      .spyOn(api, "testSmtpSettings")
      .mockResolvedValue({ sent_to: "owner@example.com" });

    const user = userEvent.setup();
    renderWithProviders(<SmtpSettingsSection />, {
      appContext: {
        user: ownerUser,
        isAdmin: true,
        isOwner: true,
      },
    });

    // Saved password is never displayed in the input.
    const passwordInput = await screen.findByLabelText("SMTP-salasana");
    expect(passwordInput).toHaveValue("");

    // Owner can send a test email to their default email.
    expect(screen.getByLabelText("Vastaanottajan sähköposti")).toHaveValue("owner@example.com");
    await user.click(screen.getByRole("button", { name: "Lähetä testisähköposti" }));

    await waitFor(() => {
      expect(testSpy).toHaveBeenCalledWith({
        to: "owner@example.com",
        language: "fi",
      });
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Testisähköposti lähetettiin osoitteeseen owner@example.com",
    );

    // Owner can explicitly remove the saved password.
    await user.click(screen.getByRole("button", { name: "Poista tallennettu salasana" }));
    expect(screen.getByRole("button", { name: "Lähetä testisähköposti" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        host: "smtp.example.com",
        port: "587",
        tls_mode: "starttls",
        from: "noreply@example.com",
        username: "mailer@example.com",
        clear_password: true,
      });
    });
  });

  it("warns when server encryption key is missing and disables password field", async () => {
    vi.spyOn(api, "getSmtpSettings").mockResolvedValue(
      makeSmtpSettings({ encryption_key_configured: false }),
    );

    renderWithProviders(<SmtpSettingsSection />, {
      appContext: {
        user: ownerUser,
        isAdmin: true,
        isOwner: true,
      },
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("LTS_BOOKING_ENCRYPTION_KEY");
    expect(screen.getByLabelText("SMTP-salasana")).toBeDisabled();
  });

  it("validates invalid sender address before submitting", async () => {
    vi.spyOn(api, "getSmtpSettings").mockResolvedValue(makeSmtpSettings());
    const updateSpy = vi.spyOn(api, "updateSmtpSettings").mockResolvedValue(makeSmtpSettings());

    const user = userEvent.setup();
    renderWithProviders(<SmtpSettingsSection />, {
      appContext: {
        user: ownerUser,
        isAdmin: true,
        isOwner: true,
      },
    });

    await user.type(await screen.findByLabelText("SMTP-palvelin"), "smtp.example.com");
    await user.type(screen.getByLabelText("Lähettäjäosoite (From)"), "not-an-email");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Virheellinen lähettäjäosoite");
    expect(updateSpy).not.toHaveBeenCalled();
  });
});
