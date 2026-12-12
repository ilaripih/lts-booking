import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { SessionUser } from "../types/api";
import { TwoFactorSection } from "./TwoFactorSection";

const MATTI_SESSION: SessionUser = {
  username: "matti",
  name: "Matti Meikäläinen",
  email: "matti@example.fi",
  street_address: "Kauppakatu 12",
  postal_code: "53100",
  phone_number: "040 123 4567",
  level: "user",
  two_factor_enabled: false,
};

describe("TwoFactorSection", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("enables 2FA after password check and TOTP confirmation, then displays recovery codes", async () => {
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: false,
      enabled_at: null,
      recovery_codes_remaining: 0,
    });
    const beginSpy = vi
      .spyOn(api, "beginTwoFactorSetup")
      .mockRejectedValueOnce(new ApiError(401, "invalid_current_password"))
      .mockResolvedValueOnce({
        setup_token: "setup-tok-1",
        secret: "JBSWY3DPEHPK3PXP",
        otpauth_uri:
          "otpauth://totp/LTS%20Booking:matti?secret=JBSWY3DPEHPK3PXP&issuer=LTS+Booking",
      });
    const confirmSpy = vi.spyOn(api, "confirmTwoFactorSetup").mockResolvedValue({
      recovery_codes: ["ABCD-EFGH-JKLM", "NPQR-STUV-WXYZ"],
    });

    const user = userEvent.setup();
    const { appContext } = renderWithProviders(<TwoFactorSection />, {
      appContext: { user: MATTI_SESSION },
    });

    expect(await screen.findByText("Ei käytössä")).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "Ota kaksivaiheinen tunnistautuminen käyttöön" }),
    );

    const dialog = screen.getByRole("dialog", {
      name: "Ota kaksivaiheinen tunnistautuminen käyttöön",
    });

    // Wrong password displays error.
    await user.type(within(dialog).getByLabelText(/Nykyinen salasana/i), "wrongpassword12");
    await user.click(within(dialog).getByRole("button", { name: "Jatka" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Väärä nykyinen salasana");

    // Correct password moves to QR + verification step.
    const pwdInput = within(dialog).getByLabelText(/Nykyinen salasana/i);
    await user.clear(pwdInput);
    await user.type(pwdInput, "password1234");
    await user.click(within(dialog).getByRole("button", { name: "Jatka" }));

    await waitFor(() => {
      expect(beginSpy).toHaveBeenLastCalledWith("password1234");
    });

    expect(
      await within(dialog).findByRole("img", {
        name: "QR-koodi todennussovelluksen käyttöönottoa varten",
      }),
    ).toBeInTheDocument();
    expect(within(dialog).getByText("JBSW Y3DP EHPK 3PXP")).toBeInTheDocument();

    // Confirm with 6-digit code.
    await user.type(within(dialog).getByLabelText(/6-numeroinen vahvistuskoodi/i), "123456");
    await user.click(within(dialog).getByRole("button", { name: "Vahvista ja ota käyttöön" }));

    await waitFor(() => {
      expect(confirmSpy).toHaveBeenCalledWith("setup-tok-1", "123456");
    });

    expect(await within(dialog).findByText("ABCD-EFGH-JKLM")).toBeInTheDocument();
    expect(within(dialog).getByText("NPQR-STUV-WXYZ")).toBeInTheDocument();
    expect(appContext.setUser).toHaveBeenCalledWith(
      expect.objectContaining({ username: "matti", two_factor_enabled: true }),
    );

    await user.click(within(dialog).getByRole("button", { name: "Valmis" }));
    expect(await screen.findByText("Käytössä")).toBeInTheDocument();
    expect(screen.getByText("2 palautuskoodia jäljellä")).toBeInTheDocument();
  });

  it("shows low recovery codes warning, regenerates recovery codes, and disables 2FA with password confirmation", async () => {
    vi.spyOn(api, "getTwoFactorStatus").mockResolvedValue({
      enabled: true,
      enabled_at: "2026-12-10T10:00:00Z",
      recovery_codes_remaining: 1,
    });
    const regenSpy = vi.spyOn(api, "regenerateRecoveryCodes").mockResolvedValue({
      recovery_codes: ["AAAA-BBBB-CCCC", "DDDD-EEEE-FFFF", "GGGG-HHHH-JJJJ"],
    });
    const disableSpy = vi.spyOn(api, "disableTwoFactor").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { appContext } = renderWithProviders(<TwoFactorSection />, {
      appContext: { user: { ...MATTI_SESSION, two_factor_enabled: true } },
    });

    expect(await screen.findByText("1 palautuskoodi jäljellä")).toBeInTheDocument();
    expect(screen.getByText(/Palautuskoodisi ovat käymässä vähiin/i)).toBeInTheDocument();

    // Regenerate recovery codes.
    await user.click(screen.getByRole("button", { name: "Luo uudet palautuskoodit" }));
    const regenDialog = screen.getByRole("dialog", { name: "Luo uudet palautuskoodit" });
    await user.type(within(regenDialog).getByLabelText(/Nykyinen salasana/i), "password1234");
    await user.click(within(regenDialog).getByRole("button", { name: "Luo uudet palautuskoodit" }));

    await waitFor(() => {
      expect(regenSpy).toHaveBeenCalledWith("password1234");
    });
    expect(await within(regenDialog).findByText("AAAA-BBBB-CCCC")).toBeInTheDocument();
    await user.click(within(regenDialog).getByRole("button", { name: "Valmis" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(await screen.findByText("3 palautuskoodia jäljellä")).toBeInTheDocument();

    // Disable 2FA.
    await user.click(
      await screen.findByRole("button", {
        name: "Poista kaksivaiheinen tunnistautuminen käytöstä",
      }),
    );
    const disableDialog = screen.getByRole("dialog", {
      name: "Poista kaksivaiheinen tunnistautuminen käytöstä",
    });
    await user.type(within(disableDialog).getByLabelText(/Nykyinen salasana/i), "password1234");
    await user.click(
      within(disableDialog).getByRole("button", {
        name: "Poista kaksivaiheinen tunnistautuminen käytöstä",
      }),
    );

    await waitFor(() => {
      expect(disableSpy).toHaveBeenCalledWith("password1234");
    });
    expect(appContext.setUser).toHaveBeenCalledWith(
      expect.objectContaining({ username: "matti", two_factor_enabled: false }),
    );
    expect(await screen.findByText("Ei käytössä")).toBeInTheDocument();
  });
});
