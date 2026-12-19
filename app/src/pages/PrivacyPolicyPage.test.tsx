import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { queryKeys } from "../api/queryKeys";
import { setAppLanguage } from "../i18n";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
import type { Settings } from "../types/api";
import { PrivacyPolicyPage } from "./PrivacyPolicyPage";

describe("PrivacyPolicyPage", () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    await setAppLanguage("fi");
  });

  it("renders the built-in GDPR privacy policy in Finnish and switches cleanly to English", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        system_name: "LTS ajanvaraus",
        privacy_policy: {},
      }),
    );

    renderWithProviders(<PrivacyPolicyPage />, {
      initialEntries: ["/privacy"],
      appContext: {
        customization: {
          system_name: "LTS ajanvaraus",
          primary_color: "",
          secondary_color: "",
          logo_version: "",
        },
      },
    });

    expect(
      await screen.findByRole("heading", { level: 1, name: "Tietosuojaseloste" }),
    ).toBeInTheDocument();
    expect(await screen.findByText(/palvelussa LTS ajanvaraus/i)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: "1. Rekisterinpitäjä" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: "4. Evästeet ja selaimen tallennustila" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/varausten laskutukseen/i)).toBeInTheDocument();
    expect(screen.getByText(/Istuntoeväste \(user\)/i)).toBeInTheDocument();
    expect(screen.getByText(/tietosuojavaltuutetun toimistolle/i)).toBeInTheDocument();

    await setAppLanguage("en");

    expect(
      await screen.findByRole("heading", { level: 1, name: "Privacy policy" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/in LTS ajanvaraus in accordance/i)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: "1. Data controller" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: "4. Cookies and browser storage" }),
    ).toBeInTheDocument();
    expect(screen.getByText(/invoicing of bookings/i)).toBeInTheDocument();
    expect(screen.getByText(/Session cookie \(user\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Office of the Data Protection Ombudsman/i)).toBeInTheDocument();
  });

  it("shows custom text for a configured language and falls back to the built-in default for unconfigured languages", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        privacy_policy: {
          fi: "Lappeenrannan Tennisseura ry:n mukautettu tietosuojaseloste.",
        },
      }),
    );

    renderWithProviders(<PrivacyPolicyPage />, { initialEntries: ["/privacy"] });

    expect(
      await screen.findByText("Lappeenrannan Tennisseura ry:n mukautettu tietosuojaseloste."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { level: 2, name: "1. Rekisterinpitäjä" }),
    ).not.toBeInTheDocument();

    await setAppLanguage("en");

    expect(
      await screen.findByRole("heading", { level: 2, name: "1. Data controller" }),
    ).toBeInTheDocument();
  });

  it("allows admins to customize privacy policy per language, load defaults, reset, and save", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        system_name: "LTS ajanvaraus",
        privacy_policy: {},
      }),
    );
    const updateSpy = vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<PrivacyPolicyPage />, {
      initialEntries: ["/privacy"],
      appContext: { isAdmin: true },
    });

    expect(
      await screen.findByRole("heading", { level: 2, name: "Mukauta tietosuojaselostetta" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Oletus käytössä")).toBeInTheDocument();

    // Load default Finnish template into the editor.
    await user.click(screen.getByRole("button", { name: "Lataa oletusteksti" }));
    const fiInput = screen.getByLabelText("Mukautettu tietosuojaseloste (Suomi)");
    expect(fiInput).toHaveDisplayValue(/1\. Rekisterinpitäjä/);
    expect(screen.getByText("Mukautettu")).toBeInTheDocument();

    // Replace with custom Finnish text.
    await user.clear(fiInput);
    await user.type(fiInput, "Mukautettu suomenkielinen seloste");

    // Switch to English tab and enter custom English text.
    await user.click(screen.getByRole("tab", { name: "English" }));
    const enInput = screen.getByLabelText("Mukautettu tietosuojaseloste (English)");
    expect(enInput).toHaveValue("");
    await user.type(enInput, "Custom English privacy policy");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        privacy_policy: {
          fi: "Mukautettu suomenkielinen seloste",
          en: "Custom English privacy policy",
        },
      });
    });

    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.privacy_policy).toEqual({
      fi: "Mukautettu suomenkielinen seloste",
      en: "Custom English privacy policy",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Tietosuojaseloste tallennettiin onnistuneesti",
    );

    // Reset English back to default and save.
    await user.click(screen.getByRole("button", { name: "Palauta oletus" }));
    expect(enInput).toHaveValue("");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenLastCalledWith({
        privacy_policy: {
          fi: "Mukautettu suomenkielinen seloste",
        },
      });
    });
  });

  it("displays localized error message when saving privacy policy fails", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    vi.spyOn(api, "updateSettings").mockRejectedValue(new ApiError(400, "invalid_privacy_policy"));

    const user = userEvent.setup();
    renderWithProviders(<PrivacyPolicyPage />, {
      initialEntries: ["/privacy"],
      appContext: { isAdmin: true },
    });

    const fiInput = await screen.findByLabelText("Mukautettu tietosuojaseloste (Suomi)");
    await user.type(fiInput, "Test policy");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Virheellinen tietosuojaseloste (maks. 50 000 merkkiä per kieli)",
    );
  });
});
