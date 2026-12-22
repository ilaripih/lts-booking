import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { queryKeys } from "../api/queryKeys";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
import type { Settings } from "../types/api";
import { CustomizationPage } from "./CustomizationPage";

describe("CustomizationPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads customization settings, saves system name and colors, and updates settings cache", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        system_name: "",
        primary_color: "",
        secondary_color: "",
        logo_version: "",
      }),
    );
    const updateSpy = vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<CustomizationPage />, {
      appContext: { isAdmin: true },
    });

    const nameInput = await screen.findByLabelText("Järjestelmän nimi");
    await user.type(nameInput, "LTS ajanvaraus");

    const primaryInput = screen.getByLabelText("Pääväri");
    await user.clear(primaryInput);
    await user.type(primaryInput, "#004488");

    const secondaryInput = screen.getByLabelText("Toissijainen väri");
    await user.clear(secondaryInput);
    await user.type(secondaryInput, "#118844");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        system_name: "LTS ajanvaraus",
        primary_color: "#004488",
        secondary_color: "#118844",
      });
    });

    expect(queryClient.getQueryData<Settings>(queryKeys.settings)).toEqual(
      expect.objectContaining({
        system_name: "LTS ajanvaraus",
        primary_color: "#004488",
        secondary_color: "#118844",
      }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Mukautukset tallennettiin onnistuneesti",
    );
  });

  it("validates hex color format before submitting", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    const updateSpy = vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(<CustomizationPage />, { appContext: { isAdmin: true } });

    const primaryInput = await screen.findByLabelText("Pääväri");
    await user.clear(primaryInput);
    await user.type(primaryInput, "blue");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Virheellinen värikoodi (käytä muotoa #RRGGBB)",
    );
    expect(updateSpy).not.toHaveBeenCalled();
  });

  it("uploads and deletes custom logo with confirmation", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({ system_name: "LTS ajanvaraus", logo_version: "" }),
    );
    const uploadSpy = vi.spyOn(api, "uploadLogo").mockResolvedValue({ logo_version: "hash999" });
    const deleteSpy = vi.spyOn(api, "deleteLogo").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { container, queryClient } = renderWithProviders(<CustomizationPage />, {
      appContext: { isAdmin: true },
    });

    expect(await screen.findByText("Ei mukautettua logoa")).toBeInTheDocument();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();
    const logoFile = new File(["<svg xmlns='http://www.w3.org/2000/svg'/>"], "club.svg", {
      type: "image/svg+xml",
    });
    if (fileInput) {
      await user.upload(fileInput, logoFile);
    }

    await waitFor(() => {
      expect(uploadSpy).toHaveBeenCalledWith(logoFile);
    });
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.logo_version).toBe("hash999");
    expect(screen.getByRole("img", { name: "LTS ajanvaraus" })).toHaveAttribute(
      "src",
      "/api/logo?v=hash999",
    );

    await user.click(screen.getByRole("button", { name: "Poista logo" }));
    await user.click(await screen.findByRole("button", { name: "Vahvista" }));

    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalled();
    });
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.logo_version).toBe("");
    expect(await screen.findByText("Ei mukautettua logoa")).toBeInTheDocument();
  });

  it("shows public calendar toggle as disabled for non-owner admins and lets owners toggle it", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ public_calendar: false }));
    const getSmtpSpy = vi.spyOn(api, "getSmtpSettings").mockResolvedValue({
      host: "",
      port: "",
      username: "",
      has_password: false,
      from: "",
      tls_mode: "",
      encryption_key_configured: true,
    });
    const updateSpy = vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const { unmount } = renderWithProviders(<CustomizationPage />, {
      appContext: { isAdmin: true, isOwner: false },
    });

    const adminSwitch = await screen.findByRole("switch", {
      name: "Näytä kalenteri vierailijoille ilman kirjautumista",
    });
    expect(adminSwitch).not.toBeChecked();
    expect(adminSwitch).toBeDisabled();
    expect(
      screen.getByText("Vain omistaja voi muuttaa kalenterin näkyvyyttä."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Sähköpostiasetukset (SMTP)" }),
    ).not.toBeInTheDocument();
    expect(getSmtpSpy).not.toHaveBeenCalled();

    unmount();

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<CustomizationPage />, {
      appContext: { isAdmin: true, isOwner: true },
    });

    const ownerSwitch = await screen.findByRole("switch", {
      name: "Näytä kalenteri vierailijoille ilman kirjautumista",
    });
    expect(ownerSwitch).not.toBeChecked();
    expect(ownerSwitch).toBeEnabled();
    expect(
      screen.queryByText("Vain omistaja voi muuttaa kalenterin näkyvyyttä."),
    ).not.toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { name: "Sähköpostiasetukset (SMTP)" }),
    ).toBeInTheDocument();
    expect(getSmtpSpy).toHaveBeenCalledTimes(1);

    await user.click(ownerSwitch);

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({ public_calendar: true });
    });
    expect(queryClient.getQueryData<Settings>(queryKeys.settings)?.public_calendar).toBe(true);
    expect(ownerSwitch).toBeChecked();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Kalenterin näkyvyys päivitettiin onnistuneesti",
    );

    // Rolls back toggle state if saving fails.
    updateSpy.mockRejectedValueOnce(new Error("unauthorized"));
    await user.click(ownerSwitch);
    expect(await screen.findByRole("alert")).toHaveTextContent("Ei riittäviä oikeuksia");
    expect(ownerSwitch).toBeChecked();
  });

  it("resets colors to defaults, updates live preview reactively, and preserves unsaved edits on background refetch", async () => {
    vi.spyOn(api, "getSettings")
      .mockResolvedValueOnce(
        makeSettings({
          system_name: "Vanha nimi",
          primary_color: "#004488",
          secondary_color: "#118844",
        }),
      )
      .mockResolvedValueOnce(
        makeSettings({
          system_name: "Palvelimen nimi",
          primary_color: "#223344",
          secondary_color: "#556677",
        }),
      );
    const updateSpy = vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<CustomizationPage />, {
      appContext: { isAdmin: true },
    });

    const nameInput = await screen.findByLabelText("Järjestelmän nimi");
    await user.clear(nameInput);
    await user.type(nameInput, "Oma nimi");

    // Live preview updates reactively via form.Subscribe.
    expect(screen.getByLabelText("Esikatselu")).toHaveTextContent("Oma nimi");

    // Background refetch updates untouched color fields without clobbering edited system name.
    await queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    await waitFor(() => {
      expect(screen.getByLabelText("Toissijainen väri")).toHaveValue("#556677");
    });
    expect(nameInput).toHaveValue("Oma nimi");

    // Reset default colors populates defaults and persists empty overrides on save.
    await user.click(screen.getByRole("button", { name: "Palauta oletusvärit" }));
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        system_name: "Oma nimi",
        primary_color: "",
        secondary_color: "",
      });
    });
  });
});
