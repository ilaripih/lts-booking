import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { queryKeys } from "../api/queryKeys";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
import { RequiredUserDetailsPage } from "./RequiredUserDetailsPage";

describe("RequiredUserDetailsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("maps dependency dropdown by field name even when text fields precede dropdown fields", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        user_details: [
          {
            name: "Syntymävuosi",
            type: 0,
            options: [],
            dependency: null,
            unique: false,
            restricted: false,
          },
          {
            name: "Jäsenyystyyppi",
            type: 1,
            options: ["Aikuisjäsen", "Juniorijäsen"],
            dependency: null,
            unique: false,
            restricted: false,
          },
        ],
      }),
    );
    const updateSpy = vi.spyOn(api, "updateSettings").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(<RequiredUserDetailsPage />, {
      appContext: { isAdmin: true },
    });

    await screen.findByText("Syntymävuosi");

    await user.type(screen.getByLabelText("Nimi"), "Jäsennumero");
    await user.click(screen.getByRole("combobox", { name: "Riippuvuus (kenttä)" }));
    await user.click(await screen.findByRole("option", { name: "Jäsenyystyyppi" }));

    await user.click(screen.getByRole("combobox", { name: "Riippuvuus (valinta)" }));
    await user.click(await screen.findByRole("option", { name: "Aikuisjäsen" }));

    await user.click(screen.getByRole("button", { name: "Lisää" }));
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith({
        user_details: expect.arrayContaining([
          expect.objectContaining({
            name: "Jäsennumero",
            type: 0,
            dependency: { name: "Jäsenyystyyppi", value: "Aikuisjäsen" },
          }),
        ]),
      });
    });
  });

  it("validates duplicate field names and required dropdown options with localized field errors", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        user_details: [
          {
            name: "Syntymävuosi",
            type: 0,
            options: [],
            dependency: null,
            unique: false,
            restricted: false,
          },
        ],
      }),
    );

    const user = userEvent.setup();
    renderWithProviders(<RequiredUserDetailsPage />, {
      appContext: { isAdmin: true },
    });

    await screen.findByText("Syntymävuosi");

    const nameInput = screen.getByLabelText("Nimi");

    // Duplicate name validation
    await user.type(nameInput, "Syntymävuosi");
    await user.click(screen.getByRole("button", { name: "Lisää" }));

    await waitFor(() => {
      expect(nameInput).toBeInvalid();
    });
    expect(nameInput).toHaveAccessibleDescription("Kohde on jo olemassa");

    // Dropdown without options validation
    await user.clear(nameInput);
    await user.type(nameInput, "Pelitaso");
    await user.click(screen.getByRole("combobox", { name: "Tyyppi" }));
    await user.click(await screen.findByRole("option", { name: "Pudotusvalikko" }));

    const optionsInput = screen.getByLabelText("Vaihtoehdot (erottele pilkulla)");
    await user.click(screen.getByRole("button", { name: "Lisää" }));

    await waitFor(() => {
      expect(optionsInput).toBeInvalid();
    });
    expect(optionsInput).toHaveAccessibleDescription("Pakollinen kenttä jäi täyttämättä");

    // Adding valid comma-separated options succeeds
    await user.type(optionsInput, "Harraste, Kilpa");
    await user.click(screen.getByRole("button", { name: "Lisää" }));

    expect(await screen.findByText("Pelitaso")).toBeInTheDocument();
    expect(screen.getByText("Harraste, Kilpa")).toBeInTheDocument();
  });

  it("preserves unsaved field edits when settings refetches in the background", async () => {
    const getSettingsSpy = vi
      .spyOn(api, "getSettings")
      .mockResolvedValueOnce(
        makeSettings({
          user_details: [
            {
              name: "Syntymävuosi",
              type: 0,
              options: [],
              dependency: null,
              unique: false,
              restricted: false,
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        makeSettings({
          user_details: [
            {
              name: "Palvelimen Kenttä",
              type: 0,
              options: [],
              dependency: null,
              unique: false,
              restricted: false,
            },
          ],
        }),
      );

    const user = userEvent.setup();
    const { queryClient } = renderWithProviders(<RequiredUserDetailsPage />, {
      appContext: { isAdmin: true },
    });

    await screen.findByText("Syntymävuosi");

    await user.type(screen.getByLabelText("Nimi"), "Oma Lisäkenttä");
    await user.click(screen.getByRole("button", { name: "Lisää" }));
    expect(await screen.findByText("Oma Lisäkenttä")).toBeInTheDocument();

    await queryClient.invalidateQueries({ queryKey: queryKeys.settings });

    await waitFor(() => {
      expect(getSettingsSpy).toHaveBeenCalledTimes(2);
    });
    expect(screen.getByText("Oma Lisäkenttä")).toBeInTheDocument();
    expect(screen.queryByText("Palvelimen Kenttä")).not.toBeInTheDocument();
  });
});
