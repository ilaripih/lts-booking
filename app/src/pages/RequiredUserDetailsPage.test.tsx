import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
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
});
