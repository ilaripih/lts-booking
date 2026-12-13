import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { createQueryClient } from "../api/queryClient";
import { queryKeys } from "../api/queryKeys";
import { makeSettings, renderWithRoutes } from "../test/renderWithProviders";
import type { Court } from "../types/api";
import { CourtPage } from "./CourtPage";

const EXISTING_COURT: Court = {
  _id: "507f1f77bcf86cd799439011",
  name: "Kenttä 1",
  booking_text: "Sisäkenttä",
  max_booking_length: 2,
  max_bookings: 4,
  cancellation_period: 12,
  week_days_open: 420,
  week_days_close: 1320,
  saturday_open: 480,
  saturday_close: 1260,
  sunday_open: 540,
  sunday_close: 1200,
  group: "Sisäkentät",
  targets: [],
  hour_precision: false,
};

describe("CourtPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders full labels and numerical inputs for booking constraints", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({ groups: ["Sisäkentät", "Ulkokentät"] }),
    );
    vi.spyOn(api, "getCourt").mockResolvedValue(EXISTING_COURT);

    renderWithRoutes([{ path: "/court/$courtId", element: <CourtPage /> }], {
      initialEntries: [`/court/${EXISTING_COURT._id}`],
      appContext: { isAdmin: true, courts: [EXISTING_COURT] },
    });

    const maxLengthInput = await screen.findByLabelText("Varauksen maksimikesto (tuntia)");
    const maxBookingsInput = screen.getByLabelText(
      "Voimassaolevien varausten maksimimäärä per käyttäjä",
    );
    const cancellationInput = screen.getByLabelText(
      "Viimeinen peruutusmahdollisuus (tunteja ennen varauksen alkua)",
    );

    expect(maxLengthInput).toHaveAttribute("type", "number");
    expect(maxLengthInput).toHaveValue(2);
    expect(maxBookingsInput).toHaveAttribute("type", "number");
    expect(maxBookingsInput).toHaveValue(4);
    expect(cancellationInput).toHaveAttribute("type", "number");
    expect(cancellationInput).toHaveValue(12);

    expect(screen.getByLabelText("Aukiolo ma-pe – Avataan")).toHaveValue("07:00");
    expect(screen.getByLabelText("Aukiolo ma-pe – Suljetaan")).toHaveValue("22:00");
    expect(screen.getByLabelText("Aukiolo la – Avataan")).toHaveValue("08:00");
    expect(screen.getByLabelText("Aukiolo la – Suljetaan")).toHaveValue("21:00");
    expect(screen.getByLabelText("Aukiolo su – Avataan")).toHaveValue("09:00");
    expect(screen.getByLabelText("Aukiolo su – Suljetaan")).toHaveValue("20:00");
  });

  it("validates HH:MM format and submits numeric values to saveCourt", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ groups: ["Sisäkentät"] }));
    const saveSpy = vi.spyOn(api, "saveCourt").mockResolvedValue({ _id: "newid123" });
    const queryClient = createQueryClient({ queries: { retry: false, gcTime: Infinity } });
    queryClient.setQueryData(queryKeys.courts, [EXISTING_COURT]);

    const user = userEvent.setup();
    renderWithRoutes(
      [
        { path: "/court/$courtId", element: <CourtPage /> },
        { path: "/courts", element: <div>Courts List</div> },
      ],
      {
        initialEntries: ["/court/new"],
        appContext: { isAdmin: true, courts: [EXISTING_COURT] },
        queryClient,
      },
    );

    const nameInput = await screen.findByLabelText(/Nimi/i);
    await user.type(nameInput, "Padel 2");

    const maxLengthInput = screen.getByLabelText("Varauksen maksimikesto (tuntia)");
    await user.clear(maxLengthInput);
    await user.type(maxLengthInput, "3");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(saveSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          _id: "new",
          name: "Padel 2",
          max_booking_length: 3,
          max_bookings: 4,
          cancellation_period: 12,
          week_days_open: 420,
          week_days_close: 1320,
        }),
      );
    });
    expect(queryClient.getQueryState(queryKeys.courts)?.isInvalidated).toBe(true);
    expect(await screen.findByText("Courts List")).toBeInTheDocument();
  });

  it("preserves unsaved local edits when the court query refetches in the background", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({ groups: ["Sisäkentät", "Ulkokentät"] }),
    );
    vi.spyOn(api, "getCourt")
      .mockResolvedValueOnce(EXISTING_COURT)
      .mockResolvedValueOnce({
        ...EXISTING_COURT,
        name: "Palvelimen Kenttä",
        max_bookings: 9,
      });

    const user = userEvent.setup();
    const { queryClient } = renderWithRoutes(
      [{ path: "/court/$courtId", element: <CourtPage /> }],
      {
        initialEntries: [`/court/${EXISTING_COURT._id}`],
        appContext: { isAdmin: true, courts: [EXISTING_COURT] },
      },
    );

    const nameInput = await screen.findByLabelText(/Nimi/i);
    await user.clear(nameInput);
    await user.type(nameInput, "Oma Kenttä");

    await queryClient.invalidateQueries({ queryKey: queryKeys.court.detail(EXISTING_COURT._id) });

    // Unedited field reflects refreshed server value; unsaved draft field stays intact.
    await waitFor(() => {
      expect(
        screen.getByLabelText("Voimassaolevien varausten maksimimäärä per käyttäjä"),
      ).toHaveValue(9);
    });
    expect(nameInput).toHaveValue("Oma Kenttä");
  });

  it("shows localized field-level validation errors for empty name, invalid number, and invalid HH:MM time", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ groups: ["Sisäkentät"] }));
    const saveSpy = vi.spyOn(api, "saveCourt").mockResolvedValue({ _id: "newid123" });

    const user = userEvent.setup();
    renderWithRoutes([{ path: "/court/$courtId", element: <CourtPage /> }], {
      initialEntries: ["/court/new"],
      appContext: { isAdmin: true, courts: [EXISTING_COURT] },
    });

    const nameInput = await screen.findByLabelText(/Nimi/i);
    const maxBookingsInput = screen.getByLabelText(
      "Voimassaolevien varausten maksimimäärä per käyttäjä",
    );
    const weekDaysOpenInput = screen.getByLabelText("Aukiolo ma-pe – Avataan");

    await user.clear(maxBookingsInput);
    await user.type(maxBookingsInput, "-1");
    await user.clear(weekDaysOpenInput);
    await user.type(weekDaysOpenInput, "25:00");

    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(nameInput).toBeInvalid();
    });
    expect(nameInput).toHaveAccessibleDescription("Pakollinen kenttä jäi täyttämättä");
    expect(maxBookingsInput).toBeInvalid();
    expect(maxBookingsInput).toHaveAccessibleDescription("Virheellinen numero");
    expect(weekDaysOpenInput).toBeInvalid();
    expect(weekDaysOpenInput).toHaveAccessibleDescription("Virheellinen kellonaika (muoto HH:MM)");
    expect(saveSpy).not.toHaveBeenCalled();
  });
});
