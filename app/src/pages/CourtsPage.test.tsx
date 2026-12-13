import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
import type { Booking, Court, CourtClosure } from "../types/api";
import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";
import { CourtsPage } from "./CourtsPage";

const COURTS: Court[] = [
  {
    _id: "c1",
    name: "Massakenttä 1",
    booking_text: "",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 420,
    week_days_close: 1320,
    saturday_open: 480,
    saturday_close: 1260,
    sunday_open: 540,
    sunday_close: 1200,
    group: "Ulkokentät",
    targets: [],
    hour_precision: false,
  },
  {
    _id: "c2",
    name: "Massakenttä 2",
    booking_text: "",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 420,
    week_days_close: 1320,
    saturday_open: 480,
    saturday_close: 1260,
    sunday_open: 540,
    sunday_close: 1200,
    group: "Ulkokentät",
    targets: [],
    hour_precision: false,
  },
];

describe("CourtsPage court closures", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("closes multiple courts in one request with default start date, shows conflicting bookings unchecked by default, and cancels checked rows on save", async () => {
    const todayStr = getHelsinkiTodayStr();
    const conflictBooking: Booking = {
      _id: "b1",
      username: "matti",
      title: "Matti Meikäläinen",
      court_id: "c1",
      begin: `${todayStr}T08:00:00Z`,
      end: `${todayStr}T09:00:00Z`,
      weekday: -1,
      payment_type: "",
    };
    const conflictBooking2: Booking = {
      _id: "b2",
      username: "liisa",
      title: "Liisa Virtanen",
      court_id: "c2",
      begin: `${todayStr}T10:00:00Z`,
      end: `${todayStr}T11:00:00Z`,
      weekday: -1,
      payment_type: "cash",
    };

    const createdClosure: CourtClosure = {
      _id: "cl1",
      court_ids: ["c1", "c2"],
      start_date: todayStr,
      end_date: null,
      created_at: `${todayStr}T07:00:00Z`,
      updated_at: `${todayStr}T07:00:00Z`,
    };

    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ groups: ["Ulkokentät"] }));
    const getClosuresSpy = vi
      .spyOn(api, "getCourtClosures")
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([createdClosure]);
    const getConflictsSpy = vi
      .spyOn(api, "getCourtClosureConflicts")
      .mockResolvedValue([conflictBooking, conflictBooking2]);
    const saveClosureSpy = vi.spyOn(api, "saveCourtClosure").mockResolvedValue(createdClosure);

    const user = userEvent.setup();
    renderWithProviders(<CourtsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    await screen.findByText("Massakenttä 1");

    // Open "Sulje kohteita" dialog.
    await user.click(screen.getByRole("button", { name: "Sulje kohteita" }));
    const dialog = await screen.findByRole("dialog");

    // Click the "Ulkokentät" category chip to select both outdoor courts in one click.
    await user.click(within(dialog).getByRole("button", { name: "Ulkokentät" }));

    await waitFor(() => {
      expect(getConflictsSpy).toHaveBeenCalledWith(
        {
          court_ids: ["c1", "c2"],
          start_date: todayStr,
          end_date: null,
        },
        expect.any(AbortSignal),
      );
    });

    // Conflicting bookings appear in DataGrid, with NO rows checked by default.
    expect(await within(dialog).findByText("Matti Meikäläinen")).toBeInTheDocument();
    expect(within(dialog).getByText("Liisa Virtanen")).toBeInTheDocument();
    const checkboxes = within(dialog).getAllByRole("checkbox");
    for (const cb of checkboxes) {
      expect(cb).not.toBeChecked();
    }

    // Check only the first booking row (index 0 is header select-all, index 1 is first row).
    await user.click(checkboxes[1]);
    expect(within(dialog).getByText("1 varaus valittu peruutettavaksi")).toBeInTheDocument();

    // Save -> single request closes both courts and cancels only b1.
    await user.click(within(dialog).getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(saveClosureSpy).toHaveBeenCalledWith({
        court_ids: ["c1", "c2"],
        start_date: todayStr,
        end_date: null,
        cancel_booking_ids: ["b1"],
      });
    });
    await waitFor(() => {
      expect(getClosuresSpy).toHaveBeenCalledTimes(2);
    });
    expect(
      await screen.findByText("Kohteen sulkeminen tallennettiin onnistuneesti"),
    ).toBeInTheDocument();
  });

  it("locks start date when editing an active closure and allows removing the closure", async () => {
    const today = parseDateStr(getHelsinkiTodayStr());
    const pastStart = formatDateStr(today.subtract(2, "day"));
    const activeClosure: CourtClosure = {
      _id: "cl-active",
      court_ids: ["c1"],
      start_date: pastStart,
      end_date: null,
      created_at: `${pastStart}T07:00:00Z`,
      updated_at: `${pastStart}T07:00:00Z`,
    };

    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ groups: ["Ulkokentät"] }));
    vi.spyOn(api, "getCourtClosures")
      .mockResolvedValueOnce([activeClosure])
      .mockResolvedValueOnce([]);
    vi.spyOn(api, "getCourtClosureConflicts").mockResolvedValue([]);
    const deleteClosureSpy = vi.spyOn(api, "deleteCourtClosure").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(<CourtsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    // Edit button for active closure.
    const editBtn = await screen.findByRole("button", { name: /Muokkaa sulkemista/ });
    await user.click(editBtn);

    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText("Alkupäivää ei voi muuttaa sulkemisen alettua."),
    ).toBeInTheDocument();

    // Click "Poista sulkeminen" inside the dialog, then confirm.
    await user.click(within(dialog).getByRole("button", { name: "Poista sulkeminen" }));
    const dialogs = await screen.findAllByRole("dialog");
    const confirmDialog = dialogs[dialogs.length - 1];
    await user.click(within(confirmDialog).getByRole("button", { name: "Poista sulkeminen" }));

    await waitFor(() => {
      expect(deleteClosureSpy).toHaveBeenCalledWith("cl-active");
    });
    expect(
      await screen.findByText("Kohteen sulkeminen poistettiin onnistuneesti"),
    ).toBeInTheDocument();
  });
});
