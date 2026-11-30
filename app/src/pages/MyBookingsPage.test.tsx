import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Booking, Court } from "../types/api";
import { MyBookingsPage } from "./MyBookingsPage";

const COURT_1: Court = {
  _id: "c1",
  name: "Kenttä 1",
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
  group: "Sisäkentät",
  targets: [],
  hour_precision: false,
};

describe("MyBookingsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("hides child bookings and cancels exact booking by _id", async () => {
    const futureBegin = new Date(Date.now() + 72 * 3_600_000).toISOString();
    const futureEnd = new Date(Date.now() + 73 * 3_600_000).toISOString();
    const pastWeeklyBegin = new Date(Date.now() - 7 * 24 * 3_600_000).toISOString();
    const pastWeeklyEnd = new Date(Date.now() - 7 * 24 * 3_600_000 + 3_600_000).toISOString();

    const oneOff: Booking[] = [
      {
        _id: "child-1",
        title: "Child Booking",
        court_id: "c1",
        begin: futureBegin,
        end: futureEnd,
        weekday: -1,
        parent: "parent-1",
      },
      {
        _id: "parent-1",
        title: "Turnaus",
        court_id: "c1",
        begin: futureBegin,
        end: futureEnd,
        weekday: -1,
      },
    ];
    const weekly: Booking[] = [
      {
        _id: "weekly-1",
        title: "Juniorivalmennus",
        court_id: "c1",
        begin: pastWeeklyBegin,
        end: pastWeeklyEnd,
        weekday: 1,
      },
    ];

    vi.spyOn(api, "getBookings").mockImplementation(async (query) =>
      query.booking_type === "weekly" ? weekly : oneOff,
    );
    const cancelSpy = vi.spyOn(api, "cancelBooking").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(<MyBookingsPage />, {
      appContext: { isAdmin: true, courts: [COURT_1] },
    });

    expect(await screen.findByText("Juniorivalmennus")).toBeInTheDocument();
    expect(screen.getByText("Turnaus")).toBeInTheDocument();
    expect(screen.queryByText("Child Booking")).not.toBeInTheDocument();

    // Cancel the weekly booking (even though its first begin date is in the past).
    const cancelButtons = screen.getAllByRole("button", { name: "Peruuta" });
    expect(cancelButtons).toHaveLength(2);
    await user.click(cancelButtons[0]);

    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Peruuta varaus" }));

    await waitFor(() => {
      expect(cancelSpy).toHaveBeenCalledWith("weekly-1");
    });
    expect(screen.queryByText("Juniorivalmennus")).not.toBeInTheDocument();
    expect(screen.getByText("Turnaus")).toBeInTheDocument();
  });
});
