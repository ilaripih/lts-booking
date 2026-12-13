import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Booking, BookingsPageResponse, Court } from "../types/api";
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

function makePage(
  bookings: Booking[],
  overrides?: Partial<BookingsPageResponse>,
): BookingsPageResponse {
  return {
    bookings,
    limit: 25,
    has_next: false,
    has_prev: false,
    links: {},
    ...overrides,
  };
}

describe("MyBookingsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads server-paginated weekly and one-off bookings with exclude_children and reloads after cancel", async () => {
    const futureBegin = new Date(Date.now() + 72 * 3_600_000).toISOString();
    const futureEnd = new Date(Date.now() + 73 * 3_600_000).toISOString();
    const pastWeeklyBegin = new Date(Date.now() - 7 * 24 * 3_600_000).toISOString();
    const pastWeeklyEnd = new Date(Date.now() - 7 * 24 * 3_600_000 + 3_600_000).toISOString();

    const oneOff: Booking[] = [
      {
        _id: "parent-1",
        title: "Turnaus",
        court_id: "c1",
        begin: futureBegin,
        end: futureEnd,
        weekday: -1,
      },
    ];
    let weekly: Booking[] = [
      {
        _id: "weekly-1",
        title: "Juniorivalmennus",
        court_id: "c1",
        begin: pastWeeklyBegin,
        end: pastWeeklyEnd,
        weekday: 1,
      },
    ];

    const getPageSpy = vi.spyOn(api, "getBookingsPage").mockImplementation(async (query) => {
      if (query.booking_type === "weekly") {
        return makePage(weekly);
      }
      return makePage(oneOff);
    });
    const cancelSpy = vi.spyOn(api, "cancelBooking").mockImplementation(async (id) => {
      weekly = weekly.filter((b) => b._id !== id);
    });

    const user = userEvent.setup();
    renderWithProviders(<MyBookingsPage />, {
      appContext: { isAdmin: true, courts: [COURT_1] },
    });

    expect(await screen.findByText("Juniorivalmennus")).toBeInTheDocument();
    expect(screen.getByText("Turnaus")).toBeInTheDocument();

    expect(getPageSpy).toHaveBeenCalledWith(
      {
        my_bookings: true,
        booking_type: "weekly",
        exclude_children: true,
        sort_desc: true,
        limit: 25,
      },
      expect.any(AbortSignal),
    );
    expect(getPageSpy).toHaveBeenCalledWith(
      {
        my_bookings: true,
        booking_type: "one-off",
        exclude_children: true,
        sort_desc: true,
        limit: 25,
      },
      expect.any(AbortSignal),
    );

    // Cancel the weekly booking (even though its first begin date is in the past).
    const cancelButtons = screen.getAllByRole("button", { name: "Peruuta" });
    expect(cancelButtons).toHaveLength(2);
    await user.click(cancelButtons[0]);

    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Peruuta varaus" }));

    await waitFor(() => {
      expect(cancelSpy).toHaveBeenCalledWith("weekly-1", undefined);
    });
    await waitFor(() => {
      expect(screen.queryByText("Juniorivalmennus")).not.toBeInTheDocument();
    });
    expect(screen.getByText("Turnaus")).toBeInTheDocument();
  });

  it("paginates regular user bookings forward and backward using server cursor links", async () => {
    const nextLink =
      "/api/bookings?booking_type=one-off&exclude_children=true&limit=25&my_bookings=true&sort_desc=true&after=cur-1";
    const prevLink =
      "/api/bookings?booking_type=one-off&exclude_children=true&limit=25&my_bookings=true&sort_desc=true&before=cur-2";

    const page1 = makePage(
      [
        {
          _id: "b1",
          title: "Matti Meikäläinen",
          court_id: "c1",
          begin: "2026-11-29T10:00:00Z",
          end: "2026-11-29T11:00:00Z",
          weekday: -1,
        },
      ],
      { has_next: true, next_cursor: "cur-1", links: { next: nextLink } },
    );
    const page2 = makePage(
      [
        {
          _id: "b2",
          title: "Matti Meikäläinen",
          court_id: "c1",
          begin: "2026-11-20T14:00:00Z",
          end: "2026-11-20T15:00:00Z",
          weekday: -1,
        },
      ],
      { has_prev: true, prev_cursor: "cur-2", links: { prev: prevLink } },
    );

    const getPageSpy = vi.spyOn(api, "getBookingsPage").mockResolvedValue(page1);
    const getLinkSpy = vi
      .spyOn(api, "getBookingsPageLink")
      .mockResolvedValueOnce(page2)
      .mockResolvedValueOnce(page1);

    const user = userEvent.setup();
    renderWithProviders(<MyBookingsPage />, {
      appContext: { isAdmin: false, courts: [COURT_1] },
    });

    expect(await screen.findByText("1–25 / yli 25")).toBeInTheDocument();
    expect(getPageSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("heading", { name: "Vakiovuorot" })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(1, nextLink, expect.any(AbortSignal));
    });
    expect(await screen.findByText("26–26 / 26")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Mene edelliselle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(2, prevLink, expect.any(AbortSignal));
    });
    expect(await screen.findByText("1–25 / yli 25")).toBeInTheDocument();
  });
});
