import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Booking, BookingsPageResponse, Court } from "../types/api";
import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";
import { AllBookingsPage } from "./AllBookingsPage";

const COURTS: Court[] = [
  {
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
  },
  {
    _id: "c2",
    name: "Kenttä 2",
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
  },
];

function makeBooking(
  id: string,
  title: string,
  isoBegin: string,
  isoEnd: string,
  overrides: Partial<Booking> = {},
): Booking {
  return {
    _id: id,
    username: "matti",
    title,
    court_id: "c1",
    begin: isoBegin,
    end: isoEnd,
    paid_at: null,
    payment_type: "cash",
    weekday: -1,
    ...overrides,
  };
}

const PAGE_1_LINK_NEXT =
  "/api/bookings?booking_type=one-off&date_begin=2026-10-30&date_end=2026-11-30&limit=25&sort_desc=true&after=cursor-p1";
const PAGE_2_LINK_PREV =
  "/api/bookings?booking_type=one-off&date_begin=2026-10-30&date_end=2026-11-30&limit=25&sort_desc=true&before=cursor-p2";

const PAGE_1: BookingsPageResponse = {
  bookings: [
    makeBooking("b1", "Matti Meikäläinen", "2026-11-29T16:00:00Z", "2026-11-29T17:00:00Z", {
      username: "matti",
    }),
    makeBooking("b2", "Liisa Virtanen", "2026-11-28T16:00:00Z", "2026-11-28T17:00:00Z", {
      username: "liisa",
    }),
  ],
  limit: 25,
  has_next: true,
  has_prev: false,
  next_cursor: "cursor-p1",
  links: { next: PAGE_1_LINK_NEXT },
};

const PAGE_2: BookingsPageResponse = {
  bookings: [
    makeBooking("b3", "Pekka Pelaaja", "2026-11-27T16:00:00Z", "2026-11-27T17:00:00Z", {
      username: "pekka",
    }),
  ],
  limit: 25,
  has_next: false,
  has_prev: true,
  prev_cursor: "cursor-p2",
  links: { prev: PAGE_2_LINK_PREV },
};

describe("AllBookingsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads the first page from server, renders User links, and navigates forward and backward via cursor links", async () => {
    const getPageSpy = vi.spyOn(api, "getBookingsPage").mockResolvedValue(PAGE_1);
    const getLinkSpy = vi
      .spyOn(api, "getBookingsPageLink")
      .mockResolvedValueOnce(PAGE_2)
      .mockResolvedValueOnce(PAGE_1);
    const user = userEvent.setup();

    const expectedEnd = getHelsinkiTodayStr();
    const expectedBegin = formatDateStr(parseDateStr(expectedEnd).subtract(1, "month"));

    renderWithProviders(<AllBookingsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenCalledWith(
        {
          date_begin: expectedBegin,
          date_end: expectedEnd,
          my_bookings: false,
          sort_desc: true,
          booking_type: "one-off",
          limit: 25,
        },
        expect.any(AbortSignal),
      );
    });

    expect(await screen.findByText("Matti Meikäläinen")).toBeInTheDocument();
    expect(screen.getByText("Liisa Virtanen")).toBeInTheDocument();
    expect(screen.getAllByText("Kenttä 1").length).toBeGreaterThan(0);
    expect(screen.getByRole("columnheader", { name: "Käyttäjä" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "matti" })).toHaveAttribute("href", "/user/matti");
    expect(screen.getByRole("link", { name: "liisa" })).toHaveAttribute("href", "/user/liisa");
    expect(screen.getByText("1–25 / yli 25")).toBeInTheDocument();

    // Navigate to next page using server-provided cursor link.
    const nextButton = screen.getByRole("button", { name: "Mene seuraavalle sivulle" });
    await waitFor(() => {
      expect(nextButton).toBeEnabled();
    });
    await user.click(nextButton);

    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(1, PAGE_1_LINK_NEXT, expect.any(AbortSignal));
    });
    expect(await screen.findByText("Pekka Pelaaja")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "pekka" })).toHaveAttribute("href", "/user/pekka");
    expect(screen.queryByText("Matti Meikäläinen")).not.toBeInTheDocument();
    expect(screen.getByText("26–26 / 26")).toBeInTheDocument();
    expect(nextButton).toBeDisabled();

    // Navigate back to previous page using server-provided prev cursor link.
    const prevButton = screen.getByRole("button", { name: "Mene edelliselle sivulle" });
    expect(prevButton).toBeEnabled();
    await user.click(prevButton);

    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(2, PAGE_2_LINK_PREV, expect.any(AbortSignal));
    });
    expect(await screen.findByText("Matti Meikäläinen")).toBeInTheDocument();
    expect(prevButton).toBeDisabled();
  });

  it("filters bookings by court, user, and payment status and resets pagination", async () => {
    const getPageSpy = vi.spyOn(api, "getBookingsPage").mockResolvedValue(PAGE_1);
    const getLinkSpy = vi.spyOn(api, "getBookingsPageLink").mockResolvedValue(PAGE_2);
    const user = userEvent.setup();

    renderWithProviders(<AllBookingsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    expect(await screen.findByText("Matti Meikäläinen")).toBeInTheDocument();

    // Move to page 2 first so we verify filter changes reset back to page 1.
    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    expect(await screen.findByText("Pekka Pelaaja")).toBeInTheDocument();
    expect(getLinkSpy).toHaveBeenCalledTimes(1);

    // Filter by Court ("Kenttä 2" -> court_id: "c2").
    await user.click(screen.getByRole("combobox", { name: "Kohde" }));
    await user.click(await screen.findByRole("option", { name: "Kenttä 2" }));

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          court_id: "c2",
          limit: 25,
          sort_desc: true,
        }),
        expect.any(AbortSignal),
      );
    });

    // Filter by User ("matti" + Enter).
    const userInput = screen.getByRole("textbox", { name: "Käyttäjä" });
    await user.type(userInput, "matti{Enter}");

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          court_id: "c2",
          username: "matti",
        }),
        expect.any(AbortSignal),
      );
    });

    // Filter by Payment status ("Maksettu" -> paid: true).
    await user.click(screen.getByRole("combobox", { name: "Maksutila" }));
    await user.click(await screen.findByRole("option", { name: "Maksettu" }));

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          court_id: "c2",
          username: "matti",
          paid: true,
        }),
        expect.any(AbortSignal),
      );
    });

    // Switch Payment status to "Ei maksettu" -> paid: false.
    await user.click(screen.getByRole("combobox", { name: "Maksutila" }));
    await user.click(await screen.findByRole("option", { name: "Ei maksettu" }));

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          court_id: "c2",
          username: "matti",
          paid: false,
        }),
        expect.any(AbortSignal),
      );
    });

    // Clear User filter and reset Court & Payment status back to All.
    await user.click(screen.getByRole("button", { name: "Tyhjennä käyttäjäsuodatin" }));
    await user.click(screen.getByRole("combobox", { name: "Kohde" }));
    await user.click(await screen.findByRole("option", { name: "Kaikki kohteet" }));
    await user.click(screen.getByRole("combobox", { name: "Maksutila" }));
    await user.click(await screen.findByRole("option", { name: "Kaikki" }));

    await waitFor(() => {
      const lastQuery = getPageSpy.mock.calls.at(-1)?.[0];
      expect(lastQuery).toBeDefined();
      expect(lastQuery).not.toHaveProperty("court_id");
      expect(lastQuery).not.toHaveProperty("username");
      expect(lastQuery).not.toHaveProperty("paid");
    });
  });

  it("resets to first page when page size or server sort order changes", async () => {
    const getPageSpy = vi.spyOn(api, "getBookingsPage").mockResolvedValue(PAGE_1);
    const getLinkSpy = vi.spyOn(api, "getBookingsPageLink").mockResolvedValue(PAGE_2);
    const user = userEvent.setup();

    renderWithProviders(<AllBookingsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    expect(await screen.findByText("Matti Meikäläinen")).toBeInTheDocument();

    // Move to page 2 first so we verify changes reset back to page 0 without cursor.
    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    expect(await screen.findByText("Pekka Pelaaja")).toBeInTheDocument();
    expect(getLinkSpy).toHaveBeenCalledTimes(1);

    // Change page size to 50 -> triggers fresh first-page request with limit=50.
    await user.click(screen.getByRole("combobox", { name: "Rivejä per sivu:" }));
    await user.click(await screen.findByRole("option", { name: "50" }));

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          limit: 50,
          sort_desc: true,
        }),
        expect.any(AbortSignal),
      );
    });

    // Click Time column header to toggle server sort direction to ascending.
    await user.click(screen.getByRole("columnheader", { name: /Aika/ }));

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          limit: 50,
          sort_desc: false,
        }),
        expect.any(AbortSignal),
      );
    });
  });

  it("displays translated error alert when page fetch fails", async () => {
    vi.spyOn(api, "getBookingsPage").mockRejectedValue(new ApiError(400, "invalid_cursor"));

    renderWithProviders(<AllBookingsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("Virheellinen sivutuskursori");
  });
});
