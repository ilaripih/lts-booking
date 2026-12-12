import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import {
  CALENDAR_POLL_INTERVAL_MS,
  calendarBookingsQueryOptions,
  calendarCourtClosuresQueryOptions,
  getCalendarBookingsQueryParams,
} from "../api/queries/calendar";
import { createQueryClient } from "../api/queryClient";
import { queryKeys } from "../api/queryKeys";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Booking, Court, SessionUser } from "../types/api";
import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";
import { CalendarPage } from "./CalendarPage";
import { EditBookingPage } from "./EditBookingPage";

const COURTS: Court[] = [
  {
    _id: "c1",
    name: "Kenttä 1",
    booking_text: "Kovapintainen sisäkenttä.",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 600,
    week_days_close: 720,
    saturday_open: 600,
    saturday_close: 720,
    sunday_open: 600,
    sunday_close: 720,
    group: "Sisäkentät",
    targets: [],
    hour_precision: false,
  },
  {
    _id: "c2",
    name: "Padel 1",
    booking_text: "",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 600,
    week_days_close: 720,
    saturday_open: 600,
    saturday_close: 720,
    sunday_open: 600,
    sunday_close: 720,
    group: "Padel",
    targets: [],
    hour_precision: true,
  },
];

const MEMBER_USER: SessionUser = {
  username: "matti",
  name: "Matti Meikäläinen",
  email: "matti@example.fi",
  street_address: "Kauppakatu 1",
  postal_code: "53100",
  phone_number: "0401234567",
  level: "user",
};

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function setDocumentVisibility(state: DocumentVisibilityState) {
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    value: state,
  });
  document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
}

describe("CalendarPage", () => {
  afterEach(() => {
    vi.useRealTimers();
    setDocumentVisibility("visible");
    vi.restoreAllMocks();
  });

  it("filters courts by category, persists the last selected category, and renders merged own links, custom titles, and anonymized slots", async () => {
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    vi.spyOn(api, "getBookings").mockResolvedValue([
      {
        _id: "b1",
        username: "matti",
        title: "Matti Meikäläinen",
        court_id: "c1",
        begin: "2026-12-01T08:00:00Z", // 10:00 EET (600 min)
        end: "2026-12-01T09:00:00Z", // 11:00 EET (660 min)
        weekday: -1,
      },
      {
        _id: "b2",
        title: "Juniorivalmennus",
        court_id: "c2",
        begin: "2026-12-01T08:00:00Z",
        end: "2026-12-01T09:00:00Z",
        weekday: -1,
      },
      {
        _id: "b3",
        title: "",
        court_id: "c1",
        begin: "2026-12-01T09:00:00Z", // 11:00 EET (660 min)
        end: "2026-12-01T10:00:00Z", // 12:00 EET (720 min)
        weekday: -1,
      },
    ]);

    const user = userEvent.setup();
    const { unmount } = renderWithProviders(<CalendarPage />, {
      appContext: { courts: COURTS, courtsLoading: false },
    });

    expect(await screen.findByRole("columnheader", { name: "Kenttä 1" })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Padel 1" })).toBeInTheDocument();

    // Own booking renders once as a merged link; public custom title and anonymized booking render as non-links.
    const ownLinks = screen.getAllByRole("link", { name: "Matti Meikäläinen" });
    expect(ownLinks).toHaveLength(1);
    expect(ownLinks[0]).toHaveAttribute("href", "/edit-booking/b1");
    expect(screen.queryByRole("link", { name: "Juniorivalmennus" })).not.toBeInTheDocument();
    expect(screen.getByText("Juniorivalmennus")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Varattu" })).not.toBeInTheDocument();
    expect(screen.getAllByText("Varattu").length).toBeGreaterThan(0);

    // Filter to Padel category -> Kenttä 1 hidden, Padel 1 visible.
    await user.click(screen.getByRole("button", { name: /^Padel\b/ }));

    expect(screen.queryByRole("columnheader", { name: "Kenttä 1" })).not.toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Padel 1" })).toBeInTheDocument();

    // Re-mounting /calendar without ?group defaults to the user's last selected category ("Padel").
    unmount();
    renderWithProviders(<CalendarPage />, {
      appContext: { courts: COURTS, courtsLoading: false },
    });

    expect(await screen.findByRole("columnheader", { name: "Padel 1" })).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Kenttä 1" })).not.toBeInTheDocument();
  });

  it("supports toggling between Grid and Slot Finder views, setting desired duration via popover, and booking in place", async () => {
    const futureDate = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(2, "day"));
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    let booked = false;
    const getBookingsSpy = vi.spyOn(api, "getBookings").mockImplementation(async () =>
      booked
        ? [
            {
              _id: "b-new",
              username: "matti",
              title: "Matti Meikäläinen",
              court_id: "c1",
              begin: `${futureDate}T08:00:00Z`,
              end: `${futureDate}T09:30:00Z`,
              weekday: -1,
            },
          ]
        : [],
    );
    const bookCourtSpy = vi.spyOn(api, "bookCourt").mockImplementation(async () => {
      booked = true;
    });

    const queryClient = createQueryClient({ queries: { retry: false } });
    const bookingsPageKey = queryKeys.bookingsPage.page({ limit: 25, my_bookings: true });
    queryClient.setQueryData(bookingsPageKey, {
      bookings: [],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${futureDate}`],
        appContext: { courts: COURTS, courtsLoading: false, user: MEMBER_USER },
        queryClient,
      },
    );

    expect(await screen.findByRole("columnheader", { name: "Kenttä 1" })).toBeInTheDocument();

    // Adjust Desired Duration via the Hours & Minutes popover (1h -> 1h 30min).
    await user.click(screen.getByRole("button", { name: "Toivottu kesto: 1h" }));
    await user.click(screen.getByRole("button", { name: "30 min" }));
    await user.keyboard("{Escape}");

    // Switch to Slot Finder view ("Vapaat ajat").
    await user.click(screen.getByRole("button", { name: "Vapaat ajat" }));
    expect(screen.queryByRole("columnheader", { name: "Kenttä 1" })).not.toBeInTheDocument();

    // Open Book dialog by clicking Kenttä 1 at 10:00 -> inherits 1h 30min preferred duration.
    await user.click(screen.getByRole("button", { name: "Varaa Kenttä 1 klo 10:00" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Varaa")).toBeInTheDocument();
    expect(within(dialog).getByText("Kovapintainen sisäkenttä.")).toBeInTheDocument();
    expect(within(dialog).getByText("10:00 – 11:30")).toBeInTheDocument();

    getBookingsSpy.mockClear();
    await user.click(within(dialog).getByRole("button", { name: "Varaa kohde" }));

    await waitFor(() => {
      expect(bookCourtSpy).toHaveBeenCalledWith({
        court_id: "c1",
        date: futureDate,
        time_begin: 600,
        time_end: 690,
        recurring: false,
        extra_info: "",
      });
    });
    expect(await screen.findByText("Varaus tehtiin onnistuneesti")).toBeInTheDocument();
    await waitFor(() => {
      expect(getBookingsSpy).toHaveBeenCalledWith(
        {
          date_begin: futureDate,
          date_end: futureDate,
          recurring: true,
        },
        expect.any(AbortSignal),
      );
    });
    expect(queryClient.getQueryState(bookingsPageKey)?.isInvalidated).toBe(true);
  });

  it("auto-opens Book dialog from post-login bookCourt/bookTime query params and returns to same date and category after EditBookingPage", async () => {
    const futureDate = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(2, "day"));
    const futureBooking = {
      _id: "b-future",
      username: "matti",
      title: "Matti Meikäläinen",
      court_id: "c2",
      begin: `${futureDate}T08:00:00Z`, // 10:00 EET (600 min)
      end: `${futureDate}T09:00:00Z`, // 11:00 EET (660 min)
      weekday: -1,
      created_at: `${futureDate}T07:00:00Z`,
      payment_type: "not_paid" as const,
      extra_info: "",
    };

    const getBookingsSpy = vi.spyOn(api, "getBookings").mockImplementation(async (query) => {
      if (query.date_begin === futureDate) {
        return [futureBooking];
      }
      return [];
    });
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    vi.spyOn(api, "getBooking").mockResolvedValue(futureBooking);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${futureDate}&group=Padel&bookCourt=c2&bookTime=660`],
        appContext: { courts: COURTS, courtsLoading: false, user: MEMBER_USER },
      },
    );

    // Arriving with bookCourt & bookTime opens Book dialog automatically on Padel 1 at 11:00.
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Padel 1")).toBeInTheDocument();
    expect(within(dialog).getByText("11:00 – 12:00")).toBeInTheDocument();
    // Full-hours-only court hides minutes control in Book dialog.
    expect(within(dialog).queryByRole("group", { name: "Minuutit" })).not.toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "Peruuta" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    // Open EditBookingPage from the filtered future calendar, then click "Sulje".
    await user.click(await screen.findByRole("link", { name: "Matti Meikäläinen" }));
    expect(await screen.findByRole("heading", { name: "Varauksen tiedot" })).toBeInTheDocument();
    getBookingsSpy.mockClear();

    await user.click(screen.getByRole("button", { name: "Sulje" }));

    expect(await screen.findByRole("heading", { name: "Kalenteri" })).toBeInTheDocument();
    await waitFor(() => {
      expect(getBookingsSpy).toHaveBeenCalledWith(
        {
          date_begin: futureDate,
          date_end: futureDate,
          recurring: true,
        },
        expect.any(AbortSignal),
      );
    });
    expect(await screen.findByRole("columnheader", { name: "Padel 1" })).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Kenttä 1" })).not.toBeInTheDocument();
  });

  it("hides closed courts by default and reveals them with conflicting bookings when toggled on", async () => {
    const futureDate = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(3, "day"));
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([
      {
        _id: "cl1",
        court_ids: ["c1"],
        start_date: futureDate,
        end_date: null,
        created_at: `${futureDate}T00:00:00Z`,
        updated_at: `${futureDate}T00:00:00Z`,
      },
    ]);
    vi.spyOn(api, "getBookings").mockResolvedValue([
      {
        _id: "b-conflict",
        username: "matti",
        title: "Matti Konflikti",
        court_id: "c1",
        begin: `${futureDate}T08:00:00Z`, // 10:00 EET
        end: `${futureDate}T09:00:00Z`, // 11:00 EET
        weekday: -1,
      },
    ]);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${futureDate}`],
        appContext: { courts: COURTS, courtsLoading: false },
      },
    );

    // By default c1 is hidden and only Padel 1 is shown.
    expect(await screen.findByRole("columnheader", { name: "Padel 1" })).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: /Kenttä 1/ })).not.toBeInTheDocument();
    expect(screen.queryByText("Matti Konflikti")).not.toBeInTheDocument();

    // Toggle "Näytä suljetut kohteet" ON -> Kenttä 1 appears with "Suljettu" badge and conflicting booking.
    await user.click(screen.getByRole("switch", { name: "Näytä suljetut kohteet" }));

    expect(screen.getByRole("columnheader", { name: "Kenttä 1 (Suljettu)" })).toBeInTheDocument();
    expect(screen.getByText("Suljettu")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Matti Konflikti" })).toBeInTheDocument();
  });

  it("shows an all-courts-closed info message when all courts in the view are closed", async () => {
    const futureDate = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(3, "day"));
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([
      {
        _id: "cl-all",
        court_ids: ["c1", "c2"],
        start_date: futureDate,
        end_date: futureDate,
        created_at: `${futureDate}T00:00:00Z`,
        updated_at: `${futureDate}T00:00:00Z`,
      },
    ]);
    vi.spyOn(api, "getBookings").mockResolvedValue([]);

    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${futureDate}`],
        appContext: { courts: COURTS, courtsLoading: false },
      },
    );

    expect(
      await screen.findByText("Kaikki kohteet ovat suljettuina tänä päivänä."),
    ).toBeInTheDocument();
  });

  it("renders cached days immediately without a blocking spinner and refreshes stale cached days in the background", async () => {
    const day1 = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(4, "day"));
    const day2 = formatDateStr(parseDateStr(day1).add(1, "day"));

    let day1FetchCount = 0;
    const staleRefreshDeferred = createDeferred<Booking[]>();

    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    const getBookingsSpy = vi.spyOn(api, "getBookings").mockImplementation(async (query) => {
      if (query.date_begin === day1) {
        day1FetchCount += 1;
        if (day1FetchCount === 1) {
          return [
            {
              _id: "b-day1",
              title: "Päivä 1 varaus",
              court_id: "c1",
              begin: `${day1}T08:00:00Z`,
              end: `${day1}T09:00:00Z`,
              weekday: -1,
            },
          ];
        }
        return staleRefreshDeferred.promise;
      }
      return [
        {
          _id: "b-day2",
          title: "Päivä 2 varaus",
          court_id: "c1",
          begin: `${day2}T08:00:00Z`,
          end: `${day2}T09:00:00Z`,
          weekday: -1,
        },
      ];
    });

    const queryClient = createQueryClient({ queries: { retry: false } });
    const user = userEvent.setup();

    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${day1}`],
        appContext: { courts: COURTS, courtsLoading: false },
        queryClient,
      },
    );

    expect(await screen.findByText("Päivä 1 varaus")).toBeInTheDocument();
    expect(day1FetchCount).toBe(1);

    // Move forward to day 2.
    await user.click(screen.getByRole("button", { name: "Seuraava päivä" }));
    expect(await screen.findByText("Päivä 2 varaus")).toBeInTheDocument();

    // Return to fresh cached day 1 -> renders immediately from cache with no blocking spinner or refetch.
    await user.click(screen.getByRole("button", { name: "Edellinen päivä" }));
    expect(screen.getByText("Päivä 1 varaus")).toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "Ladataan..." })).not.toBeInTheDocument();
    expect(day1FetchCount).toBe(1);

    // Move back to day 2, mark day 1 stale, then return to day 1.
    await user.click(screen.getByRole("button", { name: "Seuraava päivä" }));
    expect(await screen.findByText("Päivä 2 varaus")).toBeInTheDocument();

    await queryClient.invalidateQueries({
      queryKey: queryKeys.bookings.list(getCalendarBookingsQueryParams(day1)),
      refetchType: "none",
    });

    await user.click(screen.getByRole("button", { name: "Edellinen päivä" }));

    // Cached day 1 renders immediately without a blocking spinner while refreshing in the background.
    expect(screen.getByText("Päivä 1 varaus")).toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "Ladataan..." })).not.toBeInTheDocument();
    expect(screen.getByTestId("calendar-refresh-indicator")).toBeInTheDocument();
    expect(day1FetchCount).toBe(2);
    expect(getBookingsSpy).toHaveBeenCalledWith(
      getCalendarBookingsQueryParams(day1),
      expect.any(AbortSignal),
    );

    staleRefreshDeferred.resolve([
      {
        _id: "b-day1-updated",
        title: "Päivä 1 päivitetty",
        court_id: "c1",
        begin: `${day1}T08:00:00Z`,
        end: `${day1}T09:00:00Z`,
        weekday: -1,
      },
    ]);

    expect(await screen.findByText("Päivä 1 päivitetty")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByTestId("calendar-refresh-indicator")).not.toBeInTheDocument();
    });
  });

  it("prefetches the adjacent day on hover so switching days reuses the cached response", async () => {
    const day1 = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(6, "day"));
    const day2 = formatDateStr(parseDateStr(day1).add(1, "day"));

    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    const getBookingsSpy = vi.spyOn(api, "getBookings").mockImplementation(async (query) => {
      if (query.date_begin === day2) {
        return [
          {
            _id: "b-prefetched",
            title: "Esiladattu varaus",
            court_id: "c1",
            begin: `${day2}T08:00:00Z`,
            end: `${day2}T09:00:00Z`,
            weekday: -1,
          },
        ];
      }
      return [];
    });

    const queryClient = createQueryClient({ queries: { retry: false } });
    const user = userEvent.setup();

    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${day1}`],
        appContext: { courts: COURTS, courtsLoading: false },
        queryClient,
      },
    );

    expect(await screen.findByRole("columnheader", { name: "Kenttä 1" })).toBeInTheDocument();

    const nextDayButton = screen.getByRole("button", { name: "Seuraava päivä" });
    await user.hover(nextDayButton);

    await waitFor(() => {
      expect(getBookingsSpy).toHaveBeenCalledWith(
        getCalendarBookingsQueryParams(day2),
        expect.any(AbortSignal),
      );
    });

    const day2CallsAfterHover = getBookingsSpy.mock.calls.filter(
      ([query]) => query.date_begin === day2,
    ).length;
    expect(day2CallsAfterHover).toBe(1);

    await user.click(nextDayButton);
    expect(screen.getByText("Esiladattu varaus")).toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "Ladataan..." })).not.toBeInTheDocument();
    expect(getBookingsSpy.mock.calls.filter(([query]) => query.date_begin === day2)).toHaveLength(
      1,
    );
  });

  it("polls every 20s while visible, pauses polling when hidden, and refetches on window focus", async () => {
    const futureDate = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(5, "day"));

    // Verify declarative TanStack Query polling options.
    const bookingsOpts = calendarBookingsQueryOptions(futureDate);
    const closuresOpts = calendarCourtClosuresQueryOptions(futureDate);
    expect(bookingsOpts.refetchInterval).toBe(CALENDAR_POLL_INTERVAL_MS);
    expect(bookingsOpts.refetchIntervalInBackground).toBe(false);
    expect(bookingsOpts.refetchOnWindowFocus).toBe(true);
    expect(closuresOpts.refetchInterval).toBe(CALENDAR_POLL_INTERVAL_MS);
    expect(closuresOpts.refetchIntervalInBackground).toBe(false);
    expect(closuresOpts.refetchOnWindowFocus).toBe(true);

    vi.useFakeTimers();

    let bookingsCallCount = 0;
    const getBookingsSpy = vi.spyOn(api, "getBookings").mockImplementation(async () => {
      bookingsCallCount += 1;
      return [
        {
          _id: `b-poll-${bookingsCallCount}`,
          title: `Kierros ${bookingsCallCount}`,
          court_id: "c1",
          begin: `${futureDate}T08:00:00Z`,
          end: `${futureDate}T09:00:00Z`,
          weekday: -1,
        },
      ];
    });
    const getClosuresSpy = vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);

    const queryClient = createQueryClient({ queries: { retry: false } });

    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${futureDate}`],
        appContext: { courts: COURTS, courtsLoading: false },
        queryClient,
      },
    );

    async function advancePollTimers(ms: number) {
      await act(async () => {
        if (ms > 0) {
          await vi.advanceTimersByTimeAsync(ms);
        }
        await vi.advanceTimersByTimeAsync(1);
        await vi.advanceTimersByTimeAsync(1);
      });
    }

    // Flush initial fetch.
    await advancePollTimers(0);
    expect(screen.getByText("Kierros 1")).toBeInTheDocument();
    expect(getBookingsSpy).toHaveBeenCalledTimes(1);
    expect(getClosuresSpy).toHaveBeenCalledTimes(1);

    // While tab is visible, advancing 20s triggers live polling.
    await advancePollTimers(CALENDAR_POLL_INTERVAL_MS);
    expect(getBookingsSpy).toHaveBeenCalledTimes(2);
    expect(getClosuresSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByText("Kierros 2")).toBeInTheDocument();

    // Hide tab -> polling pauses even across multiple 20s intervals.
    act(() => {
      setDocumentVisibility("hidden");
    });
    await advancePollTimers(CALENDAR_POLL_INTERVAL_MS * 2);
    expect(getBookingsSpy).toHaveBeenCalledTimes(2);
    expect(getClosuresSpy).toHaveBeenCalledTimes(2);

    // Return to tab -> refetches immediately on focus/visibility.
    act(() => {
      setDocumentVisibility("visible");
    });
    await advancePollTimers(0);
    expect(getBookingsSpy).toHaveBeenCalledTimes(3);
    expect(getClosuresSpy).toHaveBeenCalledTimes(3);
    expect(screen.getByText("Kierros 3")).toBeInTheDocument();
  });
});
