import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { createQueryClient } from "../api/queryClient";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Court, StatisticsQuery, StatisticsResponse } from "../types/api";
import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";
import { StatisticsPage } from "./StatisticsPage";

const COURTS: Court[] = [
  {
    _id: "c1",
    name: "Massa 1",
    booking_text: "",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 600,
    week_days_close: 840,
    saturday_open: 600,
    saturday_close: 720,
    sunday_open: 600,
    sunday_close: 720,
    group: "Ulkokentät",
    targets: [],
    hour_precision: false,
  },
  {
    _id: "c2",
    name: "Massa 2",
    booking_text: "",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 600,
    week_days_close: 840,
    saturday_open: 600,
    saturday_close: 720,
    sunday_open: 600,
    sunday_close: 720,
    group: "Ulkokentät",
    targets: [],
    hour_precision: false,
  },
  {
    _id: "c3",
    name: "Padel 1",
    booking_text: "",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 600,
    week_days_close: 840,
    saturday_open: 600,
    saturday_close: 720,
    sunday_open: 600,
    sunday_close: 720,
    group: "Padel",
    targets: [],
    hour_precision: false,
  },
];

const SAMPLE_STATS: StatisticsResponse = {
  date_begin: "2026-06-01",
  date_end: "2026-06-02",
  min_hour: 10,
  max_hour: 13,
  summary: {
    total_days: 2,
    open_days: 2,
    total_bookings: 137,
    user_bookings: 100,
    org_bookings: 37,
    total_hours: 18.5,
    user_hours: 13.5,
    org_hours: 5.0,
    available_hours: 40,
    hours_per_day: 9.25,
    utilization_rate: 46.25,
  },
  weekdays: [
    {
      weekday: 1,
      day_count: 1,
      open_day_count: 1,
      total_hours: 10.5,
      user_hours: 7.5,
      org_hours: 3.0,
      hours_per_day: 10.5,
      hours: [
        {
          hour: 10,
          available_hours: 2,
          user_hours: 1,
          org_hours: 0.5,
          total_hours: 1.5,
          user_utilization_rate: 50,
          org_utilization_rate: 25,
          utilization_rate: 75,
        },
        {
          hour: 11,
          available_hours: 2,
          user_hours: 1,
          org_hours: 0,
          total_hours: 1,
          user_utilization_rate: 50,
          org_utilization_rate: 0,
          utilization_rate: 50,
        },
        {
          hour: 12,
          available_hours: 2,
          user_hours: 0,
          org_hours: 0,
          total_hours: 0,
          user_utilization_rate: 0,
          org_utilization_rate: 0,
          utilization_rate: 0,
        },
      ],
    },
    {
      weekday: 2,
      day_count: 1,
      open_day_count: 1,
      total_hours: 8.0,
      user_hours: 6.0,
      org_hours: 2.0,
      hours_per_day: 8.0,
      hours: [
        {
          hour: 10,
          available_hours: 2,
          user_hours: 0.5,
          org_hours: 0.5,
          total_hours: 1,
          user_utilization_rate: 25,
          org_utilization_rate: 25,
          utilization_rate: 50,
        },
        {
          hour: 11,
          available_hours: 2,
          user_hours: 0,
          org_hours: 0,
          total_hours: 0,
          user_utilization_rate: 0,
          org_utilization_rate: 0,
          utilization_rate: 0,
        },
        {
          hour: 12,
          available_hours: 2,
          user_hours: 0,
          org_hours: 0,
          total_hours: 0,
          user_utilization_rate: 0,
          org_utilization_rate: 0,
          utilization_rate: 0,
        },
      ],
    },
  ],
};

const PADEL_STATS: StatisticsResponse = {
  ...SAMPLE_STATS,
  summary: {
    ...SAMPLE_STATS.summary,
    total_bookings: 42,
    user_bookings: 30,
    org_bookings: 12,
  },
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

describe("StatisticsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads default last-30-days statistics across all courts and renders totals and represented weekday charts only", async () => {
    const getStatsSpy = vi.spyOn(api, "getStatistics").mockResolvedValue(SAMPLE_STATS);
    const expectedEnd = getHelsinkiTodayStr();
    const expectedBegin = formatDateStr(parseDateStr(expectedEnd).subtract(29, "day"));

    renderWithProviders(<StatisticsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    await waitFor(() => {
      expect(getStatsSpy).toHaveBeenCalledWith(
        {
          date_begin: expectedBegin,
          date_end: expectedEnd,
          court_ids: ["c1", "c2", "c3"],
        },
        expect.any(AbortSignal),
      );
    });

    // Summary KPIs
    expect(await screen.findByText("137")).toBeInTheDocument();
    expect(screen.getByText("18,5 h")).toBeInTheDocument();
    expect(screen.getByText("9,3 h")).toBeInTheDocument();
    expect(screen.getByText("46,3 %")).toBeInTheDocument();
    expect(screen.getByText("5,0 h")).toBeInTheDocument();

    // Legend for individual users vs organization bookings
    expect(screen.getByText("Käyttäjien varaukset")).toBeInTheDocument();
    expect(screen.getByText("Organisaation varaukset")).toBeInTheDocument();

    // Only the 2 represented weekdays are rendered (Monday & Tuesday), not unrepresented weekdays
    expect(screen.getByRole("heading", { name: "Maanantai" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Tiistai" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Keskiviikko" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Sunnuntai" })).not.toBeInTheDocument();

    // Peak percentage annotations appear on the charts
    expect(screen.getByText("75 %")).toBeInTheDocument();
    expect(screen.getByText("50 %")).toBeInTheDocument();
  });

  it("resets court selection to all courts in newly chosen category and supports court multi-select", async () => {
    const getStatsSpy = vi.spyOn(api, "getStatistics").mockResolvedValue(SAMPLE_STATS);
    const user = userEvent.setup();

    renderWithProviders(<StatisticsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    await waitFor(() => {
      expect(getStatsSpy).toHaveBeenCalledTimes(1);
    });

    // Switch category to Ulkokentät -> court filter defaults to [c1, c2]
    await user.click(screen.getByRole("combobox", { name: "Kategoria" }));
    await user.click(await screen.findByRole("option", { name: "Ulkokentät" }));

    await waitFor(() => {
      expect(getStatsSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          court_ids: ["c1", "c2"],
        }),
        expect.any(AbortSignal),
      );
    });

    // Open court multi-select and uncheck "Massa 2" -> queries only ["c1"]
    await user.click(screen.getByRole("combobox", { name: "Kohteet" }));
    await user.click(await screen.findByRole("option", { name: "Massa 2" }));

    await waitFor(() => {
      expect(getStatsSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          court_ids: ["c1"],
        }),
        expect.any(AbortSignal),
      );
    });

    // Uncheck "Massa 1" as well -> 0 courts selected shows info message without new API error
    const callsBeforeEmpty = getStatsSpy.mock.calls.length;
    await user.click(await screen.findByRole("option", { name: "Massa 1" }));
    await user.keyboard("{Escape}");

    expect(
      await screen.findByText("Valitse vähintään yksi kohde nähdäksesi tilastot."),
    ).toBeInTheDocument();
    expect(getStatsSpy).toHaveBeenCalledTimes(callsBeforeEmpty);

    // Switch category to Padel -> resets court filter to all Padel courts (["c3"])
    await user.click(screen.getByRole("combobox", { name: "Kategoria" }));
    await user.click(await screen.findByRole("option", { name: "Padel" }));

    await waitFor(() => {
      expect(getStatsSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          court_ids: ["c3"],
        }),
        expect.any(AbortSignal),
      );
    });
  });

  it("aborts superseded in-flight requests on rapid filter changes and never renders mismatched data", async () => {
    const requests: Array<{
      query: StatisticsQuery;
      signal: AbortSignal | undefined;
      deferred: ReturnType<typeof createDeferred<StatisticsResponse>>;
    }> = [];

    vi.spyOn(api, "getStatistics").mockImplementation((query, signal) => {
      const deferred = createDeferred<StatisticsResponse>();
      requests.push({ query, signal, deferred });
      return deferred.promise;
    });

    const user = userEvent.setup();
    renderWithProviders(<StatisticsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    await waitFor(() => {
      expect(requests).toHaveLength(1);
    });
    expect(requests[0].query.court_ids).toEqual(["c1", "c2", "c3"]);
    expect(requests[0].signal?.aborted).toBe(false);

    // Rapidly change category to Padel while the initial request is still in flight.
    await user.click(screen.getByRole("combobox", { name: "Kategoria" }));
    await user.click(await screen.findByRole("option", { name: "Padel" }));

    await waitFor(() => {
      expect(requests).toHaveLength(2);
    });
    expect(requests[1].query.court_ids).toEqual(["c3"]);
    expect(requests[0].signal?.aborted).toBe(true);
    expect(requests[1].signal?.aborted).toBe(false);

    // Resolve the newer request, then resolve the stale first request out of order.
    requests[1].deferred.resolve(PADEL_STATS);
    expect(await screen.findByText("42")).toBeInTheDocument();

    requests[0].deferred.resolve(SAMPLE_STATS);
    await waitFor(() => {
      expect(screen.getByText("42")).toBeInTheDocument();
    });
    expect(screen.queryByText("137")).not.toBeInTheDocument();
  });

  it("caches previously viewed filter combinations so toggling filters back and forth is instant", async () => {
    const getStatsSpy = vi.spyOn(api, "getStatistics").mockImplementation(async (query) => {
      if (query.court_ids?.length === 1 && query.court_ids[0] === "c3") {
        return PADEL_STATS;
      }
      return SAMPLE_STATS;
    });

    const queryClient = createQueryClient({ queries: { retry: false } });
    const user = userEvent.setup();

    renderWithProviders(<StatisticsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
      queryClient,
    });

    expect(await screen.findByText("137")).toBeInTheDocument();
    expect(getStatsSpy).toHaveBeenCalledTimes(1);

    // Switch to Padel -> fetches once and caches.
    await user.click(screen.getByRole("combobox", { name: "Kategoria" }));
    await user.click(await screen.findByRole("option", { name: "Padel" }));
    expect(await screen.findByText("42")).toBeInTheDocument();
    expect(getStatsSpy).toHaveBeenCalledTimes(2);

    // Switch back to All categories -> renders immediately from cache with no new network call.
    await user.click(screen.getByRole("combobox", { name: "Kategoria" }));
    await user.click(await screen.findByRole("option", { name: "Kaikki kategoriat" }));
    expect(screen.getByText("137")).toBeInTheDocument();
    expect(screen.queryByRole("progressbar", { name: "Ladataan..." })).not.toBeInTheDocument();
    expect(getStatsSpy).toHaveBeenCalledTimes(2);
  });

  it("renders error alert when statistics request fails", async () => {
    vi.spyOn(api, "getStatistics").mockRejectedValue(new ApiError(500, "database_error"));

    renderWithProviders(<StatisticsPage />, {
      appContext: { isAdmin: true, courts: COURTS, courtsLoading: false },
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("Virhe tietokantayhteydessä");
  });
});
