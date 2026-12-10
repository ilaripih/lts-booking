import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Court, SessionUser } from "../types/api";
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

describe("CalendarPage", () => {
  afterEach(() => {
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
    const getBookingsSpy = vi.spyOn(api, "getBookings").mockResolvedValue([]);
    const bookCourtSpy = vi.spyOn(api, "bookCourt").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<CalendarPage />} />
      </Routes>,
      {
        initialEntries: [`/calendar?date=${futureDate}`],
        appContext: { courts: COURTS, courtsLoading: false, user: MEMBER_USER },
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
      expect(getBookingsSpy).toHaveBeenCalled();
    });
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
      expect(getBookingsSpy).toHaveBeenCalledWith({
        date_begin: futureDate,
        date_end: futureDate,
        recurring: true,
      });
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
});
