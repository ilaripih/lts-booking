import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Court } from "../types/api";
import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";
import { BookPage } from "./BookPage";

const COURT_1: Court = {
  _id: "c1",
  name: "Kenttä 1",
  booking_text: "Muista kengät",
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

function LocationDisplay() {
  const location = useLocation();
  return <div data-testid="location">{`${location.pathname}${location.search}`}</div>;
}

describe("BookPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("limits available durations before an upcoming booking and submits booking", async () => {
    // Existing booking at 11:00 - 12:00 EET (09:00Z - 10:00Z in winter)
    vi.spyOn(api, "getBookings").mockResolvedValue([
      {
        _id: "b-existing",
        title: "Liisa",
        court_id: "c1",
        begin: "2026-12-01T09:00:00Z",
        end: "2026-12-01T10:00:00Z",
        weekday: -1,
      },
    ]);
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    const bookSpy = vi.spyOn(api, "bookCourt").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/book/:courtId/:date/:timeBegin" element={<BookPage />} />
      </Routes>,
      {
        // Start at 10:00 (600 min); next booking starts at 11:00 (660 min) -> max 1h (30min, 1h)
        initialEntries: ["/book/c1/2026-12-01/600"],
        appContext: { isAdmin: false, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Muista kengät")).toBeInTheDocument();
    expect(screen.getByText("10:00 - 11:00")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Lisätiedot"), "Kaksinpeli");
    await user.click(screen.getByRole("button", { name: "Tallenna" }));

    await waitFor(() => {
      expect(bookSpy).toHaveBeenCalledWith({
        court_id: "c1",
        date: "2026-12-01",
        time_begin: 600,
        time_end: 660,
        recurring: false,
        extra_info: "Kaksinpeli",
      });
    });
    expect(await screen.findByText("Varaus tehtiin onnistuneesti")).toBeInTheDocument();
  });

  it("closes back to the calendar view stored in returnTo state", async () => {
    vi.spyOn(api, "getBookings").mockResolvedValue([]);
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<LocationDisplay />} />
        <Route path="/book/:courtId/:date/:timeBegin" element={<BookPage />} />
      </Routes>,
      {
        initialEntries: [
          {
            pathname: "/book/c1/2026-12-05/600",
            state: { returnTo: "/calendar?date=2026-12-05&group=Sis%C3%A4kent%C3%A4t" },
          },
        ],
        appContext: { isAdmin: false, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Kenttä 1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sulje" }));

    expect(await screen.findByTestId("location")).toHaveTextContent(
      "/calendar?date=2026-12-05&group=Sis%C3%A4kent%C3%A4t",
    );
  });

  it("falls back to the booking date in calendar when opened without returnTo state", async () => {
    vi.spyOn(api, "getBookings").mockResolvedValue([]);
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    const nonTodayDate = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(7, "day"));

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<LocationDisplay />} />
        <Route path="/book/:courtId/:date/:timeBegin" element={<BookPage />} />
      </Routes>,
      {
        initialEntries: [`/book/missing/${nonTodayDate}/600`],
        appContext: { isAdmin: false, courts: [COURT_1] },
      },
    );

    await user.click(await screen.findByRole("button", { name: "Sulje" }));
    expect(await screen.findByTestId("location")).toHaveTextContent(
      `/calendar?date=${nonTodayDate}`,
    );
  });

  it("shows court_closed warning and disables saving when court is closed on the selected date", async () => {
    vi.spyOn(api, "getBookings").mockResolvedValue([]);
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([
      {
        _id: "cl1",
        court_ids: ["c1"],
        start_date: "2026-12-01",
        end_date: "2026-12-10",
        created_at: "2026-12-01T00:00:00Z",
        updated_at: "2026-12-01T00:00:00Z",
      },
    ]);

    renderWithProviders(
      <Routes>
        <Route path="/book/:courtId/:date/:timeBegin" element={<BookPage />} />
      </Routes>,
      {
        initialEntries: ["/book/c1/2026-12-05/600"],
        appContext: { isAdmin: false, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Kohde on suljettu valittuna päivänä")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Tallenna" })).toBeDisabled();
  });
});
