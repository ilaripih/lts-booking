import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { createQueryClient } from "../api/queryClient";
import { queryKeys } from "../api/queryKeys";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Booking, Court } from "../types/api";
import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";
import { EditBookingPage } from "./EditBookingPage";

const COURT_1: Court = {
  _id: "c1",
  name: "Padel 1",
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
  group: "Padel",
  targets: [],
  hour_precision: true,
};

const SAMPLE_BOOKING: Booking = {
  _id: "b1",
  username: "matti",
  title: "Matti Meikäläinen",
  court_id: "c1",
  begin: "2026-12-05T08:00:00Z",
  end: "2026-12-05T09:00:00Z",
  weekday: -1,
  created_at: "2026-12-01T10:00:00Z",
  payment_type: "not_paid",
  extra_info: "Test",
};

function LocationDisplay() {
  const location = useLocation();
  return <div data-testid="location">{`${location.pathname}${location.search}`}</div>;
}

describe("EditBookingPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("closes back to the calendar view stored in returnTo state", async () => {
    vi.spyOn(api, "getBooking").mockResolvedValue(SAMPLE_BOOKING);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<LocationDisplay />} />
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: [
          {
            pathname: "/edit-booking/b1",
            state: { returnTo: "/calendar?date=2026-12-05&group=Padel" },
          },
        ],
        appContext: { courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Padel 1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sulje" }));

    expect(await screen.findByTestId("location")).toHaveTextContent(
      "/calendar?date=2026-12-05&group=Padel",
    );
  });

  it("returns to previous page when opened from another page without returnTo state", async () => {
    vi.spyOn(api, "getBooking").mockResolvedValue(SAMPLE_BOOKING);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/my-bookings" element={<LocationDisplay />} />
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: ["/my-bookings", "/edit-booking/b1"],
        appContext: { courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Padel 1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sulje" }));

    expect(await screen.findByTestId("location")).toHaveTextContent("/my-bookings");
  });

  it("falls back to the booking date on the calendar when opened directly without history", async () => {
    const nonTodayDate = formatDateStr(parseDateStr(getHelsinkiTodayStr()).add(7, "day"));
    vi.spyOn(api, "getBooking").mockResolvedValue({
      ...SAMPLE_BOOKING,
      begin: `${nonTodayDate}T08:00:00Z`,
      end: `${nonTodayDate}T09:00:00Z`,
    });

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<LocationDisplay />} />
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: ["/edit-booking/b1"],
        appContext: { courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Padel 1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sulje" }));

    expect(await screen.findByTestId("location")).toHaveTextContent(
      `/calendar?date=${nonTodayDate}`,
    );
  });

  it("shows Sulje button and returns to returnTo when booking is not found", async () => {
    vi.spyOn(api, "getBooking").mockRejectedValue(new ApiError(404, "not_found"));

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/calendar" element={<LocationDisplay />} />
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: [
          {
            pathname: "/edit-booking/missing",
            state: { returnTo: "/calendar?date=2026-12-05&group=Padel" },
          },
        ],
        appContext: { courts: [COURT_1] },
      },
    );

    await user.click(await screen.findByRole("button", { name: "Sulje" }));
    expect(await screen.findByTestId("location")).toHaveTextContent(
      "/calendar?date=2026-12-05&group=Padel",
    );
  });

  it("links to user profile for admins when booking user exists and shows deleted user without link when removed", async () => {
    vi.spyOn(api, "getBooking")
      .mockResolvedValueOnce(SAMPLE_BOOKING)
      .mockResolvedValueOnce({ ...SAMPLE_BOOKING, user_deleted: true });

    const { unmount } = renderWithProviders(
      <Routes>
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: ["/edit-booking/b1"],
        appContext: { courts: [COURT_1], isAdmin: true },
      },
    );

    const userLink = await screen.findByRole("link", { name: "matti" });
    expect(userLink).toHaveAttribute("href", "/user/matti");
    expect(screen.getByText(/varauksen teki/i)).toBeInTheDocument();
    unmount();

    renderWithProviders(
      <Routes>
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: ["/edit-booking/b1"],
        appContext: { courts: [COURT_1], isAdmin: true },
      },
    );

    expect(
      await screen.findByText("Matti Meikäläinen (varauksen teki poistettu käyttäjä matti)"),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "matti" })).not.toBeInTheDocument();
  });

  it("preserves unsaved payment edits across background refetches, invalidates booking caches on save, and cancels without 404 refetch", async () => {
    let currentBooking: Booking = { ...SAMPLE_BOOKING };
    const getBookingSpy = vi
      .spyOn(api, "getBooking")
      .mockImplementation(async () => ({ ...currentBooking }));
    const setPaymentSpy = vi.spyOn(api, "setBookingPayment").mockImplementation(async (payload) => {
      currentBooking = {
        ...currentBooking,
        payment_type: payload.payment_type,
        paid_at: "2026-12-05T08:30:00Z",
      };
    });
    const cancelSpy = vi.spyOn(api, "cancelBooking").mockResolvedValue(undefined);

    const queryClient = createQueryClient({ queries: { retry: false, gcTime: Infinity } });
    queryClient.setQueryData(queryKeys.bookings.all, [SAMPLE_BOOKING]);
    queryClient.setQueryData(queryKeys.bookingsPage.all, { items: [SAMPLE_BOOKING] });

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/edit-booking/:bookingId" element={<EditBookingPage />} />
      </Routes>,
      {
        initialEntries: ["/edit-booking/b1"],
        appContext: { courts: [COURT_1], isAdmin: true },
        queryClient,
      },
    );

    const cashRadio = await screen.findByRole("radio", { name: "käteinen" });
    await user.click(cashRadio);
    expect(cashRadio).toBeChecked();

    // Background refetch must NOT clobber the unsaved payment selection.
    currentBooking = { ...currentBooking, extra_info: "Updated from server" };
    await queryClient.invalidateQueries({ queryKey: queryKeys.booking.detail("b1") });
    expect(await screen.findByText("Updated from server")).toBeInTheDocument();
    expect(cashRadio).toBeChecked();

    // Save payment -> invalidates booking, bookings, and bookingsPage caches.
    await user.click(screen.getByRole("button", { name: "Tallenna" }));
    await waitFor(() => {
      expect(setPaymentSpy).toHaveBeenCalledWith({
        _id: "b1",
        payment_type: "cash",
        expires_at: "",
      });
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Varauksen tiedot päivitettiin onnistuneesti",
    );
    expect(queryClient.getQueryState(queryKeys.bookings.all)?.isInvalidated).toBe(true);
    expect(queryClient.getQueryState(queryKeys.bookingsPage.all)?.isInvalidated).toBe(true);

    const callsBeforeDelete = getBookingSpy.mock.calls.length;

    // Delete booking -> stays visible with confirmation and does not refetch the deleted booking.
    await user.click(screen.getByRole("button", { name: "Poista varaus" }));
    const dialog = await screen.findByRole("dialog", { name: "Poista varaus" });
    await user.click(within(dialog).getByRole("button", { name: "Poista varaus" }));

    await waitFor(() => {
      expect(cancelSpy).toHaveBeenCalledWith("b1", undefined);
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("Varaus poistettiin onnistuneesti");
    expect(getBookingSpy).toHaveBeenCalledTimes(callsBeforeDelete);
    expect(queryClient.getQueryState(queryKeys.booking.detail("b1"))?.isInvalidated).toBe(true);
  });
});
