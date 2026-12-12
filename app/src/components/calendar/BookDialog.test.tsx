import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../../api/client";
import { createQueryClient } from "../../api/queryClient";
import { queryKeys } from "../../api/queryKeys";
import { renderWithProviders } from "../../test/renderWithProviders";
import type { Booking, Court, SessionUser } from "../../types/api";
import { BookDialog } from "./BookDialog";

const HALF_HOUR_COURT: Court = {
  _id: "c1",
  name: "Padel 1",
  booking_text: "Mailoja voi lainata klubitalolta.",
  max_booking_length: 2,
  max_bookings: 4,
  cancellation_period: 12,
  week_days_open: 480, // 08:00
  week_days_close: 1320, // 22:00
  saturday_open: 480,
  saturday_close: 1320,
  sunday_open: 480,
  sunday_close: 1320,
  group: "Padel",
  targets: [],
  hour_precision: false,
};

const FULL_HOUR_COURT: Court = {
  ...HALF_HOUR_COURT,
  _id: "c2",
  name: "Kenttä 2",
  group: "Sisäkentät",
  booking_text: "Varaukset vain tasatunnein.",
  hour_precision: true,
};

const MEMBER_USER: SessionUser = {
  username: "matti",
  name: "Matti Meikäläinen",
  email: "matti@example.fi",
  street_address: "Kauppakatu 1",
  postal_code: "53100",
  phone_number: "0401234567",
  level: "user",
};

const ADMIN_USER: SessionUser = {
  ...MEMBER_USER,
  username: "admin",
  name: "Ylläpitäjä",
  level: "admin",
};

function LoginInspector() {
  const location = useLocation();
  const state: unknown = location.state;
  const from =
    typeof state === "object" && state !== null && "from" in state && typeof state.from === "string"
      ? state.from
      : "";
  return <div data-testid="login-from">{from}</div>;
}

describe("BookDialog", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("lets a regular member adjust hours and minutes up to an upcoming booking and submit", async () => {
    const bookCourtSpy = vi.spyOn(api, "bookCourt").mockResolvedValue(undefined);
    const onBooked = vi.fn();
    const upcomingBooking: Booking = {
      _id: "b-next",
      court_id: "c1",
      title: "Booked",
      begin: "2026-12-10T09:30:00Z", // 11:30 EET (690)
      end: "2026-12-10T10:30:00Z", // 12:30 EET (750)
    };

    const user = userEvent.setup();
    renderWithProviders(
      <BookDialog
        open
        court={HALF_HOUR_COURT}
        dateStr="2026-12-10"
        timeBegin={600}
        bookings={[upcomingBooking]}
        isCourtClosed={false}
        returnTo="/calendar?date=2026-12-10&group=Padel"
        onClose={vi.fn()}
        onBooked={onBooked}
      />,
      { appContext: { user: MEMBER_USER } },
    );

    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("Varaa")).toBeInTheDocument();
    expect(within(dialog).getByText("Mailoja voi lainata klubitalolta.")).toBeInTheDocument();
    expect(within(dialog).getByText("10:00 – 11:00")).toBeInTheDocument();
    expect(within(dialog).queryByLabelText("Asiakas")).not.toBeInTheDocument();

    // Incrementing hours to 2h is blocked because upcoming booking starts at 11:30 (max 1h 30min).
    expect(within(dialog).getByRole("button", { name: "Lisää tunteja" })).toBeDisabled();

    // Selecting 30 min changes duration to 1h 30min (10:00 - 11:30).
    await user.click(within(dialog).getByRole("button", { name: "30 min" }));
    expect(within(dialog).getByText("10:00 – 11:30")).toBeInTheDocument();

    await user.type(within(dialog).getByLabelText("Lisätiedot"), "Nelinpeli");
    await user.click(within(dialog).getByRole("button", { name: "Varaa kohde" }));

    await waitFor(() => {
      expect(bookCourtSpy).toHaveBeenCalledWith({
        court_id: "c1",
        date: "2026-12-10",
        time_begin: 600,
        time_end: 690,
        recurring: false,
        extra_info: "Nelinpeli",
      });
    });
    expect(onBooked).toHaveBeenCalledTimes(1);
  });

  it("hides minutes controls when court has full-hours-only precision enabled", async () => {
    const user = userEvent.setup();
    renderWithProviders(
      <BookDialog
        open
        court={FULL_HOUR_COURT}
        dateStr="2026-12-10"
        timeBegin={600}
        bookings={[]}
        isCourtClosed={false}
        returnTo="/calendar"
        onClose={vi.fn()}
        onBooked={vi.fn()}
      />,
      { appContext: { user: MEMBER_USER } },
    );

    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("Vain tasatunnein")).toBeInTheDocument();
    expect(within(dialog).queryByRole("group", { name: "Minuutit" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "30 min" })).not.toBeInTheDocument();

    // Stepping hours up goes from 1h to 2h (10:00 - 12:00).
    await user.click(within(dialog).getByRole("button", { name: "Lisää tunteja" }));
    expect(within(dialog).getByText("10:00 – 12:00")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Lisää tunteja" })).toBeDisabled();
  });

  it("includes Customer and Weekly recurring booking fields for admins and allows booking beyond user max length", async () => {
    const bookCourtSpy = vi.spyOn(api, "bookCourt").mockResolvedValue(undefined);
    const onBooked = vi.fn();

    const user = userEvent.setup();
    renderWithProviders(
      <BookDialog
        open
        court={HALF_HOUR_COURT}
        dateStr="2026-12-10"
        timeBegin={600}
        bookings={[]}
        isCourtClosed={false}
        returnTo="/calendar"
        onClose={vi.fn()}
        onBooked={onBooked}
      />,
      { appContext: { user: ADMIN_USER, isAdmin: true } },
    );

    const dialog = screen.getByRole("dialog");
    // Step hours from 1h -> 3h (beyond regular user's 2h limit).
    const incHours = within(dialog).getByRole("button", { name: "Lisää tunteja" });
    await user.click(incHours);
    await user.click(incHours);
    expect(within(dialog).getByText("10:00 – 13:00")).toBeInTheDocument();

    await user.type(within(dialog).getByLabelText("Asiakas"), "Juniorivalmennus");
    await user.click(within(dialog).getByRole("switch", { name: "Viikoittain toistuva varaus" }));
    await user.type(within(dialog).getByLabelText("Lisätiedot"), "Syyskausi");
    await user.click(within(dialog).getByRole("button", { name: "Varaa kohde" }));

    await waitFor(() => {
      expect(bookCourtSpy).toHaveBeenCalledWith({
        court_id: "c1",
        date: "2026-12-10",
        time_begin: 600,
        time_end: 780,
        recurring: true,
        title: "Juniorivalmennus",
        extra_info: "Syyskausi",
      });
    });
    expect(onBooked).toHaveBeenCalledTimes(1);
  });

  it("invalidates bookings, paginated bookings, and statistics caches on booking success", async () => {
    vi.spyOn(api, "bookCourt").mockResolvedValue(undefined);
    const onBooked = vi.fn();
    const queryClient = createQueryClient({ queries: { retry: false } });

    const bookingsKey = queryKeys.bookings.list({
      date_begin: "2026-12-10",
      date_end: "2026-12-10",
      recurring: true,
    });
    const bookingsPageKey = queryKeys.bookingsPage.page({
      limit: 25,
      my_bookings: true,
    });
    const statisticsKey = queryKeys.statistics.report({
      date_begin: "2026-11-10",
      date_end: "2026-12-10",
      court_ids: ["c1"],
    });
    queryClient.setQueryData(bookingsKey, []);
    queryClient.setQueryData(bookingsPageKey, {
      bookings: [],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });
    queryClient.setQueryData(statisticsKey, null);

    const user = userEvent.setup();
    renderWithProviders(
      <BookDialog
        open
        court={HALF_HOUR_COURT}
        dateStr="2026-12-10"
        timeBegin={600}
        bookings={[]}
        isCourtClosed={false}
        returnTo="/calendar"
        onClose={vi.fn()}
        onBooked={onBooked}
      />,
      { appContext: { user: MEMBER_USER }, queryClient },
    );

    await user.click(screen.getByRole("button", { name: "Varaa kohde" }));

    await waitFor(() => {
      expect(onBooked).toHaveBeenCalledTimes(1);
    });
    expect(queryClient.getQueryState(bookingsKey)?.isInvalidated).toBe(true);
    expect(queryClient.getQueryState(bookingsPageKey)?.isInvalidated).toBe(true);
    expect(queryClient.getQueryState(statisticsKey)?.isInvalidated).toBe(true);
  });

  it("surfaces booking mutation errors without calling onBooked or invalidating caches", async () => {
    vi.spyOn(api, "bookCourt").mockRejectedValue(new ApiError(500, "database_error"));
    const onBooked = vi.fn();
    const queryClient = createQueryClient({ queries: { retry: false } });
    const bookingsKey = queryKeys.bookings.list({
      date_begin: "2026-12-10",
      date_end: "2026-12-10",
      recurring: true,
    });
    queryClient.setQueryData(bookingsKey, []);

    const user = userEvent.setup();
    renderWithProviders(
      <BookDialog
        open
        court={HALF_HOUR_COURT}
        dateStr="2026-12-10"
        timeBegin={600}
        bookings={[]}
        isCourtClosed={false}
        returnTo="/calendar"
        onClose={vi.fn()}
        onBooked={onBooked}
      />,
      { appContext: { user: MEMBER_USER }, queryClient },
    );

    await user.click(screen.getByRole("button", { name: "Varaa kohde" }));

    expect(await screen.findByText("Virhe tietokantayhteydessä")).toBeInTheDocument();
    expect(onBooked).not.toHaveBeenCalled();
    expect(queryClient.getQueryState(bookingsKey)?.isInvalidated).toBe(false);
  });

  it("links unauthenticated visitors to /login with calendar slot redirect parameters", async () => {
    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route
          path="/calendar"
          element={
            <BookDialog
              open
              court={HALF_HOUR_COURT}
              dateStr="2026-12-10"
              timeBegin={600}
              bookings={[]}
              isCourtClosed={false}
              returnTo="/calendar?date=2026-12-10&group=Padel"
              onClose={vi.fn()}
              onBooked={vi.fn()}
            />
          }
        />
        <Route path="/login" element={<LoginInspector />} />
      </Routes>,
      { initialEntries: ["/calendar"], appContext: { user: null } },
    );

    await user.click(screen.getByRole("link", { name: "Kirjaudu sisään varataksesi" }));
    expect(await screen.findByTestId("login-from")).toHaveTextContent(
      "/calendar?date=2026-12-10&group=Padel&bookCourt=c1&bookTime=600",
    );
  });
});
