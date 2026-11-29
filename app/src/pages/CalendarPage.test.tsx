import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { Court } from "../types/api";
import { CalendarPage } from "./CalendarPage";

const COURTS: Court[] = [
  {
    _id: "c1",
    name: "Kenttä 1",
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

describe("CalendarPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("filters courts by group and renders own links, public custom titles, and anonymized booked slots", async () => {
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
    renderWithProviders(<CalendarPage />, {
      appContext: { courts: COURTS, courtsLoading: false },
    });

    expect(await screen.findByText("Kenttä 1")).toBeInTheDocument();
    expect(screen.getByText("Padel 1")).toBeInTheDocument();

    // Own booking renders as link; public custom title renders as plain text;
    // another user's private booking (empty title) renders as "Varattu".
    const ownLinks = screen.getAllByRole("link", { name: "Matti Meikäläinen" });
    expect(ownLinks[0]).toHaveAttribute("href", "/edit-booking/b1");
    expect(screen.queryByRole("link", { name: "Juniorivalmennus" })).not.toBeInTheDocument();
    expect(screen.getAllByText("Juniorivalmennus").length).toBeGreaterThan(0);
    expect(screen.queryByRole("link", { name: "Varattu" })).not.toBeInTheDocument();
    expect(screen.getAllByText("Varattu").length).toBeGreaterThan(0);

    // Filter to Padel group -> Kenttä 1 hidden, Padel 1 visible.
    await user.click(screen.getByRole("combobox", { name: "Kategoria" }));
    await user.click(await screen.findByRole("option", { name: "Padel" }));

    expect(screen.queryByText("Kenttä 1")).not.toBeInTheDocument();
    expect(screen.getByText("Padel 1")).toBeInTheDocument();
  });
});
