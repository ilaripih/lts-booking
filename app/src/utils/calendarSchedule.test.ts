import { describe, expect, it } from "vitest";
import type { Booking, Court } from "../types/api";
import {
  ALL_GROUPS_VALUE,
  buildCalendarSchedule,
  computeDurationOptions,
  resolveCalendarGroup,
} from "./calendarSchedule";

function makeCourt(overrides: Partial<Court> & { _id: string; name: string }): Court {
  return {
    booking_text: "",
    max_booking_length: 2,
    max_bookings: 4,
    cancellation_period: 12,
    week_days_open: 480, // 08:00
    week_days_close: 720, // 12:00
    saturday_open: 480,
    saturday_close: 720,
    sunday_open: 480,
    sunday_close: 720,
    group: "Sisäkentät",
    targets: [],
    hour_precision: false,
    ...overrides,
  };
}

describe("calendarSchedule", () => {
  it("resolves category using URL override, saved preference, and large-club fallback", () => {
    const groups = ["Padel", "Sisäkentät", "Ulkokentät"];

    expect(
      resolveCalendarGroup({
        urlGroup: "Ulkokentät",
        storedGroup: "Padel",
        groups,
        totalCourts: 20,
      }),
    ).toBe("Ulkokentät");

    expect(
      resolveCalendarGroup({
        urlGroup: null,
        storedGroup: "Padel",
        groups,
        totalCourts: 5,
      }),
    ).toBe("Padel");

    expect(
      resolveCalendarGroup({
        urlGroup: null,
        storedGroup: ALL_GROUPS_VALUE,
        groups,
        totalCourts: 24,
      }),
    ).toBe(ALL_GROUPS_VALUE);

    // Large clubs (>12 courts) without a saved preference default to the first category.
    expect(
      resolveCalendarGroup({
        urlGroup: null,
        storedGroup: null,
        groups,
        totalCourts: 20,
      }),
    ).toBe("Padel");

    // Small clubs without a saved preference default to all categories.
    expect(
      resolveCalendarGroup({
        urlGroup: null,
        storedGroup: null,
        groups,
        totalCourts: 6,
      }),
    ).toBe(ALL_GROUPS_VALUE);

    // Stale stored category falls back cleanly.
    expect(
      resolveCalendarGroup({
        urlGroup: null,
        storedGroup: "DeletedCategory",
        groups,
        totalCourts: 6,
      }),
    ).toBe(ALL_GROUPS_VALUE);
  });

  it("builds merged booking blocks, linked-court blocks, and hourly availability counts", () => {
    const c1 = makeCourt({ _id: "c1", name: "Kenttä 1" });
    const c2 = makeCourt({ _id: "c2", name: "Kenttä 2", hour_precision: true });
    const hall = makeCourt({
      _id: "hall",
      name: "Koko halli",
      targets: ["c1", "c2"],
      hour_precision: true,
    });

    const bookings: Booking[] = [
      {
        _id: "b1",
        username: "matti",
        title: "Matti",
        court_id: "c1",
        begin: "2026-12-10T07:00:00Z", // 09:00 EET (540)
        end: "2026-12-10T08:30:00Z", // 10:30 EET (630)
        weekday: -1,
      },
    ];

    const schedule = buildCalendarSchedule({
      dateStr: "2026-12-10",
      courts: [c1, c2, hall],
      bookings,
      closedCourtIds: new Set(),
      minDuration: 60,
      isAdmin: false,
      todayStr: "2026-12-09",
    });

    expect(schedule.minOpen).toBe(480);
    expect(schedule.maxClose).toBe(720);
    expect(schedule.bookingBlocksByCourt.get("c1")).toHaveLength(1);
    expect(schedule.bookingBlocksByCourt.get("c1")?.[0]).toMatchObject({
      start: 540,
      end: 630,
    });

    // At 09:00, c1 is booked, hall is linked-busy, and only c2 is free for 60 min.
    expect(schedule.slotStatesByCourt.get("hall")?.get(540)).toEqual({ kind: "linked_busy" });
    expect(schedule.getFreeCourtsAtSlot(540, 60).map((c) => c._id)).toEqual(["c2"]);

    // At 08:30 (510), c2 is passive (:00 only), c1 only has 30 min before b1 so not free for 60 min.
    expect(schedule.slotStatesByCourt.get("c2")?.get(510)).toEqual({ kind: "bookable_passive" });
    expect(schedule.getFreeCourtsAtSlot(510, 60)).toEqual([]);
    expect(schedule.getFreeCourtsAtSlot(510, 30).map((c) => c._id)).toEqual(["c1"]);

    // Hourly availability at 09:00 has 1 court free for 60 min (c2).
    const hour9 = schedule.hourlyAvailability.find((h) => h.hour === 9);
    expect(hour9).toEqual({ hour: 9, slotMin: 540, freeCount: 1, isPast: false });
  });

  it("computes duration options stopping at upcoming bookings and enforcing user max length", () => {
    const c1 = makeCourt({ _id: "c1", name: "Kenttä 1", max_booking_length: 2 });
    const bookings: Booking[] = [
      {
        _id: "b1",
        court_id: "c1",
        title: "Booked",
        begin: "2026-12-10T07:30:00Z", // 09:30 EET (570)
        end: "2026-12-10T08:30:00Z", // 10:30 EET (630)
      },
    ];

    const optsBeforeBooking = computeDurationOptions(c1, "2026-12-10", 480, bookings, false);
    expect(optsBeforeBooking.map((o) => o.value)).toEqual([30, 60, 90]);

    const userOpenOpts = computeDurationOptions(c1, "2026-12-10", 480, [], false);
    expect(userOpenOpts.map((o) => o.value)).toEqual([30, 60, 90, 120]);

    const adminOpenOpts = computeDurationOptions(c1, "2026-12-10", 480, [], true);
    expect(adminOpenOpts.map((o) => o.value)).toEqual([30, 60, 90, 120, 150, 180, 210, 240]);
  });
});
