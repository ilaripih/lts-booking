import { describe, expect, it } from "vitest";
import type { Court, CourtClosure } from "../types/api";
import {
  formatClosureDateRange,
  getClosedCourtIdsForDate,
  isClosureActiveOnDate,
} from "./courtClosures";

const makeCourt = (id: string, targets: string[] = []): Court => ({
  _id: id,
  name: `Court ${id}`,
  booking_text: "",
  max_booking_length: 2,
  max_bookings: 4,
  cancellation_period: 12,
  week_days_open: 480,
  week_days_close: 1200,
  saturday_open: 480,
  saturday_close: 1200,
  sunday_open: 480,
  sunday_close: 1200,
  group: "",
  targets,
  hour_precision: false,
});

describe("courtClosures utilities", () => {
  it("checks inclusive start/end dates and open-ended closures", () => {
    const bounded = { start_date: "2026-06-10", end_date: "2026-06-15" };
    expect(isClosureActiveOnDate(bounded, "2026-06-09")).toBe(false);
    expect(isClosureActiveOnDate(bounded, "2026-06-10")).toBe(true);
    expect(isClosureActiveOnDate(bounded, "2026-06-15")).toBe(true);
    expect(isClosureActiveOnDate(bounded, "2026-06-16")).toBe(false);

    const openEnded = { start_date: "2026-06-10", end_date: null };
    expect(isClosureActiveOnDate(openEnded, "2026-06-09")).toBe(false);
    expect(isClosureActiveOnDate(openEnded, "2026-06-10")).toBe(true);
    expect(isClosureActiveOnDate(openEnded, "2030-01-01")).toBe(true);
  });

  it("propagates closures to linked courts whose targets are closed", () => {
    const c1 = makeCourt("c1");
    const c2 = makeCourt("c2");
    const hall = makeCourt("hall", ["c1", "c2"]);
    const closures: CourtClosure[] = [
      {
        _id: "cl1",
        court_ids: ["c1"],
        start_date: "2026-06-10",
        end_date: "2026-06-12",
        created_at: "2026-06-01T00:00:00Z",
        updated_at: "2026-06-01T00:00:00Z",
      },
    ];

    const closed = getClosedCourtIdsForDate([c1, c2, hall], closures, "2026-06-11");
    expect(closed.has("c1")).toBe(true);
    expect(closed.has("hall")).toBe(true);
    expect(closed.has("c2")).toBe(false);

    expect(getClosedCourtIdsForDate([c1, c2, hall], closures, "2026-06-13").size).toBe(0);
  });

  it("formats bounded, single-day, and open-ended closure ranges", () => {
    expect(formatClosureDateRange({ start_date: "2026-06-10", end_date: null })).toBe(
      "10.6.2026 –",
    );
    expect(formatClosureDateRange({ start_date: "2026-06-10", end_date: "2026-06-10" })).toBe(
      "10.6.2026",
    );
    expect(formatClosureDateRange({ start_date: "2026-06-10", end_date: "2026-06-15" })).toBe(
      "10.6.2026 – 15.6.2026",
    );
  });
});
