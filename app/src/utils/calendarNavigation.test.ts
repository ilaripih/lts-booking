import { describe, expect, it } from "vitest";
import { buildCalendarUrl, getReturnTo, parseValidDateParam } from "./calendarNavigation";

describe("calendarNavigation", () => {
  describe("parseValidDateParam", () => {
    it("accepts valid YYYY-MM-DD dates and rejects invalid or rolled-over dates", () => {
      expect(parseValidDateParam("2026-12-05")).toBe("2026-12-05");
      expect(parseValidDateParam(" 2026-02-28 ")).toBe("2026-02-28");
      expect(parseValidDateParam("2026-02-30")).toBeNull();
      expect(parseValidDateParam("2026-13-01")).toBeNull();
      expect(parseValidDateParam("not-a-date")).toBeNull();
      expect(parseValidDateParam("")).toBeNull();
      expect(parseValidDateParam(null)).toBeNull();
    });
  });

  describe("buildCalendarUrl", () => {
    it("returns /calendar when date is today and no group is selected", () => {
      expect(buildCalendarUrl({ date: "2026-11-29", todayStr: "2026-11-29" })).toBe("/calendar");
      expect(buildCalendarUrl({ todayStr: "2026-11-29" })).toBe("/calendar");
    });

    it("includes non-today date and group query parameters", () => {
      expect(buildCalendarUrl({ date: "2026-12-05", todayStr: "2026-11-29" })).toBe(
        "/calendar?date=2026-12-05",
      );
      expect(buildCalendarUrl({ group: "Padel", todayStr: "2026-11-29" })).toBe(
        "/calendar?group=Padel",
      );
      expect(
        buildCalendarUrl({ date: "2026-12-05", group: "Sisäkentät", todayStr: "2026-11-29" }),
      ).toBe("/calendar?date=2026-12-05&group=Sis%C3%A4kent%C3%A4t");
    });

    it("ignores invalid date values", () => {
      expect(buildCalendarUrl({ date: "invalid", group: "Padel", todayStr: "2026-11-29" })).toBe(
        "/calendar?group=Padel",
      );
    });
  });

  describe("getReturnTo", () => {
    it("returns safe internal returnTo paths and rejects unsafe values", () => {
      expect(getReturnTo({ returnTo: "/calendar?date=2026-12-05&group=Padel" })).toBe(
        "/calendar?date=2026-12-05&group=Padel",
      );
      expect(getReturnTo({ returnTo: "//evil.example/path" })).toBeNull();
      expect(getReturnTo({ returnTo: "https://evil.example" })).toBeNull();
      expect(getReturnTo({ returnTo: 123 })).toBeNull();
      expect(getReturnTo(null)).toBeNull();
      expect(getReturnTo({})).toBeNull();
    });
  });
});
