import { describe, expect, it } from "vitest";
import type { Booking } from "../types/api";
import {
  formatBookingTimes,
  formatDateFi,
  formatDateTimeFi,
  getDayScheduleKey,
  getHelsinkiMinutes,
  intToDuration,
  intToTime,
  isRecurringBooking,
  parseDateStr,
  parseTimeStr,
} from "./dateTime";

describe("dateTime utilities", () => {
  describe("intToTime", () => {
    it("formats minutes into zero-padded HH:MM", () => {
      expect(intToTime(0)).toBe("00:00");
      expect(intToTime(420)).toBe("07:00");
      expect(intToTime(570)).toBe("09:30");
      expect(intToTime(1320)).toBe("22:00");
      expect(intToTime(1440)).toBe("24:00");
    });

    it("clamps negative minutes to 00:00", () => {
      expect(intToTime(-15)).toBe("00:00");
    });
  });

  describe("parseTimeStr", () => {
    it("parses valid HH:MM times including 24:00", () => {
      expect(parseTimeStr("00:00")).toBe(0);
      expect(parseTimeStr("07:30")).toBe(450);
      expect(parseTimeStr("23:59")).toBe(1439);
      expect(parseTimeStr("24:00")).toBe(1440);
    });

    it("rejects malformed or out-of-range strings", () => {
      expect(parseTimeStr("")).toBeNull();
      expect(parseTimeStr("7:00")).toBeNull();
      expect(parseTimeStr("24:01")).toBeNull();
      expect(parseTimeStr("25:00")).toBeNull();
      expect(parseTimeStr("12:60")).toBeNull();
      expect(parseTimeStr("abc")).toBeNull();
    });
  });

  describe("intToDuration", () => {
    it("formats durations cleanly in hours and minutes", () => {
      expect(intToDuration(30)).toBe("30min");
      expect(intToDuration(60)).toBe("1h");
      expect(intToDuration(90)).toBe("1h 30min");
      expect(intToDuration(120)).toBe("2h");
    });
  });

  describe("parseDateStr and getDayScheduleKey", () => {
    it("parses YYYY-MM-DD as local calendar date without UTC shift", () => {
      const d = parseDateStr("2026-11-29");
      expect(d.year()).toBe(2026);
      expect(d.month()).toBe(10); // 0-indexed November
      expect(d.date()).toBe(29);
    });

    it("maps weekday, Saturday, and Sunday accurately", () => {
      expect(getDayScheduleKey("2026-11-27")).toBe("week_days"); // Friday
      expect(getDayScheduleKey("2026-11-28")).toBe("saturday"); // Saturday
      expect(getDayScheduleKey("2026-11-29")).toBe("sunday"); // Sunday
      expect(getDayScheduleKey("2026-11-30")).toBe("week_days"); // Monday
    });
  });

  describe("Helsinki timezone formatting", () => {
    it("formats YYYY-MM-DD into Finnish D.M.YYYY", () => {
      expect(formatDateFi("2026-01-05")).toBe("5.1.2026");
      expect(formatDateFi("2026-11-29")).toBe("29.11.2026");
    });

    it("converts winter (EET, UTC+2) and summer (EEST, UTC+3) UTC timestamps to Helsinki time", () => {
      // 2026-01-15T08:30:00Z => 10:30 EET (UTC+2)
      expect(getHelsinkiMinutes("2026-01-15T08:30:00Z")).toBe(10 * 60 + 30);
      expect(formatDateTimeFi("2026-01-15T08:30:00Z")).toBe("15.1.2026 10:30");

      // 2026-07-15T08:30:00Z => 11:30 EEST (UTC+3)
      expect(getHelsinkiMinutes("2026-07-15T08:30:00Z")).toBe(11 * 60 + 30);
      expect(formatDateTimeFi("2026-07-15T08:30:00Z")).toBe("15.7.2026 11:30");
    });
  });

  describe("formatBookingTimes and isRecurringBooking", () => {
    const baseBooking: Booking = {
      _id: "b1",
      title: "Matti",
      court_id: "c1",
      begin: "2026-01-15T08:00:00Z", // 10:00 EET
      end: "2026-01-15T09:30:00Z", // 11:30 EET
      weekday: -1,
    };

    it("formats one-off booking with date and Helsinki time range", () => {
      expect(isRecurringBooking(baseBooking)).toBe(false);
      expect(formatBookingTimes(baseBooking)).toBe("15.1.2026 10:00 - 11:30");
    });

    it("formats weekly recurring booking without expiry", () => {
      const weekly: Booking = { ...baseBooking, weekday: 4 }; // Thursday = "to"
      expect(isRecurringBooking(weekly)).toBe(true);
      expect(formatBookingTimes(weekly)).toBe("to 10:00 - 11:30");
    });

    it("formats weekly recurring booking with expires_at marker", () => {
      const weeklyWithExpiry: Booking = {
        ...baseBooking,
        weekday: 1, // Monday = "ma"
        expires_at: "2026-05-31T20:59:59Z", // 31.5.2026 23:59 EEST
      };
      expect(formatBookingTimes(weeklyWithExpiry)).toBe("ma 10:00 - 11:30 ⇥ 31.5.2026");
    });
  });
});
