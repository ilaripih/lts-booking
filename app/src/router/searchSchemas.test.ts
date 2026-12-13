import { describe, expect, it } from "vitest";
import {
  calendarSearchSchema,
  editBookingSearchSchema,
  isSafeInternalPath,
  isSafeLoginRedirect,
  loginSearchSchema,
  tokenSearchSchema,
} from "./searchSchemas";

describe("router searchSchemas", () => {
  describe("isSafeInternalPath / isSafeLoginRedirect", () => {
    it("accepts relative internal paths and rejects protocol-relative or external URLs", () => {
      expect(isSafeInternalPath("/calendar?date=2026-12-05")).toBe(true);
      expect(isSafeInternalPath("//evil.example/path")).toBe(false);
      expect(isSafeInternalPath("https://evil.example")).toBe(false);
      expect(isSafeInternalPath("calendar")).toBe(false);
    });

    it("additionally rejects /login and /logout redirect loops", () => {
      expect(isSafeLoginRedirect("/my-bookings")).toBe(true);
      expect(isSafeLoginRedirect("/login")).toBe(false);
      expect(isSafeLoginRedirect("/login?from=/calendar")).toBe(false);
      expect(isSafeLoginRedirect("/logout")).toBe(false);
      expect(isSafeLoginRedirect("//evil.example")).toBe(false);
    });
  });

  describe("calendarSearchSchema", () => {
    it("parses valid calendar search params including numeric coercion", () => {
      expect(
        calendarSearchSchema.parse({
          date: "2026-12-05",
          group: "Padel",
          bookCourt: "c1",
          bookTime: 660,
        }),
      ).toEqual({
        date: "2026-12-05",
        group: "Padel",
        bookCourt: "c1",
        bookTime: 660,
      });

      expect(
        calendarSearchSchema.parse({
          group: 123,
          bookCourt: 42,
          bookTime: "600",
        }),
      ).toEqual({
        date: undefined,
        group: "123",
        bookCourt: "42",
        bookTime: 600,
      });
    });

    it("falls back to undefined for invalid calendar params without throwing", () => {
      expect(
        calendarSearchSchema.parse({
          date: "2026-02-30",
          group: "   ",
          bookCourt: "",
          bookTime: 1440,
        }),
      ).toEqual({
        date: undefined,
        group: undefined,
        bookCourt: undefined,
        bookTime: undefined,
      });

      expect(calendarSearchSchema.parse({ bookTime: -10 })).toEqual({
        date: undefined,
        group: undefined,
        bookCourt: undefined,
        bookTime: undefined,
      });
    });
  });

  describe("loginSearchSchema", () => {
    it("parses safe redirect path and accountClosed flag", () => {
      expect(
        loginSearchSchema.parse({
          from: "/edit-booking/b1?returnTo=%2Fcalendar",
          accountClosed: true,
        }),
      ).toEqual({
        from: "/edit-booking/b1?returnTo=%2Fcalendar",
        accountClosed: true,
      });

      expect(loginSearchSchema.parse({ accountClosed: "true" })).toEqual({
        from: undefined,
        accountClosed: true,
      });
    });

    it("strips unsafe redirects and non-true accountClosed values", () => {
      expect(
        loginSearchSchema.parse({
          from: "https://evil.example",
          accountClosed: false,
        }),
      ).toEqual({
        from: undefined,
        accountClosed: undefined,
      });

      expect(loginSearchSchema.parse({ from: "/login" })).toEqual({
        from: undefined,
        accountClosed: undefined,
      });
    });
  });

  describe("tokenSearchSchema", () => {
    it("parses string and numeric tokens and falls back on blank or invalid values", () => {
      expect(tokenSearchSchema.parse({ token: "tok123" })).toEqual({ token: "tok123" });
      expect(tokenSearchSchema.parse({ token: 123456 })).toEqual({ token: "123456" });
      expect(tokenSearchSchema.parse({ token: "  " })).toEqual({ token: undefined });
      expect(tokenSearchSchema.parse({})).toEqual({ token: undefined });
    });
  });

  describe("editBookingSearchSchema", () => {
    it("accepts safe internal returnTo paths and rejects unsafe values", () => {
      expect(
        editBookingSearchSchema.parse({ returnTo: "/calendar?date=2026-12-05&group=Padel" }),
      ).toEqual({
        returnTo: "/calendar?date=2026-12-05&group=Padel",
      });
      expect(editBookingSearchSchema.parse({ returnTo: "//evil.example/path" })).toEqual({
        returnTo: undefined,
      });
      expect(editBookingSearchSchema.parse({ returnTo: "https://evil.example" })).toEqual({
        returnTo: undefined,
      });
      expect(editBookingSearchSchema.parse({ returnTo: 123 })).toEqual({
        returnTo: undefined,
      });
    });
  });
});
