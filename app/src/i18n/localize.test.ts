import { describe, expect, it } from "vitest";
import { getWeekdaysShort, t } from "./localize";

describe("localize", () => {
  it("returns Finnish translations for known keys", () => {
    expect(t("calendar")).toBe("Kalenteri");
    expect(t("login")).toBe("Kirjaudu sisään");
    expect(t("short_password")).toBe("Salasanan täytyy olla vähintään 6 merkkiä pitkä");
  });

  it("falls back to the key when missing and handles empty inputs", () => {
    expect(t("unknown_key_xyz")).toBe("unknown_key_xyz");
    expect(t("")).toBe("");
    expect(t(null)).toBe("");
    expect(t(undefined)).toBe("");
  });

  it("returns 7 Finnish short weekday names starting with Sunday", () => {
    expect(getWeekdaysShort()).toEqual(["su", "ma", "ti", "ke", "to", "pe", "la"]);
  });
});
