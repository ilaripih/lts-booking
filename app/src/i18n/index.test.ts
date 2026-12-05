import { describe, expect, it } from "vitest";
import {
  DEFAULT_LANGUAGE,
  getStoredLanguage,
  getWeekdaysShort,
  i18n,
  LANGUAGE_STORAGE_KEY,
  setAppLanguage,
  translateError,
  translatePaymentType,
} from "./index";
import en from "./locales/en.json";
import fi from "./locales/fi.json";

function collectLeafKeys(obj: object, prefix = ""): string[] {
  const keys: string[] = [];
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      keys.push(...collectLeafKeys(value, path));
    } else {
      keys.push(path);
    }
  }
  return keys.toSorted();
}

function invalidKeyLookupCheck() {
  // @ts-expect-error non-existent key must fail TypeScript type checking
  return i18n.t("nonexistent.invalidKey");
}

describe("i18n", () => {
  it("defaults to Finnish and translates hierarchical keys", () => {
    expect(i18n.language).toBe(DEFAULT_LANGUAGE);
    expect(document.documentElement.lang).toBe("fi");
    expect(i18n.t("nav.calendar")).toBe("Kalenteri");
    expect(i18n.t("nav.login")).toBe("Kirjaudu sisään");
    expect(i18n.t("errors.short_password")).toBe(
      "Salasanan täytyy olla vähintään 12 merkkiä pitkä",
    );
    expect(getWeekdaysShort()).toEqual(["su", "ma", "ti", "ke", "to", "pe", "la"]);
  });

  it("switches to English, persists selection in localStorage, and updates document lang", async () => {
    await setAppLanguage("en");

    expect(i18n.language).toBe("en");
    expect(document.documentElement.lang).toBe("en");
    expect(window.localStorage.getItem(LANGUAGE_STORAGE_KEY)).toBe("en");
    expect(getStoredLanguage()).toBe("en");

    expect(i18n.t("nav.calendar")).toBe("Calendar");
    expect(i18n.t("nav.login")).toBe("Log in");
    expect(i18n.t("common.close")).toBe("Close");
    expect(getWeekdaysShort()).toEqual(["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]);
  });

  it("translates known error codes and falls back safely for unknown or empty values", async () => {
    expect(translateError(i18n.t, "short_password")).toBe(
      "Salasanan täytyy olla vähintään 12 merkkiä pitkä",
    );
    expect(translateError(i18n.t, "rate_limited")).toBe(
      "Liian monta pyyntöä. Odota hetki ja yritä uudelleen.",
    );
    expect(translateError(i18n.t, "email_cooldown")).toBe(
      "Sähköposti lähetettiin juuri. Odota hetki ennen uuden pyytämistä.",
    );
    expect(translateError(i18n.t, "not found")).toBe("Kohdetta ei löytynyt");
    expect(translateError(i18n.t, "unknown_error_xyz")).toBe("unknown_error_xyz");
    expect(translateError(i18n.t, "")).toBe("");
    expect(translateError(i18n.t, null)).toBe("");
    expect(translateError(i18n.t, undefined)).toBe("");

    await setAppLanguage("en");
    expect(translateError(i18n.t, "short_password")).toBe(
      "Password must be at least 12 characters long",
    );
    expect(translateError(i18n.t, "rate_limited")).toBe(
      "Too many requests. Please wait a moment and try again.",
    );
    expect(translateError(i18n.t, "email_cooldown")).toBe(
      "An email was recently sent. Please wait a moment before requesting another.",
    );
    expect(translateError(i18n.t, "not found")).toBe("Not found");
  });

  it("translates payment types in both Finnish and English", async () => {
    expect(translatePaymentType(i18n.t, "bank_transfer")).toBe("tilisiirto");
    expect(translatePaymentType(i18n.t, "game_pass")).toBe("pelipassi");
    expect(translatePaymentType(i18n.t, "")).toBe("");
    expect(translatePaymentType(i18n.t, "custom_method")).toBe("custom_method");

    await setAppLanguage("en");
    expect(translatePaymentType(i18n.t, "bank_transfer")).toBe("bank transfer");
    expect(translatePaymentType(i18n.t, "game_pass")).toBe("game pass");
  });

  it("keeps Finnish and English translation files structurally identical", () => {
    expect(collectLeafKeys(en)).toEqual(collectLeafKeys(fi));
  });

  it("enforces strongly typed translation keys at compile time", () => {
    expect(typeof invalidKeyLookupCheck).toBe("function");
  });
});
