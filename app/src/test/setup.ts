/// <reference types="@testing-library/jest-dom/vitest" />
import * as matchers from "@testing-library/jest-dom/matchers";
import { cleanup, configure } from "@testing-library/react";
import { afterEach, expect } from "vitest";
import { DEFAULT_LANGUAGE, i18n, LANGUAGE_STORAGE_KEY } from "../i18n";
import { CALENDAR_GROUP_STORAGE_KEY, CALENDAR_VIEW_STORAGE_KEY } from "../utils/calendarSchedule";

expect.extend(matchers);
configure({ asyncUtilTimeout: 5000 });

if (typeof window !== "undefined" && !window.matchMedia) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  });
}

if (typeof window !== "undefined") {
  Object.defineProperty(window, "scrollTo", {
    writable: true,
    value: () => {},
  });
}

afterEach(async () => {
  cleanup();
  if (typeof window !== "undefined") {
    window.localStorage.removeItem(LANGUAGE_STORAGE_KEY);
    window.localStorage.removeItem(CALENDAR_GROUP_STORAGE_KEY);
    window.localStorage.removeItem(CALENDAR_VIEW_STORAGE_KEY);
  }
  if (i18n.language !== DEFAULT_LANGUAGE) {
    await i18n.changeLanguage(DEFAULT_LANGUAGE);
  }
});
