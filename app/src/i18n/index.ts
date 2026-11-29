import { createInstance, type ParseKeys, type TFunction } from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./locales/en.json";
import fi from "./locales/fi.json";

// Compile-time check that Finnish and English locale trees have identical keys.
type AssertAssignable<Target, Source extends Target> = Source;
export type EnMatchesFi = AssertAssignable<typeof fi, typeof en>;
export type FiMatchesEn = AssertAssignable<typeof en, typeof fi>;

export const SUPPORTED_LANGUAGES = ["fi", "en"] as const;
export type AppLanguage = (typeof SUPPORTED_LANGUAGES)[number];
export const DEFAULT_LANGUAGE: AppLanguage = "fi";
export const LANGUAGE_STORAGE_KEY = "lts-booking-language";

export const LANGUAGE_LABELS: Record<AppLanguage, string> = {
  fi: "Suomi",
  en: "English",
};

export type TranslationKey = ParseKeys;
export type ErrorCode = keyof typeof fi.errors;
export type PaymentTranslationKey = keyof typeof fi.booking.payment;

export function normalizeLanguage(raw: string | null | undefined): AppLanguage {
  if (raw && raw.toLowerCase().startsWith("en")) {
    return "en";
  }
  return DEFAULT_LANGUAGE;
}

export function getStoredLanguage(): AppLanguage {
  if (typeof window === "undefined") {
    return DEFAULT_LANGUAGE;
  }
  try {
    const stored = window.localStorage.getItem(LANGUAGE_STORAGE_KEY);
    return stored === "en" ? "en" : DEFAULT_LANGUAGE;
  } catch {
    return DEFAULT_LANGUAGE;
  }
}

function syncDocumentLang(lang: AppLanguage): void {
  if (typeof document !== "undefined") {
    document.documentElement.lang = lang;
  }
}

const initialLanguage = getStoredLanguage();
const i18n = createInstance();

void i18n.use(initReactI18next).init({
  resources: {
    fi: { translation: fi },
    en: { translation: en },
  },
  lng: initialLanguage,
  fallbackLng: DEFAULT_LANGUAGE,
  defaultNS: "translation",
  interpolation: {
    escapeValue: false,
  },
  returnNull: false,
});

syncDocumentLang(initialLanguage);
i18n.on("languageChanged", (lng) => {
  syncDocumentLang(normalizeLanguage(lng));
});

export async function setAppLanguage(lang: AppLanguage): Promise<void> {
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(LANGUAGE_STORAGE_KEY, lang);
    } catch {
      // Ignore storage errors (e.g. restricted/private mode).
    }
  }
  await i18n.changeLanguage(lang);
}

function isErrorCode(code: string): code is ErrorCode {
  return Object.hasOwn(fi.errors, code);
}

function isPaymentTranslationKey(key: string): key is PaymentTranslationKey {
  return Object.hasOwn(fi.booking.payment, key);
}

export function translateError(t: TFunction, code: string | null | undefined): string {
  if (!code) {
    return "";
  }
  const normalized = code === "not found" ? "not_found" : code;
  if (isErrorCode(normalized)) {
    return t(`errors.${normalized}`);
  }
  return code;
}

export function translatePaymentType(t: TFunction, paymentType: string | null | undefined): string {
  if (!paymentType) {
    return "";
  }
  if (isPaymentTranslationKey(paymentType)) {
    return t(`booking.payment.${paymentType}`);
  }
  return paymentType;
}

export function getWeekdaysShort(t: TFunction = i18n.t): string[] {
  return [
    t("calendar.weekdaysShort.sun"),
    t("calendar.weekdaysShort.mon"),
    t("calendar.weekdaysShort.tue"),
    t("calendar.weekdaysShort.wed"),
    t("calendar.weekdaysShort.thu"),
    t("calendar.weekdaysShort.fri"),
    t("calendar.weekdaysShort.sat"),
  ];
}

export { i18n };
