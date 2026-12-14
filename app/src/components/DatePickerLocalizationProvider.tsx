import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { enUS as datePickersEnUS, fiFI as datePickersFiFI } from "@mui/x-date-pickers/locales";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { normalizeLanguage } from "../i18n";
import { EN_LOCALE_NAME, FI_LOCALE_NAME } from "../utils/dateTime";

/**
 * Provides MUI X Date Pickers localization (Dayjs adapter + fi/en locale text)
 * only to routes and dialogs that actually render a picker, keeping
 * `@mui/x-date-pickers` out of the initial root bundle.
 */
export function DatePickerLocalizationProvider({ children }: { children: ReactNode }) {
  const { i18n } = useTranslation();
  const currentLanguage = normalizeLanguage(i18n.language);
  const adapterLocale = currentLanguage === "en" ? EN_LOCALE_NAME : FI_LOCALE_NAME;
  const localeText =
    currentLanguage === "en"
      ? datePickersEnUS.components.MuiLocalizationProvider.defaultProps.localeText
      : datePickersFiFI.components.MuiLocalizationProvider.defaultProps.localeText;

  return (
    <LocalizationProvider
      dateAdapter={AdapterDayjs}
      adapterLocale={adapterLocale}
      localeText={localeText}
    >
      {children}
    </LocalizationProvider>
  );
}
