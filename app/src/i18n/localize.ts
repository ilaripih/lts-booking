import locales from "../locales.json";

const fiMessages: Record<string, string> = locales.fi;

export function t(key: string | null | undefined): string {
  if (!key) {
    return "";
  }
  return fiMessages[key] ?? key;
}

export function getWeekdaysShort(): string[] {
  return t("weekdays_short_list").split("_");
}
