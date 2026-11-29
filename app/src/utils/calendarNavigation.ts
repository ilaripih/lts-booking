import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "./dateTime";

export function parseValidDateParam(value: string | null | undefined): string | null {
  if (!value) {
    return null;
  }
  const trimmed = value.trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    return null;
  }
  const parsed = parseDateStr(trimmed);
  if (!parsed.isValid() || formatDateStr(parsed) !== trimmed) {
    return null;
  }
  return trimmed;
}

export function buildCalendarUrl(options?: {
  date?: string | null;
  group?: string | null;
  todayStr?: string;
}): string {
  const params = new URLSearchParams();
  const today = options?.todayStr ?? getHelsinkiTodayStr();
  const validDate = parseValidDateParam(options?.date);
  if (validDate && validDate !== today) {
    params.set("date", validDate);
  }
  if (options?.group && options.group.trim().length > 0) {
    params.set("group", options.group);
  }
  const query = params.toString();
  return query ? `/calendar?${query}` : "/calendar";
}

export function getReturnTo(state: unknown): string | null {
  if (typeof state !== "object" || state === null || !("returnTo" in state)) {
    return null;
  }
  const { returnTo } = state;
  if (typeof returnTo !== "string" || !returnTo.startsWith("/") || returnTo.startsWith("//")) {
    return null;
  }
  return returnTo;
}
