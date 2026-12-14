import dayjs, { type Dayjs } from "dayjs";
import enLocale from "dayjs/locale/en";
import fiLocale from "dayjs/locale/fi";
import { getWeekdaysShort } from "../i18n";
import type { Booking } from "../types/api";

dayjs.locale(fiLocale);
export const FI_LOCALE_NAME = fiLocale.name;
export const EN_LOCALE_NAME = enLocale.name;

const HELSINKI_TZ = "Europe/Helsinki";

const HELSINKI_ISO_DATE_FMT = new Intl.DateTimeFormat("en-CA", {
  timeZone: HELSINKI_TZ,
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});

const HELSINKI_TIME_FMT = new Intl.DateTimeFormat("en-GB", {
  timeZone: HELSINKI_TZ,
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

const HELSINKI_TIME_SECONDS_FMT = new Intl.DateTimeFormat("en-GB", {
  timeZone: HELSINKI_TZ,
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

const HELSINKI_FI_DATE_FMT = new Intl.DateTimeFormat("fi-FI", {
  timeZone: HELSINKI_TZ,
  year: "numeric",
  month: "numeric",
  day: "numeric",
});

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

/**
 * Returns the current date string ("YYYY-MM-DD") in Europe/Helsinki timezone.
 */
export function getHelsinkiTodayStr(): string {
  const parts = HELSINKI_ISO_DATE_FMT.formatToParts(new Date());

  const year = parts.find((p) => p.type === "year")?.value ?? "2026";
  const month = parts.find((p) => p.type === "month")?.value ?? "01";
  const day = parts.find((p) => p.type === "day")?.value ?? "01";
  return `${year}-${month}-${day}`;
}

/**
 * Returns minutes since midnight (0..1439) in Europe/Helsinki timezone.
 */
export function getHelsinkiMinutes(input: Date | string = new Date()): number {
  const date = typeof input === "string" ? new Date(input) : input;
  if (Number.isNaN(date.getTime())) {
    return 0;
  }

  const parts = HELSINKI_TIME_FMT.formatToParts(date);

  const hour = Number(parts.find((p) => p.type === "hour")?.value ?? 0);
  const minute = Number(parts.find((p) => p.type === "minute")?.value ?? 0);
  return (hour % 24) * 60 + minute;
}

/**
 * Parses a "YYYY-MM-DD" date string as a local calendar date (avoiding UTC midnight shift).
 */
export function parseDateStr(dateStr: string): Dayjs {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr.trim());
  if (match) {
    return dayjs(new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3])));
  }
  return dayjs(dateStr);
}

export function formatDateStr(date: Dayjs): string {
  return date.format("YYYY-MM-DD");
}

export function getDayScheduleKey(dateStr: string): "week_days" | "saturday" | "sunday" {
  const day = parseDateStr(dateStr).day();
  if (day === 6) {
    return "saturday";
  }
  if (day === 0) {
    return "sunday";
  }
  return "week_days";
}

/**
 * Formats an ISO timestamp or "YYYY-MM-DD" date string into Finnish short date "D.M.YYYY".
 */
export function formatDateFi(input: Date | string | null | undefined): string {
  if (!input) {
    return "";
  }
  if (typeof input === "string" && /^\d{4}-\d{2}-\d{2}$/.test(input.trim())) {
    const [y, m, d] = input.trim().split("-").map(Number);
    return `${d}.${m}.${y}`;
  }
  const date = typeof input === "string" ? new Date(input) : input;
  if (Number.isNaN(date.getTime())) {
    return "";
  }

  const parts = HELSINKI_FI_DATE_FMT.formatToParts(date);

  const day = parts.find((p) => p.type === "day")?.value ?? "";
  const month = parts.find((p) => p.type === "month")?.value ?? "";
  const year = parts.find((p) => p.type === "year")?.value ?? "";
  return `${day}.${month}.${year}`;
}

export function formatDateTimeFi(input: Date | string | null | undefined): string {
  if (!input) {
    return "";
  }
  const date = typeof input === "string" ? new Date(input) : input;
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return `${formatDateFi(date)} ${intToTime(getHelsinkiMinutes(date))}`;
}

export function formatDateTimeSecondsFi(input: Date | string | null | undefined): string {
  if (!input) {
    return "";
  }
  const date = typeof input === "string" ? new Date(input) : input;
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  const parts = HELSINKI_TIME_SECONDS_FMT.formatToParts(date);
  const hour = parts.find((p) => p.type === "hour")?.value ?? "00";
  const minute = parts.find((p) => p.type === "minute")?.value ?? "00";
  const second = parts.find((p) => p.type === "second")?.value ?? "00";
  return `${formatDateFi(date)} ${hour}:${minute}:${second}`;
}

export function formatDateTimeLocalQuery(date: Dayjs): string {
  return date.format("YYYY-MM-DDTHH:mm");
}

export function formatIsoToPickerDate(input: string | null | undefined): string {
  if (!input) {
    return "";
  }
  const date = new Date(input);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  const parts = HELSINKI_ISO_DATE_FMT.formatToParts(date);
  const year = parts.find((p) => p.type === "year")?.value ?? "";
  const month = parts.find((p) => p.type === "month")?.value ?? "";
  const day = parts.find((p) => p.type === "day")?.value ?? "";
  return `${year}-${month}-${day}`;
}

export function intToTime(minutes: number): string {
  const safe = Math.max(0, Math.floor(minutes));
  const hours = Math.floor(safe / 60);
  const mins = safe % 60;
  return `${pad2(hours)}:${pad2(mins)}`;
}

/**
 * Parses "HH:MM" into minutes since midnight (0..1440), or null if invalid.
 */
export function parseTimeStr(timeStr: string): number | null {
  const match = /^(\d{2}):(\d{2})$/.exec(timeStr.trim());
  if (!match) {
    return null;
  }
  const hours = Number(match[1]);
  const mins = Number(match[2]);
  if (hours === 24 && mins === 0) {
    return 1440;
  }
  if (hours < 0 || hours > 23 || mins < 0 || mins > 59) {
    return null;
  }
  return hours * 60 + mins;
}

export function intToDuration(durationMinutes: number): string {
  const hours = Math.floor(durationMinutes / 60);
  const minutes = durationMinutes % 60;
  const parts: string[] = [];
  if (hours > 0) {
    parts.push(`${hours}h`);
  }
  if (minutes > 0) {
    parts.push(`${minutes}min`);
  }
  return parts.join(" ");
}

export function isRecurringBooking(booking: Booking): boolean {
  return typeof booking.weekday === "number" && booking.weekday >= 0;
}

export function formatBookingTimes(booking: Booking | null | undefined): string {
  if (!booking) {
    return "";
  }
  const begin = new Date(booking.begin);
  const end = new Date(booking.end);
  let prefix = "";
  if (isRecurringBooking(booking)) {
    const wd = getWeekdaysShort();
    prefix = wd[booking.weekday ?? 0] ?? "";
  } else {
    prefix = formatDateFi(begin);
  }

  let result = `${prefix} ${intToTime(getHelsinkiMinutes(begin))} - ${intToTime(getHelsinkiMinutes(end))}`;
  if (isRecurringBooking(booking) && booking.expires_at) {
    result += ` ⇥ ${formatDateFi(booking.expires_at)}`;
  }
  return result;
}
