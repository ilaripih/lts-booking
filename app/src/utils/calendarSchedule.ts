import type { Booking, Court } from "../types/api";
import {
  getDayScheduleKey,
  getHelsinkiMinutes,
  getHelsinkiTodayStr,
  intToDuration,
} from "./dateTime";

export const ALL_GROUPS_VALUE = "__all__";
export const CALENDAR_GROUP_STORAGE_KEY = "lts-booking-calendar-group";
export const CALENDAR_VIEW_STORAGE_KEY = "lts-booking-calendar-view";
export const LARGE_CLUB_COURT_THRESHOLD = 12;

export type CalendarViewMode = "slots" | "grid";

export interface DurationOption {
  value: number;
  label: string;
}

export interface BookedRange {
  start: number;
  end: number;
  booking: Booking;
}

export interface BookingBlock extends BookedRange {
  clampedStart: number;
  clampedEnd: number;
}

export type SlotState =
  | { kind: "closed_hours" }
  | { kind: "court_closed" }
  | { kind: "linked_busy" }
  | { kind: "past" }
  | { kind: "booked"; booking: Booking }
  | { kind: "bookable_passive" }
  | { kind: "bookable"; courtId: string };

export interface HourlyAvailability {
  hour: number;
  slotMin: number;
  freeCount: number;
  isPast: boolean;
}

export interface BookedCourtEntry {
  court: Court;
  booking: Booking;
}

export interface CalendarSchedule {
  minOpen: number;
  maxClose: number;
  slots: number[];
  isToday: boolean;
  isPastDate: boolean;
  nowMinutes: number;
  slotStatesByCourt: Map<string, Map<number, SlotState>>;
  bookingBlocksByCourt: Map<string, BookingBlock[]>;
  freeSlotCountByCourt: Map<string, number>;
  hourlyAvailability: HourlyAvailability[];
  getFreeCourtsAtSlot: (slotMin: number, minDuration: number) => Court[];
  getBookedAtSlot: (slotMin: number) => BookedCourtEntry[];
}

export function getStoredCalendarGroup(): string | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(CALENDAR_GROUP_STORAGE_KEY);
    return raw && raw.trim().length > 0 ? raw : null;
  } catch {
    return null;
  }
}

export function setStoredCalendarGroup(group: string): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(CALENDAR_GROUP_STORAGE_KEY, group);
  } catch {
    // Ignore storage errors (e.g. private browsing / restricted storage).
  }
}

export function getStoredCalendarView(): CalendarViewMode | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(CALENDAR_VIEW_STORAGE_KEY);
    return raw === "slots" || raw === "grid" ? raw : null;
  } catch {
    return null;
  }
}

export function setStoredCalendarView(view: CalendarViewMode): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(CALENDAR_VIEW_STORAGE_KEY, view);
  } catch {
    // Ignore storage errors.
  }
}

/**
 * Resolves the active court category using URL override -> saved user preference -> smart default.
 */
export function resolveCalendarGroup(options: {
  urlGroup: string | null;
  storedGroup: string | null;
  groups: string[];
  totalCourts: number;
}): string {
  const { urlGroup, storedGroup, groups, totalCourts } = options;
  if (groups.length === 0) {
    return ALL_GROUPS_VALUE;
  }
  if (urlGroup && urlGroup !== ALL_GROUPS_VALUE && groups.includes(urlGroup)) {
    return urlGroup;
  }
  if (storedGroup === ALL_GROUPS_VALUE) {
    return ALL_GROUPS_VALUE;
  }
  if (storedGroup && groups.includes(storedGroup)) {
    return storedGroup;
  }
  if (totalCourts > LARGE_CLUB_COURT_THRESHOLD && groups.length > 1) {
    return groups[0];
  }
  return ALL_GROUPS_VALUE;
}

export function getCourtSchedule(
  court: Court,
  dayKey: "week_days" | "saturday" | "sunday",
): { open: number; close: number } {
  if (dayKey === "saturday") {
    return { open: court.saturday_open, close: court.saturday_close };
  }
  if (dayKey === "sunday") {
    return { open: court.sunday_open, close: court.sunday_close };
  }
  return { open: court.week_days_open, close: court.week_days_close };
}

function getBookingRange(booking: Booking): BookedRange {
  const start = getHelsinkiMinutes(booking.begin);
  const rawEnd = getHelsinkiMinutes(booking.end);
  const end = rawEnd === 0 && start > 0 ? 1440 : rawEnd;
  return { start, end, booking };
}

export function computeDurationOptions(
  court: Court,
  dateStr: string,
  timeBegin: number,
  bookings: Booking[],
  isAdmin: boolean,
): DurationOption[] {
  if (court.max_booking_length <= 0) {
    return [];
  }
  if (court.hour_precision && timeBegin % 60 !== 0) {
    return [];
  }

  const relevantBookings = bookings.filter(
    (b) => b.court_id === court._id || court.targets.includes(b.court_id),
  );
  const ranges = relevantBookings.map(getBookingRange);

  const dayKey = getDayScheduleKey(dateStr);
  const { open, close } = getCourtSchedule(court, dayKey);
  const begin = Math.max(open, timeBegin);
  const step = court.hour_precision ? 60 : 30;

  const options: DurationOption[] = [];
  for (let end = begin + step; end <= close; end += step) {
    const overlaps = ranges.some((r) => r.start < end && r.end > begin);
    if (overlaps) {
      break;
    }
    if (!isAdmin && end - begin > court.max_booking_length * 60) {
      break;
    }
    options.push({
      value: end - begin,
      label: intToDuration(end - begin),
    });
  }

  return options;
}

export function buildCalendarSchedule(options: {
  dateStr: string;
  courts: Court[];
  bookings: Booking[];
  closedCourtIds: Set<string>;
  minDuration: number;
  isAdmin: boolean;
  todayStr?: string;
  nowMinutes?: number;
}): CalendarSchedule {
  const {
    dateStr,
    courts,
    bookings,
    closedCourtIds,
    minDuration,
    isAdmin,
    todayStr = getHelsinkiTodayStr(),
  } = options;

  const isToday = dateStr === todayStr;
  const isPastDate = dateStr < todayStr;
  const nowMinutes = options.nowMinutes ?? (isToday ? getHelsinkiMinutes() : 0);

  const emptySchedule: CalendarSchedule = {
    minOpen: 0,
    maxClose: 0,
    slots: [],
    isToday,
    isPastDate,
    nowMinutes,
    slotStatesByCourt: new Map(),
    bookingBlocksByCourt: new Map(),
    freeSlotCountByCourt: new Map(),
    hourlyAvailability: [],
    getFreeCourtsAtSlot: () => [],
    getBookedAtSlot: () => [],
  };

  if (courts.length === 0) {
    return emptySchedule;
  }

  const dayKey = getDayScheduleKey(dateStr);
  let minOpen = 9999;
  let maxClose = 0;
  for (const court of courts) {
    const { open, close } = getCourtSchedule(court, dayKey);
    if (close > open) {
      if (open < minOpen) {
        minOpen = open;
      }
      if (close > maxClose) {
        maxClose = close;
      }
    }
  }

  if (minOpen >= maxClose) {
    return emptySchedule;
  }

  const bookedByCourt = new Map<string, BookedRange[]>();
  for (const booking of bookings) {
    const range = getBookingRange(booking);
    const list = bookedByCourt.get(booking.court_id) ?? [];
    list.push(range);
    bookedByCourt.set(booking.court_id, list);
  }

  const slots: number[] = [];
  for (let slot = minOpen; slot <= maxClose - 30; slot += 30) {
    slots.push(slot);
  }

  const slotStatesByCourt = new Map<string, Map<number, SlotState>>();
  const bookingBlocksByCourt = new Map<string, BookingBlock[]>();
  const freeSlotCountByCourt = new Map<string, number>();

  for (const court of courts) {
    const { open, close } = getCourtSchedule(court, dayKey);
    const courtBookings = bookedByCourt.get(court._id) ?? [];
    const isClosed = closedCourtIds.has(court._id);

    const blocks: BookingBlock[] = courtBookings
      .filter((r) => r.end > minOpen && r.start < maxClose)
      .map((r) => ({
        ...r,
        clampedStart: Math.max(r.start, minOpen),
        clampedEnd: Math.min(r.end, maxClose),
      }))
      .toSorted((a, b) => a.start - b.start);
    bookingBlocksByCourt.set(court._id, blocks);

    const slotMap = new Map<number, SlotState>();
    let freeCount = 0;

    for (const slot of slots) {
      if (slot < open || slot >= close) {
        slotMap.set(slot, { kind: "closed_hours" });
        continue;
      }

      const directMatch = courtBookings.find((b) => b.start < slot + 30 && slot < b.end);
      if (directMatch) {
        slotMap.set(slot, { kind: "booked", booking: directMatch.booking });
        continue;
      }

      if (isClosed) {
        slotMap.set(slot, { kind: "court_closed" });
        continue;
      }

      if (court.targets.length > 0) {
        const linkedBooked = court.targets.some((targetId) => {
          const targetBookings = bookedByCourt.get(targetId) ?? [];
          return targetBookings.some((b) => b.start < slot + 30 && slot < b.end);
        });
        if (linkedBooked) {
          slotMap.set(slot, { kind: "linked_busy" });
          continue;
        }
      }

      if (court.max_booking_length <= 0) {
        slotMap.set(slot, { kind: "closed_hours" });
        continue;
      }

      if (isPastDate || (isToday && slot < nowMinutes)) {
        slotMap.set(slot, { kind: "past" });
        continue;
      }

      if (court.hour_precision && slot % 60 !== 0) {
        slotMap.set(slot, { kind: "bookable_passive" });
        continue;
      }

      slotMap.set(slot, { kind: "bookable", courtId: court._id });
      freeCount += 1;
    }

    slotStatesByCourt.set(court._id, slotMap);
    freeSlotCountByCourt.set(court._id, freeCount);
  }

  function canBookForDuration(court: Court, slotMin: number, requiredDuration: number): boolean {
    const st = slotStatesByCourt.get(court._id)?.get(slotMin);
    if (!st || st.kind !== "bookable") {
      return false;
    }
    const { close } = getCourtSchedule(court, dayKey);
    const maxAllowed = isAdmin ? close - slotMin : court.max_booking_length * 60;
    const effectiveMin = Math.max(court.hour_precision ? 60 : 30, requiredDuration);
    if (effectiveMin > maxAllowed || slotMin + effectiveMin > close) {
      return false;
    }
    // Verify every 30-min segment in [slotMin, slotMin + effectiveMin) is unbooked and unblocked.
    const courtBookings = bookedByCourt.get(court._id) ?? [];
    if (courtBookings.some((b) => b.start < slotMin + effectiveMin && b.end > slotMin)) {
      return false;
    }
    if (court.targets.length > 0) {
      for (const targetId of court.targets) {
        const targetBookings = bookedByCourt.get(targetId) ?? [];
        if (targetBookings.some((b) => b.start < slotMin + effectiveMin && b.end > slotMin)) {
          return false;
        }
      }
    }
    return true;
  }

  function getFreeCourtsAtSlot(slotMin: number, requiredDuration: number): Court[] {
    return courts.filter((court) => canBookForDuration(court, slotMin, requiredDuration));
  }

  function getBookedAtSlot(slotMin: number): BookedCourtEntry[] {
    const entries: BookedCourtEntry[] = [];
    for (const court of courts) {
      const st = slotStatesByCourt.get(court._id)?.get(slotMin);
      if (st?.kind === "booked") {
        entries.push({ court, booking: st.booking });
      }
    }
    return entries;
  }

  const firstHour = Math.floor(minOpen / 60);
  const lastHour = Math.floor((maxClose - 30) / 60);
  const hourlyAvailability: HourlyAvailability[] = [];
  for (let hour = firstHour; hour <= lastHour; hour += 1) {
    const slotMin = hour * 60;
    const isPast = isPastDate || (isToday && slotMin + 30 <= nowMinutes);
    const freeAtHour = getFreeCourtsAtSlot(slotMin, minDuration);
    const freeAtHalf = getFreeCourtsAtSlot(slotMin + 30, minDuration);
    const uniqueCourtIds = new Set([...freeAtHour, ...freeAtHalf].map((c) => c._id));
    hourlyAvailability.push({
      hour,
      slotMin,
      freeCount: uniqueCourtIds.size,
      isPast,
    });
  }

  return {
    minOpen,
    maxClose,
    slots,
    isToday,
    isPastDate,
    nowMinutes,
    slotStatesByCourt,
    bookingBlocksByCourt,
    freeSlotCountByCourt,
    hourlyAvailability,
    getFreeCourtsAtSlot,
    getBookedAtSlot,
  };
}
