import type { Court, CourtClosure } from "../types/api";
import { formatDateFi } from "./dateTime";

export function isClosureActiveOnDate(
  closure: Pick<CourtClosure, "start_date" | "end_date">,
  dateStr: string,
): boolean {
  if (dateStr < closure.start_date) {
    return false;
  }
  if (closure.end_date && dateStr > closure.end_date) {
    return false;
  }
  return true;
}

/**
 * Returns the set of court IDs closed on the given date ("YYYY-MM-DD").
 * A linked court is also considered closed if any of its target courts is closed.
 */
export function getClosedCourtIdsForDate(
  courts: Court[],
  closures: CourtClosure[],
  dateStr: string,
): Set<string> {
  const closed = new Set<string>();
  for (const closure of closures) {
    if (!isClosureActiveOnDate(closure, dateStr)) {
      continue;
    }
    for (const courtId of closure.court_ids) {
      closed.add(courtId);
    }
  }
  if (closed.size === 0) {
    return closed;
  }
  for (const court of courts) {
    if (court.targets.some((targetId) => closed.has(targetId))) {
      closed.add(court._id);
    }
  }
  return closed;
}

export function formatClosureDateRange(
  closure: Pick<CourtClosure, "start_date" | "end_date">,
): string {
  const start = formatDateFi(closure.start_date);
  if (!closure.end_date) {
    return `${start} –`;
  }
  if (closure.end_date === closure.start_date) {
    return start;
  }
  return `${start} – ${formatDateFi(closure.end_date)}`;
}
