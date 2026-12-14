import { z } from "zod";
import { parseValidDateParam } from "../utils/calendarNavigation";

// Prevent Zod v4 from probing JIT codegen via Function(), which triggers
// Chrome CSP eval violations under the server's strict `script-src 'self'` policy.
z.config({ jitless: true });

export function isSafeInternalPath(value: string): boolean {
  return value.startsWith("/") && !value.startsWith("//");
}

export function isSafeLoginRedirect(value: string): boolean {
  if (!isSafeInternalPath(value)) {
    return false;
  }
  const pathname = value.split(/[?#]/, 1)[0];
  return pathname !== "/login" && pathname !== "/logout";
}

function coerceNonEmptyString(val: unknown): string | undefined {
  if (typeof val === "string") {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (typeof val === "number" && Number.isFinite(val)) {
    return String(val);
  }
  return undefined;
}

const optionalNonEmptyString = z
  .preprocess(coerceNonEmptyString, z.string().min(1).optional())
  .catch(undefined);

const optionalValidDate = z
  .preprocess(
    (val) => (typeof val === "string" ? (parseValidDateParam(val) ?? undefined) : undefined),
    z.string().optional(),
  )
  .catch(undefined);

const optionalBookTime = z
  .preprocess((val) => {
    if (typeof val === "number") {
      return Number.isFinite(val) ? val : undefined;
    }
    if (typeof val === "string" && val.trim().length > 0) {
      const parsed = Number(val);
      return Number.isFinite(parsed) ? parsed : undefined;
    }
    return undefined;
  }, z.number().min(0).lt(1440).optional())
  .catch(undefined);

const optionalTrueFlag = z
  .preprocess(
    (val) => (val === true || val === "true" ? true : undefined),
    z.literal(true).optional(),
  )
  .catch(undefined);

const optionalSafeReturnTo = z
  .preprocess(
    (val) => (typeof val === "string" && isSafeInternalPath(val) ? val : undefined),
    z.string().optional(),
  )
  .catch(undefined);

const optionalSafeLoginFrom = z
  .preprocess(
    (val) => (typeof val === "string" && isSafeLoginRedirect(val) ? val : undefined),
    z.string().optional(),
  )
  .catch(undefined);

export const calendarSearchSchema = z.object({
  date: optionalValidDate,
  group: optionalNonEmptyString,
  bookCourt: optionalNonEmptyString,
  bookTime: optionalBookTime,
});

export type CalendarSearch = z.output<typeof calendarSearchSchema>;

export const loginSearchSchema = z.object({
  from: optionalSafeLoginFrom,
  accountClosed: optionalTrueFlag,
});

export type LoginSearch = z.output<typeof loginSearchSchema>;

export const tokenSearchSchema = z.object({
  token: optionalNonEmptyString,
});

export type TokenSearch = z.output<typeof tokenSearchSchema>;

export const editBookingSearchSchema = z.object({
  returnTo: optionalSafeReturnTo,
});

export type EditBookingSearch = z.output<typeof editBookingSearchSchema>;

/**
 * Wraps a Zod schema into a TanStack Router `validateSearch` function so
 * `<Link>` / `navigate()` enforce the clean output type while runtime parsing
 * still tolerates arbitrary URL query values via Zod preprocessors and `.catch(undefined)`.
 */
export function zodSearchValidator<TOutput extends Record<string, unknown>>(
  schema: z.ZodType<TOutput>,
): (search: Record<string, unknown>) => TOutput {
  return (search) => schema.parse(search);
}

export const calendarSearchValidator = zodSearchValidator(calendarSearchSchema);
export const loginSearchValidator = zodSearchValidator(loginSearchSchema);
export const tokenSearchValidator = zodSearchValidator(tokenSearchSchema);
export const editBookingSearchValidator = zodSearchValidator(editBookingSearchSchema);
