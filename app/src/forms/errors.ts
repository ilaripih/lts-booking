import type { TFunction } from "i18next";
import { translateError } from "../i18n";

/**
 * Extracts a raw error string from a TanStack Form / Standard Schema error entry.
 */
export function extractErrorMessage(error: unknown): string {
  if (typeof error === "string") {
    return error;
  }
  if (
    typeof error === "object" &&
    error !== null &&
    "message" in error &&
    typeof error.message === "string"
  ) {
    return error.message;
  }
  return "";
}

/**
 * Formats a single form validation error through `translateError` (falling back
 * to the raw string if it does not match a known `errors.*` key).
 */
export function formatFormError(t: TFunction, error: unknown): string {
  const raw = extractErrorMessage(error);
  if (!raw) {
    return "";
  }
  return translateError(t, raw);
}

/**
 * Returns the first localized field validation error message when the field has
 * been touched (including after a submit attempt), or `undefined` otherwise.
 */
export function getFieldErrorMessage(
  t: TFunction,
  meta: { readonly errors: readonly unknown[]; readonly isTouched: boolean },
): string | undefined {
  if (!meta.isTouched || meta.errors.length === 0) {
    return undefined;
  }
  for (const error of meta.errors) {
    const formatted = formatFormError(t, error);
    if (formatted) {
      return formatted;
    }
  }
  return undefined;
}
