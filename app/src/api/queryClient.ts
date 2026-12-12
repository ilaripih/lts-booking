import { QueryClient, type DefaultOptions } from "@tanstack/react-query";
import { ApiError } from "./client";

export const MAX_TRANSIENT_QUERY_RETRIES = 1;
export const DEFAULT_QUERY_STALE_TIME_MS = 30_000;

function isAbortError(error: unknown): boolean {
  return (error instanceof DOMException || error instanceof Error) && error.name === "AbortError";
}

/**
 * Custom retry policy for TanStack Query queries.
 *
 * - Never retries 4xx `ApiError` responses (including 401, 403, 404, 409, and 429 rate limits).
 * - Never retries aborted requests.
 * - Retries transient network errors and 5xx responses at most once.
 */
export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (failureCount >= MAX_TRANSIENT_QUERY_RETRIES) {
    return false;
  }

  if (error instanceof ApiError) {
    if (error.status >= 400 && error.status < 500) {
      return false;
    }
    return true;
  }

  if (isAbortError(error)) {
    return false;
  }

  return true;
}

export const defaultQueryClientOptions: DefaultOptions = {
  queries: {
    staleTime: DEFAULT_QUERY_STALE_TIME_MS,
    refetchOnWindowFocus: false,
    retry: shouldRetryQuery,
  },
  mutations: {
    retry: false,
  },
};

export function createQueryClient(overrides?: DefaultOptions): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        ...defaultQueryClientOptions.queries,
        ...overrides?.queries,
      },
      mutations: {
        ...defaultQueryClientOptions.mutations,
        ...overrides?.mutations,
      },
    },
  });
}

export const queryClient = createQueryClient();
