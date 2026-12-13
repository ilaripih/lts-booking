import { useQueryClient } from "@tanstack/react-query";
import { screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { renderWithProviders } from "../test/renderWithProviders";
import { ApiError } from "./client";
import {
  createQueryClient,
  DEFAULT_QUERY_STALE_TIME_MS,
  MAX_TRANSIENT_QUERY_RETRIES,
  shouldRetryQuery,
} from "./queryClient";
import { queryKeys } from "./queryKeys";

function QueryClientProbe() {
  const client = useQueryClient();
  const defaults = client.getDefaultOptions();
  return (
    <div data-testid="probe">
      {String(defaults.queries?.retry)}:{String(defaults.queries?.gcTime)}
    </div>
  );
}

describe("queryClient configuration & retry policy", () => {
  it("never retries 4xx ApiError responses including 401, 403, 404, 409, and 429", () => {
    for (const [status, code, retryAfter] of [
      [400, "bad_request", undefined],
      [401, "unauthorized", undefined],
      [403, "forbidden", undefined],
      [404, "not_found", undefined],
      [409, "conflict", undefined],
      [413, "request_too_large", undefined],
      [429, "rate_limited", 30],
    ] as const) {
      const error = new ApiError(status, code, retryAfter);
      expect(shouldRetryQuery(0, error)).toBe(false);
      expect(shouldRetryQuery(1, error)).toBe(false);
    }
  });

  it("retries 5xx ApiError responses and transient network errors at most once", () => {
    const serverError = new ApiError(503, "service_unavailable");
    expect(shouldRetryQuery(0, serverError)).toBe(true);
    expect(shouldRetryQuery(MAX_TRANSIENT_QUERY_RETRIES, serverError)).toBe(false);

    const networkError = new TypeError("Failed to fetch");
    expect(shouldRetryQuery(0, networkError)).toBe(true);
    expect(shouldRetryQuery(MAX_TRANSIENT_QUERY_RETRIES, networkError)).toBe(false);
  });

  it("never retries AbortError rejections", () => {
    const domAbort = new DOMException("The operation was aborted.", "AbortError");
    const errAbort = new Error("Aborted");
    errAbort.name = "AbortError";

    expect(shouldRetryQuery(0, domAbort)).toBe(false);
    expect(shouldRetryQuery(0, errAbort)).toBe(false);
  });

  it("configures conservative staleTime, disables focus refetching, and disables mutation retries", () => {
    const client = createQueryClient();
    const defaults = client.getDefaultOptions();

    expect(defaults.queries?.staleTime).toBe(DEFAULT_QUERY_STALE_TIME_MS);
    expect(defaults.queries?.refetchOnWindowFocus).toBe(false);
    expect(defaults.queries?.retry).toBe(shouldRetryQuery);
    expect(defaults.mutations?.retry).toBe(false);
  });

  it("applies the custom retry policy during live QueryClient fetches", async () => {
    const client = createQueryClient({
      queries: {
        retryDelay: 0,
      },
    });

    const rateLimitedFn = vi
      .fn<() => Promise<string>>()
      .mockRejectedValue(new ApiError(429, "rate_limited", 45));
    await expect(
      client.fetchQuery({
        queryKey: ["test", "rate-limited"],
        queryFn: rateLimitedFn,
      }),
    ).rejects.toMatchObject({ status: 429, code: "rate_limited", retryAfter: 45 });
    expect(rateLimitedFn).toHaveBeenCalledTimes(1);

    const transientRecoveryFn = vi
      .fn<() => Promise<string>>()
      .mockRejectedValueOnce(new ApiError(502, "bad_gateway"))
      .mockResolvedValueOnce("ok");
    await expect(
      client.fetchQuery({
        queryKey: ["test", "transient-recovery"],
        queryFn: transientRecoveryFn,
      }),
    ).resolves.toBe("ok");
    expect(transientRecoveryFn).toHaveBeenCalledTimes(2);

    const persistentFailureFn = vi
      .fn<() => Promise<string>>()
      .mockRejectedValue(new ApiError(500, "internal_error"));
    await expect(
      client.fetchQuery({
        queryKey: ["test", "persistent-500"],
        queryFn: persistentFailureFn,
      }),
    ).rejects.toMatchObject({ status: 500 });
    expect(persistentFailureFn).toHaveBeenCalledTimes(1 + MAX_TRANSIENT_QUERY_RETRIES);
  });

  it("provides isolated per-test QueryClient instances in renderWithProviders", async () => {
    const first = renderWithProviders(<QueryClientProbe />);
    expect(await screen.findByTestId("probe")).toHaveTextContent("false:0");
    first.queryClient.setQueryData(queryKeys.session, { username: "matti" });
    first.unmount();

    const second = renderWithProviders(<QueryClientProbe />);
    expect(second.queryClient).not.toBe(first.queryClient);
    expect(second.queryClient.getQueryData(queryKeys.session)).toBeUndefined();
  });
});

describe("queryKeys factory", () => {
  it("constructs consistent domain keys with matching prefixes", () => {
    expect(queryKeys.session).toEqual(["session"]);
    expect(queryKeys.settings).toEqual(["settings"]);
    expect(queryKeys.courts).toEqual(["courts"]);
    expect(queryKeys.court.all).toEqual(["court"]);
    expect(queryKeys.court.detail("c1")).toEqual(["court", "c1"]);
    expect(queryKeys.bookings.all).toEqual(["bookings"]);
    expect(
      queryKeys.bookings.list({
        date_begin: "2026-05-01",
        date_end: "2026-05-01",
        recurring: true,
      }),
    ).toEqual(["bookings", { date_begin: "2026-05-01", date_end: "2026-05-01", recurring: true }]);
    expect(queryKeys.bookingsPage.all).toEqual(["bookingsPage"]);
    expect(queryKeys.bookingsPage.page({ limit: 25, my_bookings: true })).toEqual([
      "bookingsPage",
      { limit: 25, my_bookings: true },
    ]);
    expect(queryKeys.booking.all).toEqual(["booking"]);
    expect(queryKeys.booking.detail("b1")).toEqual(["booking", "b1"]);
    expect(queryKeys.courtClosures.all).toEqual(["courtClosures"]);
    expect(queryKeys.courtClosures.list()).toEqual(["courtClosures", "all"]);
    expect(
      queryKeys.courtClosures.list({ date_begin: "2026-05-01", date_end: "2026-05-01" }),
    ).toEqual(["courtClosures", { date_begin: "2026-05-01", date_end: "2026-05-01" }]);
    expect(queryKeys.usersPage.all).toEqual(["usersPage"]);
    expect(queryKeys.usersPage.page({ limit: 25, search: "matti" })).toEqual([
      "usersPage",
      { limit: 25, search: "matti" },
    ]);
    expect(queryKeys.user.all).toEqual(["user"]);
    expect(queryKeys.user.detail("matti")).toEqual(["user", "matti"]);
    expect(queryKeys.userDetails.all).toEqual(["userDetails"]);
    expect(queryKeys.userDetails.detail()).toEqual(["userDetails", "self"]);
    expect(queryKeys.userDetails.detail("matti")).toEqual(["userDetails", "matti"]);
    expect(queryKeys.twoFactorStatus).toEqual(["twoFactorStatus"]);
    expect(queryKeys.auditLogsPage.all).toEqual(["auditLogsPage"]);
    expect(queryKeys.auditLogsPage.page({ limit: 25, category: "user" })).toEqual([
      "auditLogsPage",
      { limit: 25, category: "user" },
    ]);
    expect(queryKeys.verifyToken.all).toEqual(["verifyToken"]);
    expect(queryKeys.verifyToken.check("tok123", "activation")).toEqual([
      "verifyToken",
      "activation",
      "tok123",
    ]);
  });

  it("normalizes court_ids ordering for statistics and courtClosureConflicts without mutating input", () => {
    const statCourts = ["c3", "c1", "c2"];
    const statKey = queryKeys.statistics.report({
      date_begin: "2026-05-01",
      date_end: "2026-05-31",
      court_ids: statCourts,
    });
    expect(statKey).toEqual([
      "statistics",
      {
        date_begin: "2026-05-01",
        date_end: "2026-05-31",
        court_ids: ["c1", "c2", "c3"],
      },
    ]);
    expect(statCourts).toEqual(["c3", "c1", "c2"]);

    const conflictCourts = ["c2", "c1"];
    const conflictKey = queryKeys.courtClosureConflicts.check({
      court_ids: conflictCourts,
      start_date: "2026-05-01",
      end_date: "2026-05-02",
    });
    expect(conflictKey).toEqual([
      "courtClosureConflicts",
      {
        court_ids: ["c1", "c2"],
        start_date: "2026-05-01",
        end_date: "2026-05-02",
      },
    ]);
    expect(conflictCourts).toEqual(["c2", "c1"]);
  });
});
