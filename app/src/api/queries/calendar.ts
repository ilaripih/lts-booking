import {
  queryOptions,
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";
import type { BookCourtPayload, BookingsQuery, CourtClosuresQuery } from "../../types/api";
import { api } from "../client";
import { queryKeys } from "../queryKeys";

export const CALENDAR_POLL_INTERVAL_MS = 20_000;
export const CALENDAR_STALE_TIME_MS = 15_000;

export function getCalendarBookingsQueryParams(dateStr: string): BookingsQuery {
  return {
    date_begin: dateStr,
    date_end: dateStr,
    recurring: true,
  };
}

export function getCalendarCourtClosuresQueryParams(dateStr: string): CourtClosuresQuery {
  return {
    date_begin: dateStr,
    date_end: dateStr,
  };
}

export function calendarBookingsQueryOptions(dateStr: string) {
  const query = getCalendarBookingsQueryParams(dateStr);
  return queryOptions({
    queryKey: queryKeys.bookings.list(query),
    queryFn: ({ signal }) => api.getBookings(query, signal),
    staleTime: CALENDAR_STALE_TIME_MS,
    refetchInterval: CALENDAR_POLL_INTERVAL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
  });
}

export function calendarCourtClosuresQueryOptions(dateStr: string) {
  const query = getCalendarCourtClosuresQueryParams(dateStr);
  return queryOptions({
    queryKey: queryKeys.courtClosures.list(query),
    queryFn: ({ signal }) => api.getCourtClosures(query, signal),
    staleTime: CALENDAR_STALE_TIME_MS,
    refetchInterval: CALENDAR_POLL_INTERVAL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
  });
}

export function useCalendarBookingsQuery(dateStr: string) {
  return useQuery(calendarBookingsQueryOptions(dateStr));
}

export function useCalendarCourtClosuresQuery(dateStr: string) {
  return useQuery(calendarCourtClosuresQueryOptions(dateStr));
}

export function prefetchCalendarDay(queryClient: QueryClient, dateStr: string): void {
  void queryClient.prefetchQuery(calendarBookingsQueryOptions(dateStr));
  void queryClient.prefetchQuery(calendarCourtClosuresQueryOptions(dateStr));
}

export function useBookCourtMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: BookCourtPayload) => api.bookCourt(payload),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.bookings.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookingsPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.statistics.all }),
      ]);
    },
  });
}
