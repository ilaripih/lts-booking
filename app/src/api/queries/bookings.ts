import { queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../client";
import { queryKeys } from "../queryKeys";

export type SetBookingPaymentPayload = Parameters<typeof api.setBookingPayment>[0];

export interface CancelBookingVariables {
  id: string;
  date?: string;
}

export function bookingQueryOptions(bookingId: string, enabled = true) {
  return queryOptions({
    queryKey: queryKeys.booking.detail(bookingId),
    queryFn: ({ signal }) => api.getBooking(bookingId, signal),
    enabled: enabled && bookingId.length > 0,
  });
}

export function useBookingQuery(bookingId: string, enabled = true) {
  return useQuery(bookingQueryOptions(bookingId, enabled));
}

export function useSetBookingPaymentMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: SetBookingPaymentPayload) => api.setBookingPayment(payload),
    onSuccess: async (_data, payload) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.booking.detail(payload._id) }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookings.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookingsPage.all }),
      ]);
    },
  });
}

export function useCancelBookingMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, date }: CancelBookingVariables) => api.cancelBooking(id, date),
    onSuccess: async (_data, variables) => {
      await Promise.all([
        // Avoid immediately refetching an active detail view for a fully deleted booking,
        // which stays visible in EditBookingPage showing the deletion confirmation.
        queryClient.invalidateQueries({
          queryKey: queryKeys.booking.detail(variables.id),
          refetchType: variables.date ? "active" : "none",
        }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookings.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookingsPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.statistics.all }),
      ]);
    },
  });
}
