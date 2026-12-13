import { queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type {
  CourtClosureConflictsPayload,
  CourtClosuresQuery,
  SaveCourtClosurePayload,
} from "../../types/api";
import { api } from "../client";
import { queryKeys } from "../queryKeys";

export function courtQueryOptions(id: string, enabled = true) {
  return queryOptions({
    queryKey: queryKeys.court.detail(id),
    queryFn: ({ signal }) => api.getCourt(id, signal),
    enabled: enabled && id.length > 0 && id !== "new",
  });
}

export function useCourtQuery(id: string, enabled = true) {
  return useQuery(courtQueryOptions(id, enabled));
}

export function courtClosuresQueryOptions(query?: CourtClosuresQuery, enabled = true) {
  return queryOptions({
    queryKey: queryKeys.courtClosures.list(query),
    queryFn: ({ signal }) => api.getCourtClosures(query, signal),
    enabled,
  });
}

export function useCourtClosuresQuery(query?: CourtClosuresQuery, enabled = true) {
  return useQuery(courtClosuresQueryOptions(query, enabled));
}

export function courtClosureConflictsQueryOptions(
  payload: CourtClosureConflictsPayload,
  enabled = true,
) {
  return queryOptions({
    queryKey: queryKeys.courtClosureConflicts.check(payload),
    queryFn: ({ signal }) => api.getCourtClosureConflicts(payload, signal),
    enabled,
  });
}

export function useCourtClosureConflictsQuery(
  payload: CourtClosureConflictsPayload,
  enabled = true,
) {
  return useQuery(courtClosureConflictsQueryOptions(payload, enabled));
}

export function useSaveCourtClosureMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: SaveCourtClosurePayload) => api.saveCourtClosure(payload),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.courtClosures.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.courtClosureConflicts.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookings.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookingsPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.statistics.all }),
      ]);
    },
  });
}

export function useDeleteCourtClosureMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.deleteCourtClosure(id),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.courtClosures.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.courtClosureConflicts.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookings.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.statistics.all }),
      ]);
    },
  });
}
