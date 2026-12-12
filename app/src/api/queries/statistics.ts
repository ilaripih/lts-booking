import { queryOptions, useQuery } from "@tanstack/react-query";
import type { StatisticsQuery } from "../../types/api";
import { api } from "../client";
import { queryKeys } from "../queryKeys";

export const STATISTICS_STALE_TIME_MS = 2 * 60 * 1000;

export function statisticsQueryOptions(query: StatisticsQuery, enabled = true) {
  return queryOptions({
    queryKey: queryKeys.statistics.report(query),
    queryFn: ({ signal }) => api.getStatistics(query, signal),
    enabled,
    staleTime: STATISTICS_STALE_TIME_MS,
  });
}

export function useStatisticsQuery(query: StatisticsQuery, enabled = true) {
  return useQuery(statisticsQueryOptions(query, enabled));
}
