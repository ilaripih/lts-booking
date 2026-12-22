import type {
  AuditLogsPageQuery,
  BookingsPageQuery,
  BookingsQuery,
  CourtClosureConflictsPayload,
  CourtClosuresQuery,
  StatisticsQuery,
  TokenPurpose,
  UsersPageQuery,
} from "../types/api";

export type CursorPageNavTarget =
  | { kind: "first"; pageSize: number }
  | { kind: "link"; url: string };

export type CursorPageKeyParams<TQuery> =
  | TQuery
  | {
      queryKey: string;
      sortKey: string;
      nav: CursorPageNavTarget;
    };

function normalizeCourtIds(courtIds?: readonly string[]): string[] | undefined {
  if (!courtIds) {
    return undefined;
  }
  return [...courtIds].toSorted();
}

export const queryKeys = {
  session: ["session"] as const,
  settings: ["settings"] as const,
  smtpSettings: ["smtpSettings"] as const,
  courts: ["courts"] as const,
  court: {
    all: ["court"] as const,
    detail: (id: string) => ["court", id] as const,
  },
  bookings: {
    all: ["bookings"] as const,
    list: (query: BookingsQuery) => ["bookings", query] as const,
  },
  bookingsPage: {
    all: ["bookingsPage"] as const,
    page: (params: CursorPageKeyParams<BookingsPageQuery>) => ["bookingsPage", params] as const,
  },
  booking: {
    all: ["booking"] as const,
    detail: (id: string) => ["booking", id] as const,
  },
  courtClosures: {
    all: ["courtClosures"] as const,
    list: (query?: CourtClosuresQuery) =>
      query ? (["courtClosures", query] as const) : (["courtClosures", "all"] as const),
  },
  courtClosureConflicts: {
    all: ["courtClosureConflicts"] as const,
    check: (payload: CourtClosureConflictsPayload) =>
      [
        "courtClosureConflicts",
        {
          ...payload,
          court_ids: [...payload.court_ids].toSorted(),
        },
      ] as const,
  },
  statistics: {
    all: ["statistics"] as const,
    report: (query: StatisticsQuery) =>
      [
        "statistics",
        {
          date_begin: query.date_begin,
          date_end: query.date_end,
          ...(query.court_ids ? { court_ids: normalizeCourtIds(query.court_ids) } : {}),
        },
      ] as const,
  },
  usersPage: {
    all: ["usersPage"] as const,
    page: (params: CursorPageKeyParams<UsersPageQuery>) => ["usersPage", params] as const,
  },
  user: {
    all: ["user"] as const,
    detail: (username: string) => ["user", username] as const,
  },
  userDetails: {
    all: ["userDetails"] as const,
    detail: (username?: string) =>
      username ? (["userDetails", username] as const) : (["userDetails", "self"] as const),
  },
  twoFactorStatus: ["twoFactorStatus"] as const,
  auditLogsPage: {
    all: ["auditLogsPage"] as const,
    page: (params: CursorPageKeyParams<AuditLogsPageQuery>) => ["auditLogsPage", params] as const,
  },
  verifyToken: {
    all: ["verifyToken"] as const,
    check: (token: string, purpose: TokenPurpose) => ["verifyToken", purpose, token] as const,
  },
} as const;
