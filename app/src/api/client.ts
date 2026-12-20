import type {
  AuditLogEntry,
  AuditLogsPageQuery,
  AuditLogsPageResponse,
  BookCourtPayload,
  Booking,
  BookingsPageQuery,
  BookingsPageResponse,
  BookingsQuery,
  Court,
  CourtClosure,
  CourtClosureConflictsPayload,
  CourtClosuresQuery,
  CustomUserDetail,
  LoginResult,
  LoginTwoFactorChallenge,
  PaginationLinks,
  SaveCourtClosurePayload,
  SaveCourtPayload,
  SessionUser,
  Settings,
  SmtpSettings,
  StatisticsQuery,
  StatisticsResponse,
  TestSmtpSettingsPayload,
  TestSmtpSettingsResponse,
  TokenPurpose,
  TwoFactorRecoveryCodesResponse,
  TwoFactorSetupBeginResponse,
  TwoFactorStatus,
  UpdateSmtpSettingsPayload,
  UpdateUserPayload,
  User,
  UsersPageQuery,
  UsersPageResponse,
} from "../types/api";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfter?: number;
  readonly fields?: string[];

  constructor(status: number, code: string, retryAfter?: number, fields?: string[]) {
    super(code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
    this.fields = fields;
  }
}

function parseRetryAfterSeconds(header: string | null): number | undefined {
  if (!header) {
    return undefined;
  }
  const parsed = Number.parseInt(header.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

function extractErrorCode(response: Response, text: string): string {
  const trimmed = text.trim();
  if (response.status === 429 && (!trimmed || trimmed.startsWith("<"))) {
    return "rate_limited";
  }
  if (response.status === 413 && (!trimmed || trimmed.startsWith("<"))) {
    return "request_too_large";
  }
  return trimmed || `HTTP ${response.status}`;
}

function parseErrorBody(response: Response, text: string): { code: string; fields?: string[] } {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (typeof parsed === "object" && parsed !== null) {
        const errorVal = "error" in parsed ? parsed.error : undefined;
        if (typeof errorVal === "string" && errorVal.length > 0) {
          const fieldsVal = "fields" in parsed ? parsed.fields : undefined;
          const fields = Array.isArray(fieldsVal)
            ? fieldsVal.filter(
                (item): item is string => typeof item === "string" && item.length > 0,
              )
            : [];
          return {
            code: errorVal,
            ...(fields.length > 0 ? { fields } : {}),
          };
        }
      }
    } catch {
      // Fall through to plain-text error code extraction.
    }
  }
  return { code: extractErrorCode(response, text) };
}

function createApiError(response: Response, text: string): ApiError {
  const { code, fields } = parseErrorBody(response, text);
  return new ApiError(
    response.status,
    code,
    parseRetryAfterSeconds(response.headers.get("Retry-After")),
    fields,
  );
}

export function getErrorCode(err: unknown): string {
  if (err instanceof ApiError) {
    return err.code;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return "database_error";
}

export function getErrorFields(err: unknown): string[] {
  if (err instanceof ApiError && err.fields) {
    return err.fields;
  }
  return [];
}

async function apiPostRaw(path: string, body?: object, signal?: AbortSignal): Promise<string> {
  const response = await fetch(path, {
    method: "POST",
    // Go backend checks exact equality against "application/json".
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body ?? {}),
    ...(signal ? { signal } : {}),
  });

  const text = await response.text();
  if (!response.ok) {
    throw createApiError(response, text);
  }
  return text;
}

async function apiPostVoid(path: string, body?: object, signal?: AbortSignal): Promise<void> {
  await apiPostRaw(path, body, signal);
}

async function apiPost<T>(path: string, body?: object, signal?: AbortSignal): Promise<T> {
  const text = await apiPostRaw(path, body, signal);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- Single JSON boundary for typed API responses.
  return JSON.parse(text) as T;
}

async function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    ...(signal ? { signal } : {}),
  });

  const text = await response.text();
  if (!response.ok) {
    throw createApiError(response, text);
  }
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- Single JSON boundary for typed API responses.
  return JSON.parse(text) as T;
}

interface RawUser extends Omit<User, "custom"> {
  custom: User["custom"] | null;
}

interface RawCourt extends Omit<Court, "targets"> {
  targets: string[] | null;
}

interface RawCourtClosure extends Omit<CourtClosure, "court_ids" | "end_date"> {
  court_ids: string[] | null;
  end_date?: string | null;
}

interface RawBookingsPageResponse extends Omit<BookingsPageResponse, "bookings" | "links"> {
  bookings: Booking[] | null;
  links?: PaginationLinks | null;
}

interface RawUsersPageResponse extends Omit<UsersPageResponse, "users" | "links"> {
  users: RawUser[] | null;
  links?: PaginationLinks | null;
}

interface RawAuditLogsPageResponse extends Omit<AuditLogsPageResponse, "logs" | "links"> {
  logs: AuditLogEntry[] | null;
  links?: PaginationLinks | null;
}

interface RawSettings extends Omit<
  Settings,
  | "public_calendar"
  | "user_details"
  | "groups"
  | "privacy_policy"
  | "system_name"
  | "primary_color"
  | "secondary_color"
  | "logo_version"
> {
  public_calendar?: boolean;
  user_details: CustomUserDetail[] | null;
  groups: string[] | null;
  privacy_policy?: Record<string, string> | null;
  system_name?: string;
  primary_color?: string;
  secondary_color?: string;
  logo_version?: string;
}

function normalizeUser(raw: RawUser): User {
  return {
    ...raw,
    custom: raw.custom ?? [],
  };
}

function normalizeCourt(raw: RawCourt): Court {
  return {
    ...raw,
    targets: raw.targets ?? [],
  };
}

function normalizeCourtClosure(raw: RawCourtClosure): CourtClosure {
  return {
    ...raw,
    court_ids: raw.court_ids ?? [],
    end_date: raw.end_date ?? null,
  };
}

function normalizeBookingsPage(raw: RawBookingsPageResponse): BookingsPageResponse {
  return {
    ...raw,
    bookings: raw.bookings ?? [],
    links: raw.links ?? {},
  };
}

function normalizeUsersPage(raw: RawUsersPageResponse): UsersPageResponse {
  return {
    ...raw,
    users: (raw.users ?? []).map(normalizeUser),
    links: raw.links ?? {},
  };
}

function normalizeAuditLogsPage(raw: RawAuditLogsPageResponse): AuditLogsPageResponse {
  return {
    ...raw,
    logs: raw.logs ?? [],
    links: raw.links ?? {},
  };
}

function buildAuditLogsParams(query: AuditLogsPageQuery): URLSearchParams {
  const params = new URLSearchParams();
  if (query.date_begin) {
    params.set("date_begin", query.date_begin);
  }
  if (query.date_end) {
    params.set("date_end", query.date_end);
  }
  if (query.user_id) {
    params.set("user_id", query.user_id);
  }
  if (query.category) {
    params.set("category", query.category);
  }
  if (query.action) {
    params.set("action", query.action);
  }
  if (query.status) {
    params.set("status", query.status);
  }
  if (query.sort_desc !== undefined) {
    params.set("sort_desc", String(query.sort_desc));
  }
  if (query.limit !== undefined) {
    params.set("limit", String(query.limit));
  }
  if (query.after !== undefined) {
    params.set("after", query.after);
  }
  if (query.before !== undefined) {
    params.set("before", query.before);
  }
  return params;
}

export function getAuditLogsCsvUrl(
  query: Omit<AuditLogsPageQuery, "limit" | "after" | "before"> = {},
): string {
  const qs = buildAuditLogsParams(query).toString();
  return qs ? `/api/audit_logs_csv?${qs}` : "/api/audit_logs_csv";
}

function normalizeSettings(raw: RawSettings): Settings {
  const privacyPolicy: Record<string, string> = {};
  if (raw.privacy_policy) {
    for (const [lang, value] of Object.entries(raw.privacy_policy)) {
      if (typeof value === "string") {
        privacyPolicy[lang] = value;
      }
    }
  }
  return {
    ...raw,
    public_calendar: raw.public_calendar ?? false,
    user_details: (raw.user_details ?? []).map((detail) => ({
      ...detail,
      options: detail.options ?? [],
    })),
    groups: raw.groups ?? [],
    help_text: raw.help_text ?? "",
    privacy_policy: privacyPolicy,
    system_name: raw.system_name ?? "",
    primary_color: raw.primary_color ?? "",
    secondary_color: raw.secondary_color ?? "",
    logo_version: raw.logo_version ?? "",
  };
}

export function getLogoUrl(logoVersion: string): string | null {
  if (!logoVersion) {
    return null;
  }
  return `/api/logo?v=${encodeURIComponent(logoVersion)}`;
}

export function isTwoFactorChallenge(result: LoginResult): result is LoginTwoFactorChallenge {
  return (
    "two_factor_required" in result &&
    result.two_factor_required &&
    typeof result.challenge_token === "string"
  );
}

export const api = {
  async getSession(signal?: AbortSignal): Promise<SessionUser | null> {
    const resp = await apiPost<Partial<SessionUser>>("/api/session", undefined, signal);
    if (resp && typeof resp.username === "string" && resp.username.length > 0) {
      return {
        username: resp.username,
        name: resp.name ?? "",
        email: resp.email ?? "",
        street_address: resp.street_address ?? "",
        postal_code: resp.postal_code ?? "",
        phone_number: resp.phone_number ?? "",
        lts_member: resp.lts_member,
        level: resp.level ?? "user",
        two_factor_enabled: resp.two_factor_enabled ?? false,
      };
    }
    return null;
  },

  async login(username: string, password: string): Promise<LoginResult> {
    const raw = await apiPost<RawUser | LoginTwoFactorChallenge>("/api/login", {
      username,
      password,
    });
    if ("two_factor_required" in raw) {
      return raw;
    }
    return normalizeUser(raw);
  },

  async loginTwoFactor(
    challengeToken: string,
    code: string,
    useRecoveryCode = false,
  ): Promise<User> {
    const raw = await apiPost<RawUser>("/api/login/2fa", {
      challenge_token: challengeToken,
      code,
      ...(useRecoveryCode ? { use_recovery_code: true } : {}),
    });
    return normalizeUser(raw);
  },

  async getTwoFactorStatus(signal?: AbortSignal): Promise<TwoFactorStatus> {
    return apiPost<TwoFactorStatus>("/api/2fa/status", undefined, signal);
  },

  async beginTwoFactorSetup(currentPassword: string): Promise<TwoFactorSetupBeginResponse> {
    return apiPost<TwoFactorSetupBeginResponse>("/api/2fa/setup/begin", {
      current_password: currentPassword,
    });
  },

  async confirmTwoFactorSetup(
    setupToken: string,
    code: string,
  ): Promise<TwoFactorRecoveryCodesResponse> {
    return apiPost<TwoFactorRecoveryCodesResponse>("/api/2fa/setup/confirm", {
      setup_token: setupToken,
      code,
    });
  },

  async disableTwoFactor(currentPassword: string): Promise<void> {
    await apiPostVoid("/api/2fa/disable", { current_password: currentPassword });
  },

  async regenerateRecoveryCodes(currentPassword: string): Promise<TwoFactorRecoveryCodesResponse> {
    return apiPost<TwoFactorRecoveryCodesResponse>("/api/2fa/recovery_codes/regenerate", {
      current_password: currentPassword,
    });
  },

  async adminResetTwoFactor(
    username: string,
    currentPassword: string,
    language?: string,
  ): Promise<void> {
    await apiPostVoid("/api/2fa/admin_reset", {
      username,
      current_password: currentPassword,
      ...(language ? { language } : {}),
    });
  },

  async signup(username: string, email: string, language?: string): Promise<User> {
    const raw = await apiPost<RawUser>("/api/signup", {
      username,
      email,
      ...(language ? { language } : {}),
    });
    return normalizeUser(raw);
  },

  async verifyToken(
    token: string,
    purpose: TokenPurpose,
    signal?: AbortSignal,
  ): Promise<{ username: string }> {
    return apiPost<{ username: string }>("/api/verify_token", { token, purpose }, signal);
  },

  async activateAccount(token: string, password: string): Promise<User> {
    const raw = await apiPost<RawUser>("/api/activate", { token, password });
    return normalizeUser(raw);
  },

  async forgotPassword(email: string, language?: string): Promise<void> {
    await apiPostVoid("/api/forgot_password", {
      email,
      ...(language ? { language } : {}),
    });
  },

  async resetPassword(token: string, password: string): Promise<void> {
    await apiPostVoid("/api/reset_password", { token, password });
  },

  async resendActivation(username: string, language?: string): Promise<void> {
    await apiPostVoid("/api/resend_activation", {
      username,
      ...(language ? { language } : {}),
    });
  },

  async logout(): Promise<void> {
    await apiPostVoid("/api/logout");
  },

  async getSettings(signal?: AbortSignal): Promise<Settings> {
    const raw = await apiPost<RawSettings>("/api/settings", undefined, signal);
    return normalizeSettings(raw);
  },

  async updateSettings(payload: {
    open_registration?: boolean;
    public_calendar?: boolean;
    user_details?: CustomUserDetail[];
    groups?: string[];
    help_text?: string;
    privacy_policy?: Record<string, string>;
    system_name?: string;
    primary_color?: string;
    secondary_color?: string;
  }): Promise<void> {
    await apiPostVoid("/api/update_settings", payload);
  },

  async getSmtpSettings(signal?: AbortSignal): Promise<SmtpSettings> {
    return apiGet<SmtpSettings>("/api/smtp_settings", signal);
  },

  async updateSmtpSettings(payload: UpdateSmtpSettingsPayload): Promise<SmtpSettings> {
    return apiPost<SmtpSettings>("/api/update_smtp_settings", payload);
  },

  async testSmtpSettings(payload?: TestSmtpSettingsPayload): Promise<TestSmtpSettingsResponse> {
    return apiPost<TestSmtpSettingsResponse>("/api/test_smtp_settings", payload ?? {});
  },

  async uploadLogo(file: File): Promise<{ logo_version: string }> {
    const formData = new FormData();
    formData.append("logo", file);

    const response = await fetch("/api/upload_logo", {
      method: "POST",
      credentials: "same-origin",
      body: formData,
    });

    const text = await response.text();
    if (!response.ok) {
      throw createApiError(response, text);
    }
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- Single JSON boundary for typed API responses.
    return JSON.parse(text) as { logo_version: string };
  },

  async deleteLogo(): Promise<void> {
    await apiPostVoid("/api/delete_logo");
  },

  async getCourts(signal?: AbortSignal): Promise<Court[]> {
    const raw = await apiPost<RawCourt[] | null>("/api/courts", undefined, signal);
    return (raw ?? []).map(normalizeCourt);
  },

  async getCourt(id: string, signal?: AbortSignal): Promise<Court> {
    const raw = await apiPost<RawCourt>("/api/court", { _id: id }, signal);
    return normalizeCourt(raw);
  },

  async saveCourt(payload: SaveCourtPayload): Promise<{ _id: string }> {
    return apiPost<{ _id: string }>("/api/save_court", payload);
  },

  async deleteCourt(id: string): Promise<void> {
    await apiPostVoid("/api/delete_court", { _id: id });
  },

  async getCourtClosures(
    query?: CourtClosuresQuery,
    signal?: AbortSignal,
  ): Promise<CourtClosure[]> {
    const raw = await apiPost<RawCourtClosure[] | null>("/api/court_closures", query ?? {}, signal);
    return (raw ?? []).map(normalizeCourtClosure);
  },

  async getCourtClosureConflicts(
    payload: CourtClosureConflictsPayload,
    signal?: AbortSignal,
  ): Promise<Booking[]> {
    const raw = await apiPost<Booking[] | null>("/api/court_closure_conflicts", payload, signal);
    return raw ?? [];
  },

  async saveCourtClosure(payload: SaveCourtClosurePayload): Promise<CourtClosure> {
    const raw = await apiPost<RawCourtClosure>("/api/save_court_closure", payload);
    return normalizeCourtClosure(raw);
  },

  async deleteCourtClosure(id: string): Promise<void> {
    await apiPostVoid("/api/delete_court_closure", { _id: id });
  },

  async getBookings(query: BookingsQuery, signal?: AbortSignal): Promise<Booking[]> {
    const raw = await apiPost<Booking[] | null>("/api/bookings", query, signal);
    return raw ?? [];
  },

  async getBookingsPage(
    query: BookingsPageQuery,
    signal?: AbortSignal,
  ): Promise<BookingsPageResponse> {
    const params = new URLSearchParams();
    if (query.date_begin !== undefined) {
      params.set("date_begin", query.date_begin);
    }
    if (query.date_end !== undefined) {
      params.set("date_end", query.date_end);
    }
    if (query.limit !== undefined) {
      params.set("limit", String(query.limit));
    }
    if (query.recurring !== undefined) {
      params.set("recurring", String(query.recurring));
    }
    if (query.booking_type !== undefined) {
      params.set("booking_type", query.booking_type);
    }
    if (query.court_id !== undefined) {
      params.set("court_id", query.court_id);
    }
    if (query.username !== undefined) {
      params.set("username", query.username);
    }
    if (query.paid !== undefined) {
      params.set("paid", String(query.paid));
    }
    if (query.my_bookings !== undefined) {
      params.set("my_bookings", String(query.my_bookings));
    }
    if (query.exclude_children !== undefined) {
      params.set("exclude_children", String(query.exclude_children));
    }
    if (query.sort_desc !== undefined) {
      params.set("sort_desc", String(query.sort_desc));
    }
    if (query.after !== undefined) {
      params.set("after", query.after);
    }
    if (query.before !== undefined) {
      params.set("before", query.before);
    }
    const qs = params.toString();
    const raw = await apiGet<RawBookingsPageResponse>(
      qs ? `/api/bookings?${qs}` : "/api/bookings",
      signal,
    );
    return normalizeBookingsPage(raw);
  },

  async getBookingsPageLink(link: string, signal?: AbortSignal): Promise<BookingsPageResponse> {
    if (link !== "/api/bookings" && !link.startsWith("/api/bookings?")) {
      throw new ApiError(400, "invalid_cursor");
    }
    const raw = await apiGet<RawBookingsPageResponse>(link, signal);
    return normalizeBookingsPage(raw);
  },

  async getBooking(id: string, signal?: AbortSignal): Promise<Booking> {
    return apiPost<Booking>("/api/booking", { _id: id }, signal);
  },

  async bookCourt(payload: BookCourtPayload): Promise<void> {
    await apiPostVoid("/api/book_court", payload);
  },

  async cancelBooking(id: string, date?: string): Promise<void> {
    const body: { _id: string; date?: string } = { _id: id };
    if (date) {
      body.date = date;
    }
    await apiPostVoid("/api/cancel_booking", body);
  },

  async setBookingPayment(payload: {
    _id: string;
    payment_type: string;
    expires_at?: string;
  }): Promise<void> {
    await apiPostVoid("/api/set_booking_payment", payload);
  },

  async getStatistics(query: StatisticsQuery, signal?: AbortSignal): Promise<StatisticsResponse> {
    return apiPost<StatisticsResponse>("/api/statistics", query, signal);
  },

  async getUsers(signal?: AbortSignal): Promise<User[]> {
    const raw = await apiPost<RawUser[] | null>("/api/users", undefined, signal);
    return (raw ?? []).map(normalizeUser);
  },

  async getUsersPage(query: UsersPageQuery = {}, signal?: AbortSignal): Promise<UsersPageResponse> {
    const params = new URLSearchParams();
    if (query.limit !== undefined) {
      params.set("limit", String(query.limit));
    }
    if (query.include_disabled !== undefined) {
      params.set("include_disabled", String(query.include_disabled));
    }
    if (query.search) {
      params.set("search", query.search);
    }
    if (query.sort_by !== undefined) {
      params.set("sort_by", query.sort_by);
    }
    if (query.sort_desc !== undefined) {
      params.set("sort_desc", String(query.sort_desc));
    }
    if (query.after !== undefined) {
      params.set("after", query.after);
    }
    if (query.before !== undefined) {
      params.set("before", query.before);
    }
    const qs = params.toString();
    const raw = await apiGet<RawUsersPageResponse>(qs ? `/api/users?${qs}` : "/api/users", signal);
    return normalizeUsersPage(raw);
  },

  async getUsersPageLink(link: string, signal?: AbortSignal): Promise<UsersPageResponse> {
    if (link !== "/api/users" && !link.startsWith("/api/users?")) {
      throw new ApiError(400, "invalid_cursor");
    }
    const raw = await apiGet<RawUsersPageResponse>(link, signal);
    return normalizeUsersPage(raw);
  },

  async getUser(username: string, signal?: AbortSignal): Promise<User> {
    const raw = await apiPost<RawUser>("/api/user", { username }, signal);
    return normalizeUser(raw);
  },

  async getUserDetails(username?: string, signal?: AbortSignal): Promise<User> {
    const raw = await apiPost<RawUser>("/api/user_details", username ? { username } : {}, signal);
    return normalizeUser(raw);
  },

  async updateUserData(payload: UpdateUserPayload): Promise<void> {
    await apiPostVoid("/api/update_user_data", payload);
  },

  async updateUserPassword(payload: {
    new_password: string;
    current_password?: string;
    username?: string;
  }): Promise<void> {
    await apiPostVoid("/api/update_user_password", payload);
  },

  async updateUserDisabled(username: string, disabled: boolean): Promise<void> {
    await apiPostVoid("/api/update_user_disabled", { username, disabled });
  },

  async updateUserLevel(username: string, level: "user" | "admin"): Promise<void> {
    await apiPostVoid("/api/update_user_level", { username, level });
  },

  async deleteUser(username: string): Promise<void> {
    await apiPostVoid("/api/delete_user", { username });
  },

  async closeAccount(currentPassword: string): Promise<void> {
    await apiPostVoid("/api/close_account", { current_password: currentPassword });
  },

  async getAuditLogsPage(
    query: AuditLogsPageQuery = {},
    signal?: AbortSignal,
  ): Promise<AuditLogsPageResponse> {
    const qs = buildAuditLogsParams(query).toString();
    const raw = await apiGet<RawAuditLogsPageResponse>(
      qs ? `/api/audit_logs?${qs}` : "/api/audit_logs",
      signal,
    );
    return normalizeAuditLogsPage(raw);
  },

  async getAuditLogsPageLink(link: string, signal?: AbortSignal): Promise<AuditLogsPageResponse> {
    if (link !== "/api/audit_logs" && !link.startsWith("/api/audit_logs?")) {
      throw new ApiError(400, "invalid_cursor");
    }
    const raw = await apiGet<RawAuditLogsPageResponse>(link, signal);
    return normalizeAuditLogsPage(raw);
  },
};
