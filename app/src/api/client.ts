import type {
  BookCourtPayload,
  Booking,
  BookingsQuery,
  Court,
  CustomUserDetail,
  SaveCourtPayload,
  SessionUser,
  Settings,
  StatisticsQuery,
  StatisticsResponse,
  UpdateUserPayload,
  User,
} from "../types/api";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string) {
    super(code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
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

async function apiPostRaw(path: string, body?: object): Promise<string> {
  const response = await fetch(path, {
    method: "POST",
    // Go backend checks exact equality against "application/json".
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body ?? {}),
  });

  const text = await response.text();
  if (!response.ok) {
    throw new ApiError(response.status, text.trim() || `HTTP ${response.status}`);
  }
  return text;
}

async function apiPostVoid(path: string, body?: object): Promise<void> {
  await apiPostRaw(path, body);
}

async function apiPost<T>(path: string, body?: object): Promise<T> {
  const text = await apiPostRaw(path, body);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- Single JSON boundary for typed API responses.
  return JSON.parse(text) as T;
}

interface RawUser extends Omit<User, "custom"> {
  custom: User["custom"] | null;
}

interface RawCourt extends Omit<Court, "targets"> {
  targets: string[] | null;
}

interface RawSettings extends Omit<
  Settings,
  "user_details" | "groups" | "system_name" | "primary_color" | "secondary_color" | "logo_version"
> {
  user_details: CustomUserDetail[] | null;
  groups: string[] | null;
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

function normalizeSettings(raw: RawSettings): Settings {
  return {
    ...raw,
    user_details: (raw.user_details ?? []).map((detail) => ({
      ...detail,
      options: detail.options ?? [],
    })),
    groups: raw.groups ?? [],
    help_text: raw.help_text ?? "",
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

export const api = {
  async getSession(): Promise<SessionUser | null> {
    const resp = await apiPost<Partial<SessionUser>>("/api/session");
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
      };
    }
    return null;
  },

  async login(username: string, password: string): Promise<User> {
    const raw = await apiPost<RawUser>("/api/login", { username, password });
    return normalizeUser(raw);
  },

  async signup(username: string, password: string): Promise<User> {
    const raw = await apiPost<RawUser>("/api/signup", { username, password });
    return normalizeUser(raw);
  },

  async logout(): Promise<void> {
    await apiPostVoid("/api/logout");
  },

  async getSettings(): Promise<Settings> {
    const raw = await apiPost<RawSettings>("/api/settings");
    return normalizeSettings(raw);
  },

  async updateSettings(payload: {
    open_registration?: boolean;
    user_details?: CustomUserDetail[];
    groups?: string[];
    help_text?: string;
    system_name?: string;
    primary_color?: string;
    secondary_color?: string;
  }): Promise<void> {
    await apiPostVoid("/api/update_settings", payload);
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
      throw new ApiError(response.status, text.trim() || `HTTP ${response.status}`);
    }
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- Single JSON boundary for typed API responses.
    return JSON.parse(text) as { logo_version: string };
  },

  async deleteLogo(): Promise<void> {
    await apiPostVoid("/api/delete_logo");
  },

  async getCourts(): Promise<Court[]> {
    const raw = await apiPost<RawCourt[] | null>("/api/courts");
    return (raw ?? []).map(normalizeCourt);
  },

  async getCourt(id: string): Promise<Court> {
    const raw = await apiPost<RawCourt>("/api/court", { _id: id });
    return normalizeCourt(raw);
  },

  async saveCourt(payload: SaveCourtPayload): Promise<{ _id: string }> {
    return apiPost<{ _id: string }>("/api/save_court", payload);
  },

  async deleteCourt(id: string): Promise<void> {
    await apiPostVoid("/api/delete_court", { _id: id });
  },

  async getBookings(query: BookingsQuery): Promise<Booking[]> {
    const raw = await apiPost<Booking[] | null>("/api/bookings", query);
    return raw ?? [];
  },

  async getBooking(id: string): Promise<Booking> {
    return apiPost<Booking>("/api/booking", { _id: id });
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

  async getStatistics(query: StatisticsQuery): Promise<StatisticsResponse> {
    return apiPost<StatisticsResponse>("/api/statistics", query);
  },

  async getUsers(): Promise<User[]> {
    const raw = await apiPost<RawUser[] | null>("/api/users");
    return (raw ?? []).map(normalizeUser);
  },

  async getUser(username: string): Promise<User> {
    const raw = await apiPost<RawUser>("/api/user", { username });
    return normalizeUser(raw);
  },

  async getUserDetails(username?: string): Promise<User> {
    const raw = await apiPost<RawUser>("/api/user_details", username ? { username } : {});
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

  async deleteUser(username: string): Promise<void> {
    await apiPostVoid("/api/delete_user", { username });
  },
};
