export interface CustomField {
  name: string;
  value: string;
}

export type UserLevel = "user" | "admin" | "owner";

export interface SessionUser {
  username: string;
  name: string;
  email: string;
  street_address: string;
  postal_code: string;
  phone_number: string;
  lts_member?: boolean;
  level: UserLevel | (string & {});
  two_factor_enabled?: boolean;
}

export interface User extends SessionUser {
  created_at: string;
  disabled: boolean;
  pending_activation?: boolean;
  two_factor_enabled_at?: string | null;
  custom: CustomField[];
}

export interface LoginTwoFactorChallenge {
  two_factor_required: true;
  challenge_token: string;
}

export type LoginResult = User | LoginTwoFactorChallenge;

export interface TwoFactorStatus {
  enabled: boolean;
  enabled_at: string | null;
  recovery_codes_remaining: number;
}

export interface TwoFactorSetupBeginResponse {
  setup_token: string;
  secret: string;
  otpauth_uri: string;
}

export interface TwoFactorRecoveryCodesResponse {
  recovery_codes: string[];
}

export type TokenPurpose = "activation" | "password_reset";

export interface Court {
  _id: string;
  name: string;
  booking_text: string;
  max_booking_length: number;
  max_bookings: number;
  cancellation_period: number;
  week_days_open: number;
  week_days_close: number;
  saturday_open: number;
  saturday_close: number;
  sunday_open: number;
  sunday_close: number;
  group: string;
  targets: string[];
  hour_precision: boolean;
}

export interface CourtClosure {
  _id: string;
  court_ids: string[];
  start_date: string;
  end_date: string | null;
  created_at: string;
  updated_at: string;
}

export interface CourtClosuresQuery {
  date_begin?: string;
  date_end?: string;
}

export interface CourtClosureConflictsPayload {
  court_ids: string[];
  start_date: string;
  end_date?: string | null;
}

export interface SaveCourtClosurePayload {
  _id?: string;
  court_ids: string[];
  start_date: string;
  end_date?: string | null;
  cancel_booking_ids?: string[];
}

export type PaymentType = "not_paid" | "cash" | "bank_transfer" | "mobilepay" | "game_pass";

export interface Booking {
  _id: string;
  username?: string;
  title: string;
  court_id: string;
  begin: string;
  end: string;
  created_at?: string;
  paid_at?: string | null;
  expires_at?: string | null;
  payment_type?: string;
  weekday?: number;
  parent?: string | null;
  extra_info?: string;
  user_deleted?: boolean;
}

export interface UserDetailDependency {
  name: string;
  value: string;
}

export interface CustomUserDetail {
  name: string;
  type: 0 | 1;
  options: string[];
  dependency?: UserDetailDependency | null;
  unique: boolean;
  restricted: boolean;
}

export type PrivacyPolicyMap = Record<string, string>;

export interface SystemCustomization {
  system_name: string;
  primary_color: string;
  secondary_color: string;
  logo_version: string;
}

export interface Settings extends SystemCustomization {
  _id?: string;
  open_registration: boolean;
  public_calendar: boolean;
  user_details: CustomUserDetail[];
  groups: string[];
  help_text: string;
  privacy_policy: PrivacyPolicyMap;
}

export type SmtpTlsMode = "starttls" | "tls" | "none" | "";

export interface SmtpSettings {
  host: string;
  port: string;
  username: string;
  has_password: boolean;
  from: string;
  tls_mode: SmtpTlsMode;
  encryption_key_configured: boolean;
}

export interface UpdateSmtpSettingsPayload {
  host: string;
  port?: string;
  username?: string;
  password?: string;
  clear_password?: boolean;
  from?: string;
  tls_mode?: SmtpTlsMode;
}

export interface TestSmtpSettingsPayload {
  to?: string;
  language?: string;
}

export interface TestSmtpSettingsResponse {
  sent_to: string;
}

export interface BookingsQuery {
  date_begin: string;
  date_end: string;
  recurring?: boolean;
  booking_type?: "one-off" | "weekly";
  court_id?: string;
  username?: string;
  paid?: boolean;
  my_bookings?: boolean;
  exclude_children?: boolean;
  sort_desc?: boolean;
}

export interface BookingsPageQuery extends Omit<BookingsQuery, "date_begin" | "date_end"> {
  date_begin?: string;
  date_end?: string;
  limit?: number;
  after?: string;
  before?: string;
}

export type UserSortField = "username" | "name" | "created_at";

export interface UsersPageQuery {
  limit?: number;
  include_disabled?: boolean;
  search?: string;
  sort_by?: UserSortField;
  sort_desc?: boolean;
  after?: string;
  before?: string;
}

export interface PaginationLinks {
  next?: string;
  prev?: string;
}

export interface CursorPage<T> {
  items: T[];
  limit: number;
  has_next: boolean;
  has_prev: boolean;
  next_cursor?: string;
  prev_cursor?: string;
  links: PaginationLinks;
}

export interface BookingsPageResponse {
  bookings: Booking[];
  limit: number;
  has_next: boolean;
  has_prev: boolean;
  next_cursor?: string;
  prev_cursor?: string;
  links: PaginationLinks;
}

export interface UsersPageResponse {
  users: User[];
  limit: number;
  has_next: boolean;
  has_prev: boolean;
  next_cursor?: string;
  prev_cursor?: string;
  links: PaginationLinks;
}

export type AuditCategory = "user" | "court" | "court_category" | "booking" | "org";

export type AuditAction = "login" | "logout" | "create" | "update" | "delete" | "move";

export type AuditStatus = "allowed" | "denied";

export interface AuditLogEntry {
  _id: string;
  timestamp: string;
  user_agent: string;
  ip_address: string;
  user_id: string;
  category: AuditCategory;
  action: AuditAction;
  asset_id: string;
  status: AuditStatus;
  message: string;
}

export interface AuditLogsPageQuery {
  date_begin?: string;
  date_end?: string;
  user_id?: string;
  category?: AuditCategory;
  action?: AuditAction;
  status?: AuditStatus;
  sort_desc?: boolean;
  limit?: number;
  after?: string;
  before?: string;
}

export interface AuditLogsPageResponse {
  logs: AuditLogEntry[];
  limit: number;
  has_next: boolean;
  has_prev: boolean;
  next_cursor?: string;
  prev_cursor?: string;
  links: PaginationLinks;
}

export interface SaveCourtPayload {
  _id: string;
  name: string;
  booking_text: string;
  max_booking_length: number;
  max_bookings: number;
  cancellation_period: number;
  week_days_open: number;
  week_days_close: number;
  saturday_open: number;
  saturday_close: number;
  sunday_open: number;
  sunday_close: number;
  group: string;
  targets: string[];
  hour_precision: boolean;
}

export interface BookCourtPayload {
  court_id: string;
  date: string;
  time_begin: number;
  time_end: number;
  recurring: boolean;
  extra_info: string;
  title?: string;
}

export interface UpdateUserPayload {
  username?: string;
  name: string;
  email: string;
  street_address: string;
  postal_code: string;
  phone_number: string;
  custom?: CustomField[];
}

export interface StatisticsQuery {
  date_begin: string;
  date_end: string;
  court_ids?: string[];
}

export interface StatisticsSummary {
  total_days: number;
  open_days: number;
  total_bookings: number;
  user_bookings: number;
  org_bookings: number;
  total_hours: number;
  user_hours: number;
  org_hours: number;
  available_hours: number;
  hours_per_day: number;
  utilization_rate: number;
}

export interface HourlyUtilization {
  hour: number;
  available_hours: number;
  user_hours: number;
  org_hours: number;
  total_hours: number;
  user_utilization_rate: number;
  org_utilization_rate: number;
  utilization_rate: number;
}

export interface WeekdayStatistics {
  weekday: number;
  day_count: number;
  open_day_count: number;
  total_hours: number;
  user_hours: number;
  org_hours: number;
  hours_per_day: number;
  hours: HourlyUtilization[];
}

export interface StatisticsResponse {
  date_begin: string;
  date_end: string;
  min_hour: number;
  max_hour: number;
  summary: StatisticsSummary;
  weekdays: WeekdayStatistics[];
}
