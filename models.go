package main

import (
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

type CustomField struct {
	Name  string `json:"name" bson:"name"`
	Value string `json:"value" bson:"value"`
}

type User struct {
	Username           string        `json:"username" bson:"username"`
	Name               string        `json:"name" bson:"name"`
	Email              string        `json:"email" bson:"email"`
	StreetAddress      string        `json:"street_address" bson:"street_address"`
	PostalCode         string        `json:"postal_code" bson:"postal_code"`
	PhoneNumber        string        `json:"phone_number" bson:"phone_number"`
	LtsMember          bool          `json:"lts_member" bson:"lts_member"`
	Level              string        `json:"level" bson:"level"`
	Password           string        `json:"-" bson:"password"`
	CreatedAt          time.Time     `json:"created_at" bson:"created_at"`
	Disabled           bool          `json:"disabled" bson:"disabled"`
	PendingActivation  bool          `json:"pending_activation,omitempty" bson:"pending_activation,omitempty"`
	TwoFactorEnabled   bool          `json:"two_factor_enabled" bson:"two_factor_enabled,omitempty"`
	TwoFactorEnabledAt *time.Time    `json:"two_factor_enabled_at,omitempty" bson:"two_factor_enabled_at,omitempty"`
	TOTPSecret         string        `json:"-" bson:"totp_secret,omitempty"`
	TOTPLastUsedStep   int64         `json:"-" bson:"totp_last_used_step,omitempty"`
	RecoveryCodeHashes []string      `json:"-" bson:"recovery_code_hashes,omitempty"`
	Custom             []CustomField `json:"custom" bson:"custom"`
}

type tokenPurpose string

const (
	tokenPurposeActivation     tokenPurpose = "activation"
	tokenPurposePasswordReset  tokenPurpose = "password_reset"
	tokenPurposeTwoFactorSetup tokenPurpose = "two_factor_setup"
	tokenPurposeTwoFactorLogin tokenPurpose = "two_factor_login"
)

type AuthToken struct {
	ID             bson.ObjectID `bson:"_id,omitempty"`
	TokenHash      string        `bson:"token_hash"`
	Username       string        `bson:"username"`
	Purpose        tokenPurpose  `bson:"purpose"`
	TOTPSecret     string        `bson:"totp_secret,omitempty"`
	FailedAttempts int           `bson:"failed_attempts,omitempty"`
	CreatedAt      time.Time     `bson:"created_at"`
	ExpiresAt      time.Time     `bson:"expires_at"`
	UsedAt         *time.Time    `bson:"used_at,omitempty"`
}

type Session struct {
	ID        bson.ObjectID `bson:"_id,omitempty"`
	TokenHash string        `bson:"token_hash"`
	Username  string        `bson:"username"`
	CreatedAt time.Time     `bson:"created_at"`
	ExpiresAt time.Time     `bson:"expires_at"`
}

// SessionInfo holds the validated server-side session and live user document for a request.
type SessionInfo struct {
	TokenHash string
	User      *User
}

// SessionResponse is the JSON payload returned by POST /api/session for authenticated requests.
type SessionResponse struct {
	Username         string `json:"username"`
	Name             string `json:"name"`
	Email            string `json:"email"`
	StreetAddress    string `json:"street_address"`
	PostalCode       string `json:"postal_code"`
	PhoneNumber      string `json:"phone_number"`
	LtsMember        bool   `json:"lts_member"`
	Level            string `json:"level"`
	TwoFactorEnabled bool   `json:"two_factor_enabled"`
}

type Court struct {
	ID                 bson.ObjectID   `json:"_id" bson:"_id"`
	Name               string          `json:"name" bson:"name"`
	BookingText        string          `json:"booking_text" bson:"booking_text"`
	MaxBookingLength   int             `json:"max_booking_length" bson:"max_booking_length"`
	MaxBookings        int             `json:"max_bookings" bson:"max_bookings"`
	CancellationPeriod int             `json:"cancellation_period" bson:"cancellation_period"`
	WeekDaysOpen       int             `json:"week_days_open" bson:"week_days_open"`
	WeekDaysClose      int             `json:"week_days_close" bson:"week_days_close"`
	SaturdayOpen       int             `json:"saturday_open" bson:"saturday_open"`
	SaturdayClose      int             `json:"saturday_close" bson:"saturday_close"`
	SundayOpen         int             `json:"sunday_open" bson:"sunday_open"`
	SundayClose        int             `json:"sunday_close" bson:"sunday_close"`
	CreatedAt          time.Time       `json:"-" bson:"created_at"`
	Group              string          `json:"group" bson:"group"`
	Targets            []bson.ObjectID `json:"targets" bson:"targets"`
	HourPrecision      bool            `json:"hour_precision" bson:"hour_precision"`
}

type CourtClosure struct {
	ID        bson.ObjectID   `json:"_id" bson:"_id"`
	CourtIDs  []bson.ObjectID `json:"court_ids" bson:"court_ids"`
	StartDate string          `json:"start_date" bson:"start_date"`
	EndDate   *string         `json:"end_date" bson:"end_date"`
	CreatedAt time.Time       `json:"created_at" bson:"created_at"`
	UpdatedAt time.Time       `json:"updated_at" bson:"updated_at"`
}

type Cancellation struct {
	Begin time.Time `json:"begin" bson:"begin"`
	End   time.Time `json:"end" bson:"end"`
}

type Booking struct {
	ID            bson.ObjectID  `json:"_id" bson:"_id"`
	Username      string         `json:"username,omitempty" bson:"username"`
	Title         string         `json:"title" bson:"title"`
	CustomTitle   *bool          `json:"-" bson:"custom_title,omitempty"`
	CourtID       bson.ObjectID  `json:"court_id" bson:"court_id"`
	Begin         time.Time      `json:"begin" bson:"begin"`
	End           time.Time      `json:"end" bson:"end"`
	CreatedAt     time.Time      `json:"created_at,omitzero" bson:"created_at"`
	PaidAt        *time.Time     `json:"paid_at,omitempty" bson:"paid_at"`
	ExpiresAt     *time.Time     `json:"expires_at,omitempty" bson:"expires_at"`
	PaymentType   string         `json:"payment_type,omitempty" bson:"payment_type"`
	WeekDay       int            `json:"weekday" bson:"weekday"`
	Parent        *bson.ObjectID `json:"parent,omitempty" bson:"parent,omitempty"`
	Cancellations []Cancellation `json:"cancellations,omitempty" bson:"cancellations,omitempty"`
	ExtraInfo     string         `json:"extra_info,omitempty" bson:"extra_info"`
	UserDeleted   bool           `json:"user_deleted,omitempty" bson:"-"`
}

type PaginationLinks struct {
	Next string `json:"next,omitempty"`
	Prev string `json:"prev,omitempty"`
}

type BookingsPageResponse struct {
	Bookings   []Booking       `json:"bookings"`
	Limit      int             `json:"limit"`
	HasNext    bool            `json:"has_next"`
	HasPrev    bool            `json:"has_prev"`
	NextCursor string          `json:"next_cursor,omitempty"`
	PrevCursor string          `json:"prev_cursor,omitempty"`
	Links      PaginationLinks `json:"links"`
}

type UsersPageResponse struct {
	Users      []User          `json:"users"`
	Limit      int             `json:"limit"`
	HasNext    bool            `json:"has_next"`
	HasPrev    bool            `json:"has_prev"`
	NextCursor string          `json:"next_cursor,omitempty"`
	PrevCursor string          `json:"prev_cursor,omitempty"`
	Links      PaginationLinks `json:"links"`
}

type UserDetailDependency struct {
	Name  string `json:"name" bson:"name"`
	Value string `json:"value" bson:"value"`
}

type CustomUserDetail struct {
	Name       string                `json:"name" bson:"name"`
	Type       int                   `json:"type" bson:"type"`
	Options    []string              `json:"options" bson:"options"`
	Dependency *UserDetailDependency `json:"dependency" bson:"dependency"`
	Unique     bool                  `json:"unique" bson:"unique"`
	Restricted bool                  `json:"restricted" bson:"restricted"`
}

type Settings struct {
	ID               bson.ObjectID      `json:"_id,omitzero" bson:"_id"`
	OpenRegistration bool               `json:"open_registration" bson:"open_registration"`
	PublicCalendar   bool               `json:"public_calendar" bson:"public_calendar"`
	UserDetails      []CustomUserDetail `json:"user_details" bson:"user_details"`
	Groups           []string           `json:"groups" bson:"groups"`
	HelpText         string             `json:"help_text" bson:"help_text"`
	PrivacyPolicy    map[string]string  `json:"privacy_policy" bson:"privacy_policy"`
	SystemName       string             `json:"system_name" bson:"system_name"`
	PrimaryColor     string             `json:"primary_color" bson:"primary_color"`
	SecondaryColor   string             `json:"secondary_color" bson:"secondary_color"`
	LogoVersion      string             `json:"logo_version" bson:"logo_version"`
}

type Asset struct {
	ID          string    `bson:"_id"`
	ContentType string    `bson:"content_type"`
	Data        []byte    `bson:"data"`
	Hash        string    `bson:"hash"`
	UpdatedAt   time.Time `bson:"updated_at"`
}

type EmailSettings struct {
	ID                string    `bson:"_id"`
	Host              string    `bson:"host"`
	Port              string    `bson:"port"`
	Username          string    `bson:"username"`
	EncryptedPassword string    `bson:"encrypted_password"`
	From              string    `bson:"from"`
	TLSMode           string    `bson:"tls_mode"`
	UpdatedAt         time.Time `bson:"updated_at"`
}

type SMTPSettingsResponse struct {
	Host                    string `json:"host"`
	Port                    string `json:"port"`
	Username                string `json:"username"`
	HasPassword             bool   `json:"has_password"`
	From                    string `json:"from"`
	TLSMode                 string `json:"tls_mode"`
	EncryptionKeyConfigured bool   `json:"encryption_key_configured"`
}

type AuditCategory string

const (
	AuditCategoryUser          AuditCategory = "user"
	AuditCategoryCourt         AuditCategory = "court"
	AuditCategoryCourtCategory AuditCategory = "court_category"
	AuditCategoryBooking       AuditCategory = "booking"
	AuditCategoryOrg           AuditCategory = "org"
)

type AuditAction string

const (
	AuditActionLogin  AuditAction = "login"
	AuditActionLogout AuditAction = "logout"
	AuditActionCreate AuditAction = "create"
	AuditActionUpdate AuditAction = "update"
	AuditActionDelete AuditAction = "delete"
	AuditActionMove   AuditAction = "move"
)

type AuditStatus string

const (
	AuditStatusAllowed AuditStatus = "allowed"
	AuditStatusDenied  AuditStatus = "denied"
)

type AuditLogEntry struct {
	ID        bson.ObjectID `json:"_id" bson:"_id"`
	Timestamp time.Time     `json:"timestamp" bson:"timestamp"`
	UserAgent string        `json:"user_agent" bson:"user_agent"`
	IPAddress string        `json:"ip_address" bson:"ip_address"`
	UserID    string        `json:"user_id" bson:"user_id"`
	Category  AuditCategory `json:"category" bson:"category"`
	Action    AuditAction   `json:"action" bson:"action"`
	AssetID   string        `json:"asset_id" bson:"asset_id"`
	Status    AuditStatus   `json:"status" bson:"status"`
	Message   string        `json:"message" bson:"message"`
}

type AuditLogsPageResponse struct {
	Logs       []AuditLogEntry `json:"logs"`
	Limit      int             `json:"limit"`
	HasNext    bool            `json:"has_next"`
	HasPrev    bool            `json:"has_prev"`
	NextCursor string          `json:"next_cursor,omitempty"`
	PrevCursor string          `json:"prev_cursor,omitempty"`
	Links      PaginationLinks `json:"links"`
}
