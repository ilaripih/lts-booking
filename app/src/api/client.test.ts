import { afterEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  getAuditLogsCsvUrl,
  getErrorCode,
  getErrorFields,
  getLogoUrl,
} from "./client";

describe("api client", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends exact application/json Content-Type header expected by Go backend", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify([]), { status: 200 }));

    await api.getCourts();

    expect(fetchMock).toHaveBeenCalledWith(
      "/api/courts",
      expect.objectContaining({
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
      }),
    );
  });

  it("normalizes Go null slices and missing customization strings", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("null", { status: 200 }))
      .mockResolvedValueOnce(new Response("null", { status: 200 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            open_registration: true,
            groups: null,
            user_details: null,
            help_text: "",
          }),
          { status: 200 },
        ),
      );

    expect(await api.getCourts()).toEqual([]);
    expect(await api.getBookings({ date_begin: "2026-11-29", date_end: "2026-11-29" })).toEqual([]);
    const settings = await api.getSettings();
    expect(settings.public_calendar).toBe(false);
    expect(settings.groups).toEqual([]);
    expect(settings.user_details).toEqual([]);
    expect(settings.privacy_policy).toEqual({});
    expect(settings.system_name).toBe("");
    expect(settings.primary_color).toBe("");
    expect(settings.secondary_color).toBe("");
    expect(settings.logo_version).toBe("");
  });

  it("uploads and deletes logo and formats versioned logo URL", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ logo_version: "deadbeef" }), { status: 200 }),
      )
      .mockResolvedValueOnce(new Response("", { status: 200 }));

    const file = new File([new Uint8Array([1, 2, 3])], "club.png", { type: "image/png" });
    const uploaded = await api.uploadLogo(file);
    expect(uploaded).toEqual({ logo_version: "deadbeef" });
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/upload_logo",
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        body: expect.any(FormData),
      }),
    );

    await api.deleteLogo();
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/delete_logo",
      expect.objectContaining({ method: "POST" }),
    );

    expect(getLogoUrl("")).toBeNull();
    expect(getLogoUrl("deadbeef")).toBe("/api/logo?v=deadbeef");
  });

  it("handles empty 200 responses on void endpoints", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("", { status: 200 }))
      .mockResolvedValueOnce(new Response("", { status: 200 }))
      .mockResolvedValueOnce(new Response("", { status: 200 }));
    await expect(api.logout()).resolves.toBeUndefined();
    await expect(api.closeAccount("my-password")).resolves.toBeUndefined();
    await expect(api.updateUserLevel("matti", "admin")).resolves.toBeUndefined();
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/close_account",
      expect.objectContaining({
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ current_password: "my-password" }),
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/update_user_level",
      expect.objectContaining({
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ username: "matti", level: "admin" }),
      }),
    );
  });

  it("throws ApiError with trimmed code on non-OK responses", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(
      async () => new Response("account_disabled\n", { status: 401 }),
    );

    await expect(api.login("vanha", "password123")).rejects.toThrow(ApiError);
    try {
      await api.login("vanha", "password123");
    } catch (err) {
      expect(getErrorCode(err)).toBe("account_disabled");
    }
  });

  it("parses Retry-After and normalizes HTML 429 and 413 responses", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("email_cooldown\n", { status: 429, headers: { "Retry-After": "45" } }),
      )
      .mockResolvedValueOnce(
        new Response("<html><body><h1>429 Too Many Requests</h1></body></html>", {
          status: 429,
          headers: { "Retry-After": "12" },
        }),
      )
      .mockResolvedValueOnce(
        new Response("<html><body>413 Request Entity Too Large</body></html>", { status: 413 }),
      );

    try {
      await api.resendActivation("pendinguser");
      expect.unreachable("expected ApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect((err as ApiError).status).toBe(429);
      expect(getErrorCode(err)).toBe("email_cooldown");
      expect((err as ApiError).retryAfter).toBe(45);
    }

    try {
      await api.login("matti", "password123");
      expect.unreachable("expected ApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect(getErrorCode(err)).toBe("rate_limited");
      expect((err as ApiError).retryAfter).toBe(12);
    }

    try {
      await api.getCourts();
      expect.unreachable("expected ApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect(getErrorCode(err)).toBe("request_too_large");
    }
  });

  it("parses structured JSON field error responses into ApiError.fields", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "value_not_unique", fields: ["Jäsennumero"] }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      }),
    );

    try {
      await api.updateUserData({
        name: "Matti",
        email: "matti@example.fi",
        street_address: "Tie 1",
        postal_code: "53100",
        phone_number: "0401111111",
        custom: [{ name: "Jäsennumero", value: "LTS-102" }],
      });
      expect.unreachable("expected ApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect(getErrorCode(err)).toBe("value_not_unique");
      expect(getErrorFields(err)).toEqual(["Jäsennumero"]);
    }
  });

  it("fetches cursor-paginated bookings via GET and follows server cursor links", async () => {
    const nextLink =
      "/api/bookings?booking_type=one-off&date_begin=2026-05-01&date_end=2026-05-31&limit=25&sort_desc=true&after=abc";
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            bookings: null,
            limit: 25,
            has_next: true,
            has_prev: false,
            next_cursor: "abc",
            links: { next: nextLink },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            bookings: [],
            limit: 25,
            has_next: false,
            has_prev: true,
            links: null,
          }),
          { status: 200 },
        ),
      );

    const first = await api.getBookingsPage({
      date_begin: "2026-05-01",
      date_end: "2026-05-31",
      booking_type: "one-off",
      sort_desc: true,
      limit: 25,
    });
    expect(first.bookings).toEqual([]);
    expect(first.links.next).toBe(nextLink);
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/bookings?date_begin=2026-05-01&date_end=2026-05-31&limit=25&booking_type=one-off&sort_desc=true",
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );

    const second = await api.getBookingsPageLink(nextLink);
    expect(second.bookings).toEqual([]);
    expect(second.links).toEqual({});
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      nextLink,
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );

    await expect(api.getBookingsPageLink("https://evil.example/api/bookings")).rejects.toThrow(
      ApiError,
    );
  });

  it("supports optional date bounds, filters, and exclude_children on getBookingsPage", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            bookings: [],
            limit: 25,
            has_next: false,
            has_prev: false,
            links: {},
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            bookings: [],
            limit: 25,
            has_next: false,
            has_prev: false,
            links: {},
          }),
          { status: 200 },
        ),
      );

    await api.getBookingsPage({
      my_bookings: true,
      booking_type: "one-off",
      exclude_children: true,
      sort_desc: true,
      limit: 25,
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/bookings?limit=25&booking_type=one-off&my_bookings=true&exclude_children=true&sort_desc=true",
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );

    await api.getBookingsPage({
      date_begin: "2026-05-01",
      date_end: "2026-05-31",
      court_id: "c1",
      username: "matti",
      paid: false,
      sort_desc: true,
      limit: 25,
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/bookings?date_begin=2026-05-01&date_end=2026-05-31&limit=25&court_id=c1&username=matti&paid=false&sort_desc=true",
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );
  });

  it("fetches cursor-paginated users via GET and follows server cursor links", async () => {
    const nextLink = "/api/users?include_disabled=false&limit=25&sort_by=name&after=tok1";
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            users: [
              {
                username: "matti",
                name: "Matti",
                email: "matti@example.fi",
                street_address: "",
                postal_code: "",
                phone_number: "",
                level: "user",
                created_at: "2026-01-01T10:00:00Z",
                disabled: false,
                custom: null,
              },
            ],
            limit: 25,
            has_next: true,
            has_prev: false,
            next_cursor: "tok1",
            links: { next: nextLink },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            users: null,
            limit: 25,
            has_next: false,
            has_prev: true,
            links: null,
          }),
          { status: 200 },
        ),
      );

    const first = await api.getUsersPage({
      limit: 25,
      include_disabled: false,
      search: "Matti Meikäläinen",
      sort_by: "name",
      sort_desc: false,
    });
    expect(first.users).toHaveLength(1);
    expect(first.users[0]?.custom).toEqual([]);
    expect(first.links.next).toBe(nextLink);
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/users?limit=25&include_disabled=false&search=Matti+Meik%C3%A4l%C3%A4inen&sort_by=name&sort_desc=false",
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );

    const second = await api.getUsersPageLink(nextLink);
    expect(second.users).toEqual([]);
    expect(second.links).toEqual({});
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      nextLink,
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );

    await expect(api.getUsersPageLink("https://evil.example/api/users")).rejects.toThrow(ApiError);
  });

  it("fetches cursor-paginated audit logs, follows cursor links, and builds CSV export URL", async () => {
    const nextLink = "/api/audit_logs?limit=25&user_id=matti&after=tok1";
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            logs: [
              {
                _id: "a1",
                timestamp: "2026-05-01T10:00:00Z",
                user_agent: "Mozilla/5.0",
                ip_address: "192.0.2.1",
                user_id: "matti",
                category: "user",
                action: "login",
                asset_id: "matti",
                status: "allowed",
                message: 'User "matti" logged in',
              },
            ],
            limit: 25,
            has_next: true,
            has_prev: false,
            next_cursor: "tok1",
            links: { next: nextLink },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            logs: null,
            limit: 25,
            has_next: false,
            has_prev: true,
            links: null,
          }),
          { status: 200 },
        ),
      );

    const first = await api.getAuditLogsPage({
      date_begin: "2026-05-01T00:00",
      date_end: "2026-05-02T23:59",
      user_id: "matti",
      category: "user",
      action: "login",
      status: "allowed",
      sort_desc: true,
      limit: 25,
    });
    expect(first.logs).toHaveLength(1);
    expect(first.links.next).toBe(nextLink);
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/audit_logs?date_begin=2026-05-01T00%3A00&date_end=2026-05-02T23%3A59&user_id=matti&category=user&action=login&status=allowed&sort_desc=true&limit=25",
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );

    const second = await api.getAuditLogsPageLink(nextLink);
    expect(second.logs).toEqual([]);
    expect(second.links).toEqual({});
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      nextLink,
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );

    await expect(api.getAuditLogsPageLink("https://evil.example/api/audit_logs")).rejects.toThrow(
      ApiError,
    );

    expect(getAuditLogsCsvUrl()).toBe("/api/audit_logs_csv");
    expect(
      getAuditLogsCsvUrl({
        date_begin: "2026-05-01T00:00",
        user_id: "matti",
        status: "denied",
      }),
    ).toBe("/api/audit_logs_csv?date_begin=2026-05-01T00%3A00&user_id=matti&status=denied");
  });

  it("forwards optional AbortSignal to fetch on POST and GET read endpoints", async () => {
    const arrayPaths = new Set(["/api/courts", "/api/court_closures", "/api/users"]);
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const path = typeof input === "string" ? input : "";
      return new Response(arrayPaths.has(path) ? "[]" : "{}", { status: 200 });
    });
    const controller = new AbortController();

    await api.getSession(controller.signal);
    await api.getTwoFactorStatus(controller.signal);
    await api.verifyToken("tok", "activation", controller.signal);
    await api.getSettings(controller.signal);
    await api.getCourts(controller.signal);
    await api.getCourt("c1", controller.signal);
    await api.getCourtClosures({ date_begin: "2026-05-01" }, controller.signal);
    await api.getCourtClosureConflicts(
      { court_ids: ["c1"], start_date: "2026-05-01" },
      controller.signal,
    );
    await api.getBookings({ date_begin: "2026-05-01", date_end: "2026-05-01" }, controller.signal);
    await api.getBookingsPage({ limit: 25 }, controller.signal);
    await api.getBookingsPageLink("/api/bookings?limit=25&after=abc", controller.signal);
    await api.getBooking("b1", controller.signal);
    await api.getStatistics(
      { date_begin: "2026-05-01", date_end: "2026-05-31" },
      controller.signal,
    );
    await api.getUsers(controller.signal);
    await api.getUsersPage({ limit: 25 }, controller.signal);
    await api.getUsersPageLink("/api/users?limit=25&after=abc", controller.signal);
    await api.getUser("matti", controller.signal);
    await api.getUserDetails("matti", controller.signal);
    await api.getAuditLogsPage({ limit: 25 }, controller.signal);
    await api.getAuditLogsPageLink("/api/audit_logs?limit=25&after=abc", controller.signal);

    expect(fetchMock).toHaveBeenCalledTimes(20);
    for (const call of fetchMock.mock.calls) {
      expect(call[1]).toEqual(expect.objectContaining({ signal: controller.signal }));
    }
  });

  it("omits signal from fetch init when no AbortSignal is provided", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify([]), { status: 200 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            bookings: [],
            limit: 25,
            has_next: false,
            has_prev: false,
            links: {},
          }),
          { status: 200 },
        ),
      );

    await api.getCourts();
    await api.getBookingsPage({ limit: 25 });

    expect(fetchMock.mock.calls[0]?.[1]).not.toHaveProperty("signal");
    expect(fetchMock.mock.calls[1]?.[1]).not.toHaveProperty("signal");
  });

  it("calls SMTP settings get, update, and test endpoints", async () => {
    const smtpResponse = {
      host: "smtp.example.com",
      port: "587",
      username: "mailer@example.com",
      has_password: true,
      from: "noreply@example.com",
      tls_mode: "starttls",
      encryption_key_configured: true,
    };
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify(smtpResponse), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(smtpResponse), { status: 200 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ sent_to: "owner@example.com" }), { status: 200 }),
      );

    expect(await api.getSmtpSettings()).toEqual(smtpResponse);
    expect(
      await api.updateSmtpSettings({
        host: "smtp.example.com",
        port: "587",
        from: "noreply@example.com",
        tls_mode: "starttls",
      }),
    ).toEqual(smtpResponse);
    expect(await api.testSmtpSettings({ to: "owner@example.com", language: "en" })).toEqual({
      sent_to: "owner@example.com",
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/smtp_settings",
      expect.objectContaining({ method: "GET", credentials: "same-origin" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/update_smtp_settings",
      expect.objectContaining({ method: "POST" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/test_smtp_settings",
      expect.objectContaining({ method: "POST" }),
    );
  });
});
