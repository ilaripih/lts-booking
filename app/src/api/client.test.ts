import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, getErrorCode, getLogoUrl } from "./client";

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
    expect(settings.groups).toEqual([]);
    expect(settings.user_details).toEqual([]);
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
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 200 }));
    await expect(api.logout()).resolves.toBeUndefined();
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
});
