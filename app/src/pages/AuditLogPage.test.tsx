import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { AuditLogEntry, AuditLogsPageResponse } from "../types/api";
import { AuditLogPage } from "./AuditLogPage";

function makeAuditEntry(overrides: Partial<AuditLogEntry> & { _id: string }): AuditLogEntry {
  return {
    timestamp: "2026-11-29T16:00:00Z",
    user_agent: "Mozilla/5.0",
    ip_address: "192.0.2.10",
    user_id: "matti",
    category: "booking",
    action: "create",
    asset_id: "booking-123",
    status: "allowed",
    message: 'Booked court "Kenttä 1" for 2026-11-30 16:00-17:00',
    ...overrides,
  };
}

const NEXT_LINK = "/api/audit_logs?limit=25&after=audit-p1";
const PREV_LINK = "/api/audit_logs?limit=25&before=audit-p2";

const PAGE_1: AuditLogsPageResponse = {
  logs: [
    makeAuditEntry({
      _id: "a1",
      user_id: "admin",
      category: "org",
      action: "update",
      asset_id: "help_text",
      status: "allowed",
      message: "Updated help text",
    }),
    makeAuditEntry({
      _id: "a2",
      user_id: "matti",
      category: "user",
      action: "login",
      asset_id: "matti",
      status: "denied",
      message: 'Login failed for "matti": invalid credentials',
    }),
  ],
  limit: 25,
  has_next: true,
  has_prev: false,
  next_cursor: "audit-p1",
  links: { next: NEXT_LINK },
};

const PAGE_2: AuditLogsPageResponse = {
  logs: [
    makeAuditEntry({
      _id: "a3",
      user_id: "liisa",
      category: "booking",
      action: "delete",
      asset_id: "booking-999",
      status: "allowed",
      message: 'Cancelled booking on court "Kenttä 1"',
    }),
  ],
  limit: 25,
  has_next: false,
  has_prev: true,
  prev_cursor: "audit-p2",
  links: { prev: PREV_LINK },
};

describe("AuditLogPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads audit logs with server-side cursor pagination and navigates forward and backward via cursor links", async () => {
    const getPageSpy = vi.spyOn(api, "getAuditLogsPage").mockResolvedValue(PAGE_1);
    const getLinkSpy = vi
      .spyOn(api, "getAuditLogsPageLink")
      .mockResolvedValueOnce(PAGE_2)
      .mockResolvedValueOnce(PAGE_1);
    const user = userEvent.setup();

    renderWithProviders(<AuditLogPage />, {
      appContext: { isAdmin: true },
    });

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          limit: 25,
          sort_desc: true,
        }),
        expect.any(AbortSignal),
      );
    });

    expect(await screen.findByText("Updated help text")).toBeInTheDocument();
    expect(screen.getByText('Login failed for "matti": invalid credentials')).toBeInTheDocument();
    expect(screen.getByText("1–25 / yli 25")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /tyhjennä|clear/i })).not.toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Alkuaika" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Loppuaika" })).toBeInTheDocument();
    expect(document.querySelectorAll("input[required]")).toHaveLength(2);

    // Navigate forward via server cursor link.
    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(1, NEXT_LINK, expect.any(AbortSignal));
    });
    expect(await screen.findByText('Cancelled booking on court "Kenttä 1"')).toBeInTheDocument();
    expect(screen.getByText("26–26 / 26")).toBeInTheDocument();

    // Navigate back via server cursor link.
    await user.click(screen.getByRole("button", { name: "Mene edelliselle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(2, PREV_LINK, expect.any(AbortSignal));
    });
    expect(await screen.findByText("Updated help text")).toBeInTheDocument();
  });

  it("filters by username, category, action, and status and keeps CSV export link in sync", async () => {
    const getPageSpy = vi.spyOn(api, "getAuditLogsPage").mockResolvedValue(PAGE_1);
    const user = userEvent.setup();

    renderWithProviders(<AuditLogPage />, {
      appContext: { isAdmin: true },
    });

    expect(await screen.findByText("Updated help text")).toBeInTheDocument();

    // Filter by username and press Enter to apply immediately.
    const usernameField = screen.getByLabelText("Käyttäjätunnus");
    await user.type(usernameField, "matti{Enter}");

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          user_id: "matti",
          limit: 25,
          sort_desc: true,
        }),
        expect.any(AbortSignal),
      );
    });

    // Filter by category ("Käyttäjä" -> "user").
    await user.click(screen.getByRole("combobox", { name: "Kategoria" }));
    await user.click(await screen.findByRole("option", { name: "Käyttäjä" }));

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          user_id: "matti",
          category: "user",
        }),
        expect.any(AbortSignal),
      );
    });

    // Filter by status ("Estetty" -> "denied").
    await user.click(screen.getByRole("combobox", { name: "Tila" }));
    await user.click(await screen.findByRole("option", { name: "Estetty" }));

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          user_id: "matti",
          category: "user",
          status: "denied",
        }),
        expect.any(AbortSignal),
      );
    });

    const csvLink = screen.getByRole("link", { name: "Vie CSV-tiedostoon" });
    const href = csvLink.getAttribute("href") ?? "";
    expect(href).toContain("/api/audit_logs_csv?");
    expect(href).toContain("user_id=matti");
    expect(href).toContain("category=user");
    expect(href).toContain("status=denied");
  });

  it("displays translated error alert when audit logs fetch fails", async () => {
    vi.spyOn(api, "getAuditLogsPage").mockRejectedValue(new ApiError(400, "invalid_cursor"));

    renderWithProviders(<AuditLogPage />, {
      appContext: { isAdmin: true },
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("Virheellinen sivutuskursori");
  });
});
