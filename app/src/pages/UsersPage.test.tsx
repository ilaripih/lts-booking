import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import { makeSettings, renderWithProviders } from "../test/renderWithProviders";
import type { User, UsersPageResponse } from "../types/api";
import { UsersPage } from "./UsersPage";

function makeUser(username: string, name: string, disabled = false): User {
  return {
    username,
    name,
    email: `${username}@example.fi`,
    street_address: "",
    postal_code: "",
    phone_number: "",
    level: "user",
    created_at: "2026-01-01T10:00:00Z",
    disabled,
    custom: [],
  };
}

const NEXT_LINK = "/api/users?limit=25&after=u-p1";
const PREV_LINK = "/api/users?limit=25&before=u-p2";

const PAGE_1: UsersPageResponse = {
  users: [makeUser("admin", "Ylläpitäjä"), makeUser("matti", "Matti Meikäläinen")],
  limit: 25,
  has_next: true,
  has_prev: false,
  next_cursor: "u-p1",
  links: { next: NEXT_LINK },
};

const PAGE_2: UsersPageResponse = {
  users: [makeUser("vanha", "Vanha Käyttäjä", true)],
  limit: 25,
  has_next: false,
  has_prev: true,
  prev_cursor: "u-p2",
  links: { prev: PREV_LINK },
};

describe("UsersPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("loads users with server-side cursor pagination and navigates forward and backward via cursor links", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: true }));
    const getPageSpy = vi.spyOn(api, "getUsersPage").mockResolvedValue(PAGE_1);
    const getLinkSpy = vi
      .spyOn(api, "getUsersPageLink")
      .mockResolvedValueOnce(PAGE_2)
      .mockResolvedValueOnce(PAGE_1);
    const user = userEvent.setup();

    renderWithProviders(<UsersPage />, {
      appContext: { isAdmin: true },
    });

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenCalledWith({
        limit: 25,
        include_disabled: true,
        sort_by: "username",
        sort_desc: false,
      });
    });

    expect(await screen.findByRole("link", { name: "matti" })).toBeInTheDocument();
    expect(screen.getByText("1–25 / yli 25")).toBeInTheDocument();

    // Navigate forward via cursor link.
    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(1, NEXT_LINK);
    });
    expect(await screen.findByRole("link", { name: "vanha" })).toBeInTheDocument();
    expect(screen.getByText("26–26 / 26")).toBeInTheDocument();

    // Navigate back via cursor link.
    await user.click(screen.getByRole("button", { name: "Mene edelliselle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(2, PREV_LINK);
    });
    expect(await screen.findByRole("link", { name: "matti" })).toBeInTheDocument();
  });

  it("resets to first page when disabled users filter or server sort order changes", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ open_registration: true }));
    const getPageSpy = vi.spyOn(api, "getUsersPage").mockResolvedValue(PAGE_1);
    const user = userEvent.setup();

    renderWithProviders(<UsersPage />, {
      appContext: { isAdmin: true },
    });

    expect(await screen.findByRole("link", { name: "matti" })).toBeInTheDocument();

    // Toggle disabled users visibility off -> resets to first page with include_disabled=false.
    await user.click(screen.getByLabelText("Näytä myös käytöstä poistetut käyttäjät"));
    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith({
        limit: 25,
        include_disabled: false,
        sort_by: "username",
        sort_desc: false,
      });
    });

    // Click Name column header -> sorts server-side by name ascending.
    await user.click(screen.getByRole("columnheader", { name: /Nimi/ }));
    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith({
        limit: 25,
        include_disabled: false,
        sort_by: "name",
        sort_desc: false,
      });
    });
  });

  it("displays translated error alert when users page fetch fails", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    vi.spyOn(api, "getUsersPage").mockRejectedValue(new ApiError(400, "invalid_cursor"));

    renderWithProviders(<UsersPage />, {
      appContext: { isAdmin: true },
    });

    expect(await screen.findByRole("alert")).toHaveTextContent("Virheellinen sivutuskursori");
  });

  it("displays user roles and disables the enabled toggle for owner rows when viewer is an admin", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    vi.spyOn(api, "getUsersPage").mockResolvedValue({
      users: [
        { ...makeUser("owner", "Seuran Omistaja"), level: "owner" },
        { ...makeUser("admin", "Ylläpitäjä"), level: "admin" },
        makeUser("matti", "Matti Meikäläinen"),
      ],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });

    renderWithProviders(<UsersPage />, {
      appContext: { isAdmin: true, isOwner: false },
    });

    expect(await screen.findByRole("link", { name: "owner" })).toBeInTheDocument();
    expect(screen.getByText("Omistaja")).toBeInTheDocument();
    expect(screen.getByText("Pääkäyttäjä")).toBeInTheDocument();
    expect(screen.getByText("Käyttäjä")).toBeInTheDocument();

    expect(screen.getByRole("switch", { name: "Käytössä owner" })).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Käytössä admin" })).toBeEnabled();
    expect(screen.getByRole("switch", { name: "Käytössä matti" })).toBeEnabled();
  });
});
