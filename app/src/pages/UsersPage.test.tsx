import { screen, waitFor, within } from "@testing-library/react";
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
      expect(getPageSpy).toHaveBeenCalledWith(
        {
          limit: 25,
          include_disabled: true,
          sort_by: "username",
          sort_desc: false,
        },
        expect.any(AbortSignal),
      );
    });

    expect(await screen.findByRole("link", { name: "matti" })).toBeInTheDocument();
    expect(screen.getByText("1–25 / yli 25")).toBeInTheDocument();

    // Navigate forward via cursor link.
    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(1, NEXT_LINK, expect.any(AbortSignal));
    });
    expect(await screen.findByRole("link", { name: "vanha" })).toBeInTheDocument();
    expect(screen.getByText("26–26 / 26")).toBeInTheDocument();

    // Navigate back via cursor link.
    await user.click(screen.getByRole("button", { name: "Mene edelliselle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(2, PREV_LINK, expect.any(AbortSignal));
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
      expect(getPageSpy).toHaveBeenLastCalledWith(
        {
          limit: 25,
          include_disabled: false,
          sort_by: "username",
          sort_desc: false,
        },
        expect.any(AbortSignal),
      );
    });

    // Click Name column header -> sorts server-side by name ascending.
    await user.click(screen.getByRole("columnheader", { name: /Nimi/ }));
    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        {
          limit: 25,
          include_disabled: false,
          sort_by: "name",
          sort_desc: false,
        },
        expect.any(AbortSignal),
      );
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

  it("searches users server-side, resets pagination, supports clearing, and shows empty match label", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    const getPageSpy = vi
      .spyOn(api, "getUsersPage")
      .mockResolvedValueOnce(PAGE_1)
      .mockResolvedValueOnce({
        users: [makeUser("matti", "Matti Meikäläinen")],
        limit: 25,
        has_next: false,
        has_prev: false,
        links: {},
      })
      .mockResolvedValueOnce({
        users: [],
        limit: 25,
        has_next: false,
        has_prev: false,
        links: {},
      })
      .mockResolvedValueOnce(PAGE_1);
    const getLinkSpy = vi.spyOn(api, "getUsersPageLink").mockResolvedValueOnce(PAGE_2);
    const user = userEvent.setup();

    renderWithProviders(<UsersPage />, {
      appContext: { isAdmin: true },
    });

    expect(await screen.findByRole("link", { name: "matti" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Tyhjennä haku" })).not.toBeInTheDocument();

    // Navigate to page 2 first so we can verify searching resets to page 1.
    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenCalledWith(NEXT_LINK, expect.any(AbortSignal));
    });
    expect(await screen.findByRole("link", { name: "vanha" })).toBeInTheDocument();

    // Type a search term with surrounding spaces and press Enter -> trimmed search query sent.
    const searchField = screen.getByRole("textbox", { name: "Hae käyttäjiä" });
    await user.type(searchField, "  matti  {Enter}");

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        {
          limit: 25,
          include_disabled: true,
          search: "matti",
          sort_by: "username",
          sort_desc: false,
        },
        expect.any(AbortSignal),
      );
    });
    expect(await screen.findByRole("link", { name: "matti" })).toBeInTheDocument();

    // Debounced search returning no rows displays the empty-search message.
    await user.clear(searchField);
    await user.type(searchField, "nobody-matches");

    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        {
          limit: 25,
          include_disabled: true,
          search: "nobody-matches",
          sort_by: "username",
          sort_desc: false,
        },
        expect.any(AbortSignal),
      );
    });
    expect(await screen.findByText("Ei hakua vastaavia käyttäjiä")).toBeInTheDocument();

    // Clicking the clear button resets the search input and refetches without the search param.
    await user.click(screen.getByRole("button", { name: "Tyhjennä haku" }));
    expect(searchField).toHaveValue("");
    await waitFor(() => {
      expect(getPageSpy).toHaveBeenLastCalledWith(
        {
          limit: 25,
          include_disabled: true,
          sort_by: "username",
          sort_desc: false,
        },
        expect.any(AbortSignal),
      );
    });
    expect(await screen.findByRole("link", { name: "admin" })).toBeInTheDocument();
  });

  it("optimistically updates user disabled state and rolls back on mutation failure", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    let mattiDisabled = false;
    vi.spyOn(api, "getUsersPage").mockImplementation(async () => ({
      users: [makeUser("matti", "Matti Meikäläinen", mattiDisabled)],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    }));

    let resolveDisable!: () => void;
    let rejectDisable!: (err: Error) => void;
    const updateDisabledSpy = vi
      .spyOn(api, "updateUserDisabled")
      .mockImplementationOnce(
        () =>
          new Promise<void>((res) => {
            resolveDisable = () => {
              mattiDisabled = true;
              res();
            };
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise<void>((_res, rej) => {
            rejectDisable = rej;
          }),
      );

    const user = userEvent.setup();
    renderWithProviders(<UsersPage />, {
      appContext: { isAdmin: true },
    });

    const toggle = await screen.findByRole("switch", { name: "Käytössä matti" });
    expect(toggle).toBeChecked();

    // Optimistically toggles off before API resolves.
    await user.click(toggle);
    await waitFor(() => {
      expect(toggle).not.toBeChecked();
    });
    expect(updateDisabledSpy).toHaveBeenNthCalledWith(1, "matti", true);
    resolveDisable();

    // Toggle back on, then fail -> rolls back to unchecked and shows error alert.
    await user.click(toggle);
    await waitFor(() => {
      expect(toggle).toBeChecked();
    });
    rejectDisable(new ApiError(500, "database_error"));

    expect(await screen.findByRole("alert")).toHaveTextContent("Virhe tietokantayhteydessä");
    await waitFor(() => {
      expect(toggle).not.toBeChecked();
    });
  });

  it("displays 2FA status for users and lets admins reset 2FA with password confirmation", async () => {
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings());
    let mattiTwoFactorEnabled = true;
    vi.spyOn(api, "getUsersPage").mockImplementation(async () => ({
      users: [
        { ...makeUser("owner", "Seuran Omistaja"), level: "owner", two_factor_enabled: true },
        { ...makeUser("admin", "Ylläpitäjä"), level: "admin", two_factor_enabled: true },
        {
          ...makeUser("matti", "Matti Meikäläinen"),
          two_factor_enabled: mattiTwoFactorEnabled,
        },
        { ...makeUser("pekka", "Pekka Pelaaja"), two_factor_enabled: false },
      ],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    }));
    const resetSpy = vi.spyOn(api, "adminResetTwoFactor").mockImplementation(async () => {
      mattiTwoFactorEnabled = false;
    });
    const user = userEvent.setup();

    renderWithProviders(<UsersPage />, {
      appContext: {
        isAdmin: true,
        isOwner: false,
        user: {
          username: "admin",
          name: "Ylläpitäjä",
          email: "admin@lts.fi",
          street_address: "",
          postal_code: "",
          phone_number: "",
          level: "admin",
        },
      },
    });

    expect(await screen.findByRole("link", { name: "matti" })).toBeInTheDocument();
    // Admin cannot reset owner or self from UsersPage, only matti.
    expect(
      screen.queryByRole("button", {
        name: "Nollaa kaksivaiheinen tunnistautuminen käyttäjältä owner",
      }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", {
        name: "Nollaa kaksivaiheinen tunnistautuminen käyttäjältä admin",
      }),
    ).not.toBeInTheDocument();

    const resetBtn = screen.getByRole("button", {
      name: "Nollaa kaksivaiheinen tunnistautuminen käyttäjältä matti",
    });
    await user.click(resetBtn);

    const dialog = screen.getByRole("dialog", { name: "Nollaa kaksivaiheinen tunnistautuminen" });
    await user.type(within(dialog).getByLabelText(/Nykyinen salasana/i), "adminpass123");
    await user.click(within(dialog).getByRole("button", { name: "Nollaa 2FA" }));

    await waitFor(() => {
      expect(resetSpy).toHaveBeenCalledWith("matti", "adminpass123", "fi");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Kaksivaiheinen tunnistautuminen nollattiin käyttäjältä matti.",
    );
    await waitFor(() => {
      expect(
        screen.queryByRole("button", {
          name: "Nollaa kaksivaiheinen tunnistautuminen käyttäjältä matti",
        }),
      ).not.toBeInTheDocument();
    });
  });
});
