import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { BookingsPageResponse, Court, User } from "../types/api";
import { UserPage } from "./UserPage";

const COURT_1: Court = {
  _id: "c1",
  name: "Kenttä 1",
  booking_text: "",
  max_booking_length: 2,
  max_bookings: 4,
  cancellation_period: 12,
  week_days_open: 420,
  week_days_close: 1320,
  saturday_open: 480,
  saturday_close: 1260,
  sunday_open: 540,
  sunday_close: 1200,
  group: "Sisäkentät",
  targets: [],
  hour_precision: false,
};

const USER_MATTI: User = {
  username: "matti",
  name: "Matti Meikäläinen",
  email: "matti@example.fi",
  street_address: "Kauppakatu 12",
  postal_code: "53100",
  phone_number: "040 123 4567",
  level: "user",
  created_at: "2026-01-01T10:00:00Z",
  disabled: false,
  custom: [{ name: "Jäsennumero", value: "LTS-101" }],
};

describe("UserPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders user details and paginates user bookings via server cursor links", async () => {
    const nextLink =
      "/api/bookings?exclude_children=true&limit=25&sort_desc=true&username=matti&after=u-cur-1";
    const prevLink =
      "/api/bookings?exclude_children=true&limit=25&sort_desc=true&username=matti&before=u-cur-2";

    const page1: BookingsPageResponse = {
      bookings: [
        {
          _id: "b1",
          username: "matti",
          title: "Matti Meikäläinen",
          court_id: "c1",
          begin: "2026-11-29T10:00:00Z",
          end: "2026-11-29T11:00:00Z",
          paid_at: "2026-11-28T10:00:00Z",
          payment_type: "mobilepay",
          weekday: -1,
        },
      ],
      limit: 25,
      has_next: true,
      has_prev: false,
      next_cursor: "u-cur-1",
      links: { next: nextLink },
    };
    const page2: BookingsPageResponse = {
      bookings: [
        {
          _id: "b2",
          username: "matti",
          title: "Matti Meikäläinen",
          court_id: "c1",
          begin: "2026-11-10T10:00:00Z",
          end: "2026-11-10T11:00:00Z",
          paid_at: null,
          payment_type: "cash",
          weekday: -1,
        },
      ],
      limit: 25,
      has_next: false,
      has_prev: true,
      prev_cursor: "u-cur-2",
      links: { prev: prevLink },
    };

    vi.spyOn(api, "getUser").mockResolvedValue(USER_MATTI);
    const getPageSpy = vi.spyOn(api, "getBookingsPage").mockResolvedValue(page1);
    const getLinkSpy = vi
      .spyOn(api, "getBookingsPageLink")
      .mockResolvedValueOnce(page2)
      .mockResolvedValueOnce(page1);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/user/:username" element={<UserPage />} />
      </Routes>,
      {
        initialEntries: ["/user/matti"],
        appContext: { isAdmin: true, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("LTS-101")).toBeInTheDocument();
    await waitFor(() => {
      expect(getPageSpy).toHaveBeenCalledWith(
        {
          username: "matti",
          exclude_children: true,
          sort_desc: true,
          limit: 25,
        },
        expect.any(AbortSignal),
      );
    });

    expect(await screen.findByText("MobilePay")).toBeInTheDocument();
    expect(screen.getByText("1–25 / yli 25")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(1, nextLink, expect.any(AbortSignal));
    });
    expect(await screen.findByText("käteinen")).toBeInTheDocument();
    expect(screen.getByText("26–26 / 26")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Mene edelliselle sivulle" }));
    await waitFor(() => {
      expect(getLinkSpy).toHaveBeenNthCalledWith(2, prevLink, expect.any(AbortSignal));
    });
    expect(await screen.findByText("MobilePay")).toBeInTheDocument();
  });

  it("shows pending activation status and resends activation email for unactivated users", async () => {
    vi.spyOn(api, "getUser").mockResolvedValue({
      ...USER_MATTI,
      username: "pendinguser",
      email: "pending@example.fi",
      pending_activation: true,
    });
    vi.spyOn(api, "getBookingsPage").mockResolvedValue({
      bookings: [],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });
    const resendSpy = vi.spyOn(api, "resendActivation").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/user/:username" element={<UserPage />} />
      </Routes>,
      {
        initialEntries: ["/user/pendinguser"],
        appContext: { isAdmin: true, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Odottaa aktivointia")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Lähetä aktivointilinkki uudelleen" }));

    await waitFor(() => {
      expect(resendSpy).toHaveBeenCalledWith("pendinguser", "fi");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Uusi aktivointilinkki on lähetetty osoitteeseen pending@example.fi.",
    );
  });

  it("explains upcoming booking cancellation when deleting a user and reloads the bookings grid", async () => {
    vi.spyOn(api, "getUser").mockResolvedValue(USER_MATTI);
    const getPageSpy = vi
      .spyOn(api, "getBookingsPage")
      .mockResolvedValueOnce({
        bookings: [
          {
            _id: "b-future",
            username: "matti",
            title: "Matti Meikäläinen",
            court_id: "c1",
            begin: "2026-12-29T10:00:00Z",
            end: "2026-12-29T11:00:00Z",
            paid_at: null,
            payment_type: "",
            weekday: -1,
          },
        ],
        limit: 25,
        has_next: false,
        has_prev: false,
        links: {},
      })
      .mockResolvedValueOnce({
        bookings: [],
        limit: 25,
        has_next: false,
        has_prev: false,
        links: {},
      });
    const deleteSpy = vi.spyOn(api, "deleteUser").mockResolvedValue(undefined);

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/user/:username" element={<UserPage />} />
      </Routes>,
      {
        initialEntries: ["/user/matti"],
        appContext: { isAdmin: true, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("LTS-101")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Poista käyttäjä" }));

    const dialog = await screen.findByRole("dialog", { name: "Poista käyttäjä" });
    expect(dialog).toHaveTextContent("Kaikki käyttäjän tulevat varaukset peruutetaan");

    await user.click(within(dialog).getByRole("button", { name: "Poista käyttäjä" }));

    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith("matti");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Käyttäjä poistettiin onnistuneesti",
    );
    await waitFor(() => {
      expect(getPageSpy).toHaveBeenCalledTimes(2);
    });
  });

  it("allows owners to promote users to admin and demote admins back to regular users", async () => {
    let currentLevel: "user" | "admin" = "user";
    vi.spyOn(api, "getUser").mockImplementation(async () => ({
      ...USER_MATTI,
      level: currentLevel,
    }));
    vi.spyOn(api, "getBookingsPage").mockResolvedValue({
      bookings: [],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });
    const updateLevelSpy = vi
      .spyOn(api, "updateUserLevel")
      .mockImplementation(async (_u, level) => {
        currentLevel = level;
      });

    const user = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/user/:username" element={<UserPage />} />
      </Routes>,
      {
        initialEntries: ["/user/matti"],
        appContext: { isAdmin: true, isOwner: true, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("Käyttäjä")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Ylennä pääkäyttäjäksi" }));
    const promoteDialog = await screen.findByRole("dialog", { name: "Ylennä pääkäyttäjäksi" });
    await user.click(within(promoteDialog).getByRole("button", { name: "Ylennä pääkäyttäjäksi" }));

    await waitFor(() => {
      expect(updateLevelSpy).toHaveBeenNthCalledWith(1, "matti", "admin");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Käyttäjä ylennettiin pääkäyttäjäksi",
    );
    expect(screen.getByText("Pääkäyttäjä")).toBeInTheDocument();

    // Now demote back to regular user.
    await user.click(screen.getByRole("button", { name: "Alenna käyttäjäksi" }));
    const demoteDialog = await screen.findByRole("dialog", { name: "Alenna käyttäjäksi" });
    await user.click(within(demoteDialog).getByRole("button", { name: "Alenna käyttäjäksi" }));

    await waitFor(() => {
      expect(updateLevelSpy).toHaveBeenNthCalledWith(2, "matti", "user");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Pääkäyttäjä alennettiin käyttäjäksi",
    );
    expect(screen.getByText("Käyttäjä")).toBeInTheDocument();
  });

  it("hides management actions when an admin views an owner profile and hides promote/demote for admins", async () => {
    const OWNER_USER: User = {
      ...USER_MATTI,
      username: "owner",
      name: "Omistaja",
      level: "owner",
    };
    vi.spyOn(api, "getUser").mockResolvedValue(OWNER_USER);
    vi.spyOn(api, "getBookingsPage").mockResolvedValue({
      bookings: [],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });

    renderWithProviders(
      <Routes>
        <Route path="/user/:username" element={<UserPage />} />
      </Routes>,
      {
        initialEntries: ["/user/owner"],
        appContext: { isAdmin: true, isOwner: false, courts: [COURT_1] },
      },
    );

    expect(await screen.findByText("owner")).toBeInTheDocument();
    expect(screen.getAllByText("Omistaja").length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByRole("link", { name: "Muokkaa tietoja" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resetoi salasana" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Poista käyttäjä" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ylennä pääkäyttäjäksi" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Alenna käyttäjäksi" })).not.toBeInTheDocument();
  });

  it("displays 2FA status and lets admins reset a user's 2FA after password confirmation", async () => {
    let twoFactorEnabled = true;
    vi.spyOn(api, "getUser").mockImplementation(async () => ({
      ...USER_MATTI,
      two_factor_enabled: twoFactorEnabled,
    }));
    vi.spyOn(api, "getBookingsPage").mockResolvedValue({
      bookings: [],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    });
    const resetSpy = vi.spyOn(api, "adminResetTwoFactor").mockImplementation(async () => {
      twoFactorEnabled = false;
    });
    const user = userEvent.setup();

    renderWithProviders(
      <Routes>
        <Route path="/user/:username" element={<UserPage />} />
      </Routes>,
      {
        initialEntries: ["/user/matti"],
        appContext: {
          isAdmin: true,
          courts: [COURT_1],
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
      },
    );

    expect(await screen.findByText("Kaksivaiheinen tunnistautuminen")).toBeInTheDocument();
    expect(screen.getByText("Käytössä")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Nollaa 2FA" }));
    const dialog = screen.getByRole("dialog", { name: "Nollaa kaksivaiheinen tunnistautuminen" });
    await user.type(within(dialog).getByLabelText(/Nykyinen salasana/i), "adminpass123");
    await user.click(within(dialog).getByRole("button", { name: "Nollaa 2FA" }));

    await waitFor(() => {
      expect(resetSpy).toHaveBeenCalledWith("matti", "adminpass123", "fi");
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Kaksivaiheinen tunnistautuminen nollattiin käyttäjältä matti.",
    );
    expect(screen.getByText("Ei käytössä")).toBeInTheDocument();
  });
});
