import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { LANGUAGE_STORAGE_KEY } from "../i18n";
import { renderWithProviders } from "../test/renderWithProviders";
import { AppShell } from "./AppShell";

describe("AppShell", () => {
  it("renders default title and tennis icon and hides Calendar link when unauthenticated and calendar is private", async () => {
    const { container } = renderWithProviders(
      <AppShell>
        <div>Content</div>
      </AppShell>,
    );

    expect(await screen.findByText("Ajanvaraus")).toBeInTheDocument();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(container.querySelector('[data-testid="SportsTennisIcon"]')).not.toBeNull();
    expect(screen.queryByRole("link", { name: "Kalenteri" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Tilastot" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Mukauttaminen" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Tapahtumaloki" })).not.toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Tietosuojaseloste" }).length).toBeGreaterThan(0);
  });

  it("renders custom system name, replaces drawer tennis icon with custom logo, and shows admin customization link", async () => {
    const { container } = renderWithProviders(
      <AppShell>
        <div>Content</div>
      </AppShell>,
      {
        appContext: {
          isAdmin: true,
          user: {
            username: "admin",
            name: "Ylläpitäjä",
            email: "admin@lts.fi",
            street_address: "Tenniskatu 1",
            postal_code: "53100",
            phone_number: "040 100 0000",
            level: "admin",
          },
          customization: {
            system_name: "LTS ajanvaraus",
            primary_color: "#0055aa",
            secondary_color: "#228833",
            logo_version: "v1234",
          },
        },
      },
    );

    expect(await screen.findByText("LTS ajanvaraus")).toBeInTheDocument();

    const logoImgs = screen.getAllByRole("img", { name: "LTS ajanvaraus" });
    expect(logoImgs.length).toBeGreaterThan(0);
    expect(logoImgs[0]).toHaveAttribute("src", "/api/logo?v=v1234");

    // Drawer header should no longer have the tennis icon (only the admin "Kohteet" nav item uses it).
    const drawerHeaders = container.querySelectorAll(".MuiDrawer-paper .MuiToolbar-root");
    for (const header of drawerHeaders) {
      expect(header.querySelector('[data-testid="SportsTennisIcon"]')).toBeNull();
    }

    expect(screen.getAllByRole("link", { name: "Kalenteri" }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole("link", { name: "Tilastot" }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole("link", { name: "Mukauttaminen" }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole("link", { name: "Tapahtumaloki" }).length).toBeGreaterThan(0);
  });

  it("switches UI language between Finnish and English via the language menu", async () => {
    const user = userEvent.setup();
    renderWithProviders(
      <AppShell>
        <div>Content</div>
      </AppShell>,
      { appContext: { publicCalendar: true } },
    );

    expect(await screen.findByText("Ajanvaraus")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Kalenteri" }).length).toBeGreaterThan(0);

    await user.click(screen.getByRole("button", { name: "Kieli" }));
    await user.click(await screen.findByRole("menuitem", { name: "English" }));

    expect(await screen.findByText("Booking")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Calendar" }).length).toBeGreaterThan(0);
    expect(window.localStorage.getItem(LANGUAGE_STORAGE_KEY)).toBe("en");

    await user.click(screen.getByRole("button", { name: "Language" }));
    await user.click(await screen.findByRole("menuitem", { name: "Suomi" }));

    expect(await screen.findByText("Ajanvaraus")).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Kalenteri" }).length).toBeGreaterThan(0);
    expect(window.localStorage.getItem(LANGUAGE_STORAGE_KEY)).toBe("fi");
  });

  it("provides skip-to-content link, main landmark, and aria-current on active nav item", async () => {
    renderWithProviders(
      <AppShell>
        <div>Content</div>
      </AppShell>,
      { initialEntries: ["/help"], appContext: { publicCalendar: true } },
    );

    const skipLink = await screen.findByRole("link", { name: "Siirry sisältöön" });
    expect(skipLink).toHaveAttribute("href", "#main-content");

    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main-content");

    const helpLinks = screen.getAllByRole("link", { name: "Apua" });
    expect(helpLinks.some((el) => el.getAttribute("aria-current") === "page")).toBe(true);

    const calendarLinks = screen.getAllByRole("link", { name: "Kalenteri" });
    expect(calendarLinks.every((el) => el.getAttribute("aria-current") === null)).toBe(true);
  });
});
