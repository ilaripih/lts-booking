import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderWithProviders } from "../test/renderWithProviders";
import { AppShell } from "./AppShell";

describe("AppShell", () => {
  it("renders default title and tennis icon when no custom branding is configured", () => {
    const { container } = renderWithProviders(
      <AppShell>
        <div>Content</div>
      </AppShell>,
    );

    expect(screen.getByText("Ajanvaraus")).toBeInTheDocument();
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
    expect(container.querySelector('[data-testid="SportsTennisIcon"]')).not.toBeNull();
    expect(screen.queryByRole("link", { name: "Mukauttaminen" })).not.toBeInTheDocument();
  });

  it("renders custom system name, replaces drawer tennis icon with custom logo, and shows admin customization link", () => {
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

    expect(screen.getByText("LTS ajanvaraus")).toBeInTheDocument();

    const logoImgs = screen.getAllByRole("img", { name: "LTS ajanvaraus" });
    expect(logoImgs.length).toBeGreaterThan(0);
    expect(logoImgs[0]).toHaveAttribute("src", "/api/logo?v=v1234");

    // Drawer header should no longer have the tennis icon (only the admin "Kohteet" nav item uses it).
    const drawerHeaders = container.querySelectorAll(".MuiDrawer-paper .MuiToolbar-root");
    for (const header of drawerHeaders) {
      expect(header.querySelector('[data-testid="SportsTennisIcon"]')).toBeNull();
    }

    expect(screen.getAllByRole("link", { name: "Mukauttaminen" }).length).toBeGreaterThan(0);
  });
});
