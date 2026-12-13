import { Button, Typography } from "@mui/material";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderWithProviders } from "../test/renderWithProviders";
import { MobileCollapsiblePanel } from "./MobileCollapsiblePanel";

function mockMatchMedia(matches: boolean) {
  vi.spyOn(window, "matchMedia").mockImplementation((query: string) => ({
    matches,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }));
}

describe("MobileCollapsiblePanel", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders children directly without a toggle button on desktop viewports", async () => {
    mockMatchMedia(false);

    renderWithProviders(
      <MobileCollapsiblePanel
        label="Suodattimet"
        summary="01.11.2026 – 01.12.2026"
        activeCount={2}
        actions={<Button>Vie CSV</Button>}
      >
        <Typography>Filter controls</Typography>
      </MobileCollapsiblePanel>,
    );

    expect(await screen.findByText("Filter controls")).toBeVisible();
    expect(screen.queryByRole("button", { name: /Suodattimet/ })).not.toBeInTheDocument();
    expect(screen.queryByText("01.11.2026 – 01.12.2026")).not.toBeInTheDocument();
  });

  it("collapses controls behind an accessible toggle with summary, active count, and actions on mobile", async () => {
    mockMatchMedia(true);
    const user = userEvent.setup();

    renderWithProviders(
      <MobileCollapsiblePanel
        label="Suodattimet"
        summary="01.11.2026 – 01.12.2026"
        activeCount={2}
        actions={<Button>Vie CSV</Button>}
      >
        <Typography>Filter controls</Typography>
      </MobileCollapsiblePanel>,
    );

    const toggle = await screen.findByRole("button", { name: "Suodattimet (2)" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(toggle).toHaveAttribute("aria-controls");
    expect(screen.getByRole("button", { name: "Vie CSV" })).toBeVisible();
    expect(screen.getByText("01.11.2026 – 01.12.2026")).toBeVisible();

    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("Filter controls")).toBeVisible();
    expect(screen.queryByText("01.11.2026 – 01.12.2026")).not.toBeInTheDocument();

    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByText("01.11.2026 – 01.12.2026")).toBeVisible();
  });

  it("forces the panel open on mobile when forceExpanded is true", async () => {
    mockMatchMedia(true);

    renderWithProviders(
      <MobileCollapsiblePanel label="Suodattimet" forceExpanded>
        <Typography>Filter controls</Typography>
      </MobileCollapsiblePanel>,
    );

    const toggle = await screen.findByRole("button", { name: "Suodattimet" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("Filter controls")).toBeVisible();
  });
});
