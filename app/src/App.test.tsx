import { act, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api/client";
import { App } from "./App";
import { makeSettings } from "./test/renderWithProviders";

describe("App OS color scheme & document metadata", () => {
  const originalMatchMedia = window.matchMedia;

  afterEach(() => {
    window.matchMedia = originalMatchMedia;
    vi.restoreAllMocks();
  });

  it("syncs document title, favicon, theme-color, and automatically switches between light and dark OS modes", async () => {
    let prefersDark = false;
    const listeners = new Set<(event: Pick<MediaQueryListEvent, "matches" | "media">) => void>();

    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      get matches() {
        return query === "(prefers-color-scheme: dark)" ? prefersDark : false;
      },
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: (
        _type: string,
        cb: (event: Pick<MediaQueryListEvent, "matches" | "media">) => void,
      ) => {
        if (query === "(prefers-color-scheme: dark)") {
          listeners.add(cb);
        }
      },
      removeEventListener: (
        _type: string,
        cb: (event: Pick<MediaQueryListEvent, "matches" | "media">) => void,
      ) => {
        listeners.delete(cb);
      },
      dispatchEvent: () => false,
    }));

    vi.spyOn(api, "getSession").mockResolvedValue(null);
    vi.spyOn(api, "getCourts").mockResolvedValue([]);
    vi.spyOn(api, "getBookings").mockResolvedValue([]);
    vi.spyOn(api, "getCourtClosures").mockResolvedValue([]);
    vi.spyOn(api, "getSettings").mockResolvedValue(
      makeSettings({
        system_name: "LTS ajanvaraus",
        primary_color: "#0055aa",
        secondary_color: "#228833",
        logo_version: "logo42",
      }),
    );

    render(<App />);

    expect(await screen.findByText("LTS ajanvaraus")).toBeInTheDocument();

    await waitFor(() => {
      expect(document.title).toBe("LTS ajanvaraus");
    });

    const iconLink = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    expect(iconLink?.getAttribute("href")).toBe("/api/logo?v=logo42");

    const themeMeta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
    expect(themeMeta?.content).toBe("#0055aa");

    // Light mode background initially
    expect(getComputedStyle(document.body).backgroundColor).toBe("rgb(244, 246, 249)");

    // Simulate OS switching to dark mode
    prefersDark = true;
    act(() => {
      const event = {
        matches: true,
        media: "(prefers-color-scheme: dark)",
      };
      for (const listener of listeners) {
        listener(event);
      }
    });

    await waitFor(() => {
      expect(getComputedStyle(document.body).backgroundColor).toBe("rgb(18, 20, 23)");
    });
  });
});
