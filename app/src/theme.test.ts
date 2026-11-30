import { getContrastRatio } from "@mui/material/styles";
import { describe, expect, it } from "vitest";
import { createAppTheme, DEFAULT_PRIMARY_COLOR, DEFAULT_SECONDARY_COLOR } from "./theme";

describe("createAppTheme", () => {
  it("uses defaults and light mode when called without options", () => {
    const t = createAppTheme();
    expect(t.palette.mode).toBe("light");
    expect(t.palette.primary.main).toBe(DEFAULT_PRIMARY_COLOR);
    expect(t.palette.secondary.main).toBe(DEFAULT_SECONDARY_COLOR);
    expect(t.palette.primary.light).toBeTruthy();
    expect(t.palette.primary.dark).toBeTruthy();
    expect(t.palette.primary.contrastText).toBeTruthy();
  });

  it("supports dark mode and custom primary/secondary colors with auto-derived tokens", () => {
    const t = createAppTheme({
      mode: "dark",
      primaryColor: "#D84315",
      secondaryColor: "#00897B",
    });
    expect(t.palette.mode).toBe("dark");
    expect(t.palette.primary.main).toBe("#d84315");
    expect(t.palette.secondary.main).toBe("#00897b");
    expect(t.palette.background.default).toBe("#121417");
    expect(t.palette.primary.light).not.toBe("#d84315");
    expect(t.palette.primary.dark).not.toBe("#d84315");
    expect(t.palette.secondary.contrastText).toBeTruthy();
  });

  it("ensures dark-mode primary, secondary, and error accents meet WCAG AA contrast on dark surfaces", () => {
    const darkTheme = createAppTheme({
      mode: "dark",
      primaryColor: "#002266",
      secondaryColor: "#14532d",
    });
    const paper = darkTheme.palette.background.paper;
    expect(getContrastRatio(darkTheme.palette.primary.light, paper)).toBeGreaterThanOrEqual(4.5);
    expect(getContrastRatio(darkTheme.palette.secondary.light, paper)).toBeGreaterThanOrEqual(4.5);
    expect(getContrastRatio(darkTheme.palette.error.light, paper)).toBeGreaterThanOrEqual(4.5);
    expect(
      getContrastRatio(darkTheme.palette.error.contrastText, darkTheme.palette.error.main),
    ).toBeGreaterThanOrEqual(4.5);
  });

  it("falls back to default colors for invalid color strings", () => {
    const t = createAppTheme({
      primaryColor: "not-a-hex",
      secondaryColor: "#123",
    });
    expect(t.palette.primary.main).toBe(DEFAULT_PRIMARY_COLOR);
    expect(t.palette.secondary.main).toBe(DEFAULT_SECONDARY_COLOR);
  });

  it("switches MUI component locales when language changes between fi and en", () => {
    const fiTheme = createAppTheme({ language: "fi" });
    const enTheme = createAppTheme({ language: "en" });

    expect(fiTheme.components?.MuiTablePagination?.defaultProps?.labelRowsPerPage).not.toBe(
      enTheme.components?.MuiTablePagination?.defaultProps?.labelRowsPerPage,
    );
  });
});
