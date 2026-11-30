import type { PaletteMode } from "@mui/material";
import { enUS as coreEnUS, fiFI as coreFiFI } from "@mui/material/locale";
import {
  alpha,
  createTheme,
  darken,
  getContrastRatio,
  lighten,
  type Theme,
} from "@mui/material/styles";
import { enUS as dataGridEnUS, fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { enUS as datePickersEnUS, fiFI as datePickersFiFI } from "@mui/x-date-pickers/locales";
import type { AppLanguage } from "./i18n";

export const DEFAULT_PRIMARY_COLOR = "#1e56a0";
export const DEFAULT_SECONDARY_COLOR = "#2e7d32";
export const HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;

const DARK_PAPER_BG = "#1b1f24";

export interface AppThemeOptions {
  mode?: PaletteMode;
  primaryColor?: string;
  secondaryColor?: string;
  language?: AppLanguage;
}

function resolveColor(value: string | undefined, fallback: string): string {
  const trimmed = value?.trim() ?? "";
  return HEX_COLOR_PATTERN.test(trimmed) ? trimmed.toLowerCase() : fallback;
}

/**
 * Lightens a hex color until it meets a target WCAG contrast ratio on dark paper,
 * ensuring links, outlined buttons, active nav items, and focus indicators remain
 * clearly readable in dark mode regardless of custom admin brand colors.
 */
function ensureContrastOnDark(hex: string, minRatio = 6.5): string {
  if (getContrastRatio(hex, DARK_PAPER_BG) >= minRatio) {
    return hex;
  }
  let lo = 0;
  let hi = 1;
  for (let i = 0; i < 16; i++) {
    const mid = (lo + hi) / 2;
    const candidate = lighten(hex, mid);
    if (getContrastRatio(candidate, DARK_PAPER_BG) >= minRatio) {
      hi = mid;
    } else {
      lo = mid;
    }
  }
  return lighten(hex, hi);
}

/**
 * Darkens a hex color slightly when needed so light-mode text links maintain
 * at least WCAG AA (4.5:1) contrast on white surfaces.
 */
function ensureContrastOnLight(hex: string, minRatio = 4.6): string {
  if (getContrastRatio(hex, "#ffffff") >= minRatio) {
    return hex;
  }
  let lo = 0;
  let hi = 1;
  for (let i = 0; i < 16; i++) {
    const mid = (lo + hi) / 2;
    const candidate = darken(hex, mid);
    if (getContrastRatio(candidate, "#ffffff") >= minRatio) {
      hi = mid;
    } else {
      lo = mid;
    }
  }
  return darken(hex, hi);
}

export function createAppTheme(options: AppThemeOptions = {}): Theme {
  const mode: PaletteMode = options.mode ?? "light";
  const isDark = mode === "dark";
  const language: AppLanguage = options.language ?? "fi";
  const primaryMain = resolveColor(options.primaryColor, DEFAULT_PRIMARY_COLOR);
  const secondaryMain = resolveColor(options.secondaryColor, DEFAULT_SECONDARY_COLOR);

  const primaryLight = isDark ? ensureContrastOnDark(primaryMain, 7.0) : lighten(primaryMain, 0.25);
  const secondaryLight = isDark
    ? ensureContrastOnDark(secondaryMain, 6.5)
    : lighten(secondaryMain, 0.25);
  const primaryDark = isDark ? darken(primaryMain, 0.2) : ensureContrastOnLight(primaryMain, 5.5);
  const secondaryDark = isDark
    ? darken(secondaryMain, 0.2)
    : ensureContrastOnLight(secondaryMain, 5.0);

  const localeBundle =
    language === "en"
      ? ([coreEnUS, dataGridEnUS, datePickersEnUS] as const)
      : ([coreFiFI, dataGridFiFI, datePickersFiFI] as const);

  return createTheme(
    {
      palette: {
        mode,
        primary: {
          main: primaryMain,
          light: primaryLight,
          dark: primaryDark,
        },
        secondary: {
          main: secondaryMain,
          light: secondaryLight,
          dark: secondaryDark,
        },
        ...(isDark
          ? {
              error: {
                main: "#d32f2f",
                light: "#f87171",
                dark: "#b71c1c",
                contrastText: "#ffffff",
              },
            }
          : {}),
        background: isDark
          ? {
              default: "#121417",
              paper: DARK_PAPER_BG,
            }
          : {
              default: "#f4f6f9",
              paper: "#ffffff",
            },
        text: isDark
          ? {
              primary: "#f3f4f6",
              secondary: "#a7b0be",
            }
          : {
              primary: "#1a202c",
              secondary: "#4a5568",
            },
      },
      typography: {
        fontFamily: '"Inter", "Roboto", "Helvetica", "Arial", sans-serif',
        h1: {
          fontSize: "1.625rem",
          fontWeight: 700,
          letterSpacing: "-0.015em",
          lineHeight: 1.25,
        },
        h2: {
          fontSize: "1.25rem",
          fontWeight: 600,
          letterSpacing: "-0.01em",
          lineHeight: 1.3,
        },
        h3: {
          fontSize: "1.05rem",
          fontWeight: 600,
          lineHeight: 1.35,
        },
      },
      shape: {
        borderRadius: 10,
      },
      components: {
        MuiCssBaseline: {
          styleOverrides: (theme) => ({
            "@media (prefers-reduced-motion: reduce)": {
              "*, *::before, *::after": {
                animationDuration: "0.01ms !important",
                animationIterationCount: "1 !important",
                transitionDuration: "0.01ms !important",
                scrollBehavior: "auto !important",
              },
            },
            "a:focus-visible, button:focus-visible, [tabindex]:focus-visible": {
              outline: `2px solid ${theme.palette.mode === "dark" ? theme.palette.primary.light : theme.palette.primary.main}`,
              outlineOffset: "2px",
            },
          }),
        },
        MuiPaper: {
          styleOverrides: {
            root: {
              backgroundImage: "none",
            },
          },
        },
        MuiCard: {
          defaultProps: {
            elevation: 0,
          },
          styleOverrides: {
            root: ({ theme }) => ({
              border: `1px solid ${theme.palette.divider}`,
              boxShadow:
                theme.palette.mode === "dark"
                  ? "0 1px 3px rgba(0, 0, 0, 0.35), 0 1px 2px rgba(0, 0, 0, 0.25)"
                  : "0 1px 3px rgba(15, 23, 42, 0.05), 0 1px 2px rgba(15, 23, 42, 0.03)",
            }),
          },
        },
        MuiLink: {
          styleOverrides: {
            root: ({ theme }) => ({
              color:
                theme.palette.mode === "dark"
                  ? theme.palette.primary.light
                  : ensureContrastOnLight(theme.palette.primary.main),
              borderRadius: 3,
              "&:focus-visible": {
                outline: `2px solid ${theme.palette.mode === "dark" ? theme.palette.primary.light : theme.palette.primary.main}`,
                outlineOffset: 2,
              },
            }),
          },
        },
        MuiButton: {
          styleOverrides: {
            root: ({ theme }) => ({
              textTransform: "none",
              fontWeight: 600,
              "&:focus-visible": {
                outline: `2px solid ${theme.palette.mode === "dark" ? theme.palette.primary.light : theme.palette.primary.main}`,
                outlineOffset: 2,
              },
              variants: [
                {
                  props: { variant: "outlined", color: "primary" },
                  style:
                    theme.palette.mode === "dark"
                      ? {
                          color: theme.palette.primary.light,
                          borderColor: alpha(theme.palette.primary.light, 0.55),
                          "&:hover": {
                            borderColor: theme.palette.primary.light,
                            backgroundColor: alpha(theme.palette.primary.light, 0.1),
                          },
                        }
                      : {},
                },
                {
                  props: { variant: "text", color: "primary" },
                  style:
                    theme.palette.mode === "dark"
                      ? {
                          color: theme.palette.primary.light,
                          "&:hover": {
                            backgroundColor: alpha(theme.palette.primary.light, 0.1),
                          },
                        }
                      : {},
                },
                {
                  props: { variant: "outlined", color: "secondary" },
                  style:
                    theme.palette.mode === "dark"
                      ? {
                          color: theme.palette.secondary.light,
                          borderColor: alpha(theme.palette.secondary.light, 0.55),
                          "&:hover": {
                            borderColor: theme.palette.secondary.light,
                            backgroundColor: alpha(theme.palette.secondary.light, 0.1),
                          },
                        }
                      : {},
                },
                {
                  props: { variant: "text", color: "secondary" },
                  style:
                    theme.palette.mode === "dark"
                      ? {
                          color: theme.palette.secondary.light,
                        }
                      : {},
                },
                {
                  props: { variant: "outlined", color: "error" },
                  style:
                    theme.palette.mode === "dark"
                      ? {
                          color: theme.palette.error.light,
                          borderColor: alpha(theme.palette.error.light, 0.55),
                          "&:hover": {
                            borderColor: theme.palette.error.light,
                            backgroundColor: alpha(theme.palette.error.light, 0.1),
                          },
                        }
                      : {},
                },
                {
                  props: { variant: "text", color: "error" },
                  style:
                    theme.palette.mode === "dark"
                      ? {
                          color: theme.palette.error.light,
                        }
                      : {},
                },
              ],
            }),
            sizeSmall: {
              minHeight: 36,
              paddingInline: 12,
            },
          },
        },
        MuiIconButton: {
          styleOverrides: {
            root: ({ theme }) => ({
              "&:focus-visible": {
                outline: `2px solid ${theme.palette.mode === "dark" ? theme.palette.primary.light : theme.palette.primary.main}`,
                outlineOffset: 2,
              },
            }),
          },
        },
        MuiInputLabel: {
          styleOverrides: {
            root: ({ theme }) =>
              theme.palette.mode === "dark"
                ? {
                    "&.Mui-focused": {
                      color: theme.palette.primary.light,
                    },
                  }
                : {},
          },
        },
        MuiOutlinedInput: {
          styleOverrides: {
            root: ({ theme }) =>
              theme.palette.mode === "dark"
                ? {
                    "&.Mui-focused .MuiOutlinedInput-notchedOutline": {
                      borderColor: theme.palette.primary.light,
                    },
                  }
                : {},
          },
        },
        MuiSwitch: {
          styleOverrides: {
            switchBase: ({ theme }) =>
              theme.palette.mode === "dark"
                ? {
                    "&.Mui-checked": {
                      color: theme.palette.primary.light,
                      "& + .MuiSwitch-track": {
                        backgroundColor: theme.palette.primary.light,
                      },
                    },
                  }
                : {},
          },
        },
        MuiRadio: {
          styleOverrides: {
            root: ({ theme }) =>
              theme.palette.mode === "dark"
                ? {
                    "&.Mui-checked": {
                      color: theme.palette.primary.light,
                    },
                  }
                : {},
          },
        },
        MuiCheckbox: {
          styleOverrides: {
            root: ({ theme }) =>
              theme.palette.mode === "dark"
                ? {
                    "&.Mui-checked, &.MuiCheckbox-indeterminate": {
                      color: theme.palette.primary.light,
                    },
                  }
                : {},
          },
        },
        MuiAppBar: {
          defaultProps: {
            elevation: 0,
          },
        },
      },
    },
    ...localeBundle,
  );
}

export const theme = createAppTheme();
