import type { PaletteMode } from "@mui/material";
import { fiFI as coreFiFI } from "@mui/material/locale";
import { createTheme, type Theme } from "@mui/material/styles";
import { fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { fiFI as datePickersFiFI } from "@mui/x-date-pickers/locales";

export const DEFAULT_PRIMARY_COLOR = "#1e56a0";
export const DEFAULT_SECONDARY_COLOR = "#2e7d32";
export const HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;

export interface AppThemeOptions {
  mode?: PaletteMode;
  primaryColor?: string;
  secondaryColor?: string;
}

function resolveColor(value: string | undefined, fallback: string): string {
  const trimmed = value?.trim() ?? "";
  return HEX_COLOR_PATTERN.test(trimmed) ? trimmed.toLowerCase() : fallback;
}

export function createAppTheme(options: AppThemeOptions = {}): Theme {
  const mode: PaletteMode = options.mode ?? "light";
  const isDark = mode === "dark";
  const primaryMain = resolveColor(options.primaryColor, DEFAULT_PRIMARY_COLOR);
  const secondaryMain = resolveColor(options.secondaryColor, DEFAULT_SECONDARY_COLOR);

  return createTheme(
    {
      palette: {
        mode,
        primary: {
          main: primaryMain,
        },
        secondary: {
          main: secondaryMain,
        },
        background: isDark
          ? {
              default: "#121417",
              paper: "#1b1f24",
            }
          : {
              default: "#f4f6f9",
              paper: "#ffffff",
            },
        text: isDark
          ? {
              primary: "#f3f4f6",
              secondary: "#9ca3af",
            }
          : {
              primary: "#1a202c",
              secondary: "#52606d",
            },
      },
      typography: {
        fontFamily: '"Inter", "Roboto", "Helvetica", "Arial", sans-serif',
        h1: {
          fontSize: "1.625rem",
          fontWeight: 700,
          letterSpacing: "-0.015em",
        },
        h2: {
          fontSize: "1.25rem",
          fontWeight: 600,
          letterSpacing: "-0.01em",
        },
        h3: {
          fontSize: "1.05rem",
          fontWeight: 600,
        },
      },
      shape: {
        borderRadius: 10,
      },
      components: {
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
        MuiButton: {
          styleOverrides: {
            root: {
              textTransform: "none",
              fontWeight: 600,
            },
          },
        },
        MuiAppBar: {
          defaultProps: {
            elevation: 0,
          },
        },
      },
    },
    coreFiFI,
    dataGridFiFI,
    datePickersFiFI,
  );
}

export const theme = createAppTheme();
