import { fiFI as coreFiFI } from "@mui/material/locale";
import { createTheme } from "@mui/material/styles";
import { fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { fiFI as datePickersFiFI } from "@mui/x-date-pickers/locales";

export const theme = createTheme(
  {
    palette: {
      mode: "light",
      primary: {
        main: "#1e56a0",
        dark: "#163e75",
        light: "#4b7ec4",
      },
      secondary: {
        main: "#2e7d32",
      },
      background: {
        default: "#f4f6f9",
        paper: "#ffffff",
      },
      text: {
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
          root: {
            border: "1px solid rgba(15, 23, 42, 0.08)",
            boxShadow: "0 1px 3px rgba(15, 23, 42, 0.05), 0 1px 2px rgba(15, 23, 42, 0.03)",
          },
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
