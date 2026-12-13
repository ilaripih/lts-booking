import { CssBaseline, ThemeProvider, useMediaQuery } from "@mui/material";
import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import { ReactQueryDevtools } from "@tanstack/react-query-devtools";
import { RouterProvider } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { queryClient } from "./api/queryClient";
import { AppProvider, useApp } from "./context/AppContext";
import { normalizeLanguage } from "./i18n";
import { createAppRouter } from "./router";
import { createAppTheme } from "./theme";
import { EN_LOCALE_NAME, FI_LOCALE_NAME } from "./utils/dateTime";

function ThemedApp({ client }: { client: QueryClient }) {
  const { customization } = useApp();
  const { i18n } = useTranslation();
  const [router] = useState(() => createAppRouter({ queryClient: client }));
  const prefersDarkMode = useMediaQuery("(prefers-color-scheme: dark)");
  const currentLanguage = normalizeLanguage(i18n.language);
  const appTheme = createAppTheme({
    mode: prefersDarkMode ? "dark" : "light",
    primaryColor: customization.primary_color,
    secondaryColor: customization.secondary_color,
    language: currentLanguage,
  });
  const adapterLocale = currentLanguage === "en" ? EN_LOCALE_NAME : FI_LOCALE_NAME;

  return (
    <ThemeProvider theme={appTheme}>
      <CssBaseline />
      <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={adapterLocale}>
        <RouterProvider router={router} />
      </LocalizationProvider>
    </ThemeProvider>
  );
}

export function App({ client = queryClient }: { client?: QueryClient } = {}) {
  return (
    <QueryClientProvider client={client}>
      <AppProvider>
        <ThemedApp client={client} />
      </AppProvider>
      {import.meta.env.DEV && import.meta.env.MODE !== "test" && (
        <ReactQueryDevtools initialIsOpen={false} />
      )}
    </QueryClientProvider>
  );
}
