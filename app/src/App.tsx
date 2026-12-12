import { CssBaseline, ThemeProvider, useMediaQuery } from "@mui/material";
import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import { ReactQueryDevtools } from "@tanstack/react-query-devtools";
import { useTranslation } from "react-i18next";
import { BrowserRouter, Route, Routes } from "react-router";
import { queryClient } from "./api/queryClient";
import { AppShell } from "./components/AppShell";
import {
  HomeRedirect,
  RequireAdmin,
  RequireAuth,
  RequireCalendarAccess,
} from "./components/RouteGuards";
import { AppProvider, useApp } from "./context/AppContext";
import { normalizeLanguage } from "./i18n";
import { ActivateAccountPage } from "./pages/ActivateAccountPage";
import { AllBookingsPage } from "./pages/AllBookingsPage";
import { AuditLogPage } from "./pages/AuditLogPage";
import { CalendarPage } from "./pages/CalendarPage";
import { ChangePasswordPage } from "./pages/ChangePasswordPage";
import { CourtPage } from "./pages/CourtPage";
import { CourtsPage } from "./pages/CourtsPage";
import { CreateUserPage } from "./pages/CreateUserPage";
import { CustomizationPage } from "./pages/CustomizationPage";
import { EditBookingPage } from "./pages/EditBookingPage";
import { ForgotPasswordPage } from "./pages/ForgotPasswordPage";
import { HelpPage } from "./pages/HelpPage";
import { LoginPage } from "./pages/LoginPage";
import { LogoutPage } from "./pages/LogoutPage";
import { MyBookingsPage } from "./pages/MyBookingsPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { RequiredUserDetailsPage } from "./pages/RequiredUserDetailsPage";
import { ResetPasswordPage } from "./pages/ResetPasswordPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SignUpPage } from "./pages/SignUpPage";
import { StatisticsPage } from "./pages/StatisticsPage";
import { UserPage } from "./pages/UserPage";
import { UsersPage } from "./pages/UsersPage";
import { createAppTheme } from "./theme";
import { EN_LOCALE_NAME, FI_LOCALE_NAME } from "./utils/dateTime";

function ThemedApp() {
  const { customization } = useApp();
  const { i18n } = useTranslation();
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
        <BrowserRouter>
          <AppShell>
            <Routes>
              <Route path="/" element={<HomeRedirect />} />
              <Route
                path="/calendar"
                element={
                  <RequireCalendarAccess>
                    <CalendarPage />
                  </RequireCalendarAccess>
                }
              />
              <Route path="/login" element={<LoginPage />} />
              <Route path="/signup" element={<SignUpPage />} />
              <Route path="/activate" element={<ActivateAccountPage />} />
              <Route path="/forgot-password" element={<ForgotPasswordPage />} />
              <Route path="/reset-password" element={<ResetPasswordPage />} />
              <Route path="/logout" element={<LogoutPage />} />
              <Route path="/help" element={<HelpPage />} />

              <Route
                path="/edit-booking/:bookingId"
                element={
                  <RequireAuth>
                    <EditBookingPage />
                  </RequireAuth>
                }
              />
              <Route
                path="/my-bookings"
                element={
                  <RequireAuth>
                    <MyBookingsPage />
                  </RequireAuth>
                }
              />
              <Route
                path="/settings"
                element={
                  <RequireAuth>
                    <SettingsPage />
                  </RequireAuth>
                }
              />
              <Route
                path="/settings/:username"
                element={
                  <RequireAuth>
                    <SettingsPage />
                  </RequireAuth>
                }
              />
              <Route
                path="/change-password"
                element={
                  <RequireAuth>
                    <ChangePasswordPage />
                  </RequireAuth>
                }
              />

              <Route
                path="/courts"
                element={
                  <RequireAdmin>
                    <CourtsPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/court/:courtId"
                element={
                  <RequireAdmin>
                    <CourtPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/users"
                element={
                  <RequireAdmin>
                    <UsersPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/user/:username"
                element={
                  <RequireAdmin>
                    <UserPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/create-user"
                element={
                  <RequireAdmin>
                    <CreateUserPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/required-user-details"
                element={
                  <RequireAdmin>
                    <RequiredUserDetailsPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/all-bookings"
                element={
                  <RequireAdmin>
                    <AllBookingsPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/statistics"
                element={
                  <RequireAdmin>
                    <StatisticsPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/customization"
                element={
                  <RequireAdmin>
                    <CustomizationPage />
                  </RequireAdmin>
                }
              />
              <Route
                path="/audit-log"
                element={
                  <RequireAdmin>
                    <AuditLogPage />
                  </RequireAdmin>
                }
              />

              <Route path="*" element={<NotFoundPage />} />
            </Routes>
          </AppShell>
        </BrowserRouter>
      </LocalizationProvider>
    </ThemeProvider>
  );
}

export function App({ client = queryClient }: { client?: QueryClient } = {}) {
  return (
    <QueryClientProvider client={client}>
      <AppProvider>
        <ThemedApp />
      </AppProvider>
      {import.meta.env.DEV && import.meta.env.MODE !== "test" && (
        <ReactQueryDevtools initialIsOpen={false} />
      )}
    </QueryClientProvider>
  );
}
