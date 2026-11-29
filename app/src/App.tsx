import { Card, CardContent, CssBaseline, ThemeProvider, Typography } from "@mui/material";
import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { AppShell } from "./components/AppShell";
import { RequireAdmin, RequireAuth } from "./components/RouteGuards";
import { AppProvider } from "./context/AppContext";
import { ChangePasswordPage } from "./pages/ChangePasswordPage";
import { HelpPage } from "./pages/HelpPage";
import { LoginPage } from "./pages/LoginPage";
import { LogoutPage } from "./pages/LogoutPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { SettingsPage } from "./pages/SettingsPage";
import { theme } from "./theme";
import { FI_LOCALE_NAME } from "./utils/dateTime";

function PlaceholderPage({ title }: { title: string }) {
  return (
    <Card>
      <CardContent>
        <Typography variant="h1">{title}</Typography>
      </CardContent>
    </Card>
  );
}

export function App() {
  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={FI_LOCALE_NAME}>
        <AppProvider>
          <BrowserRouter>
            <AppShell>
              <Routes>
                <Route path="/" element={<Navigate to="/calendar" replace />} />
                <Route path="/calendar" element={<PlaceholderPage title="Kalenteri" />} />
                <Route path="/login" element={<LoginPage />} />
                <Route path="/logout" element={<LogoutPage />} />
                <Route path="/help" element={<HelpPage />} />

                <Route
                  path="/book/:courtId/:date/:timeBegin"
                  element={
                    <RequireAuth>
                      <PlaceholderPage title="Varaa kohde" />
                    </RequireAuth>
                  }
                />
                <Route
                  path="/edit-booking/:bookingId"
                  element={
                    <RequireAuth>
                      <PlaceholderPage title="Varauksen tiedot" />
                    </RequireAuth>
                  }
                />
                <Route
                  path="/my-bookings"
                  element={
                    <RequireAuth>
                      <PlaceholderPage title="Omat varaukset" />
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
                      <PlaceholderPage title="Kohteet" />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/court/:courtId"
                  element={
                    <RequireAdmin>
                      <PlaceholderPage title="Kohde" />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/users"
                  element={
                    <RequireAdmin>
                      <PlaceholderPage title="Käyttäjät" />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/user/:username"
                  element={
                    <RequireAdmin>
                      <PlaceholderPage title="Käyttäjän tiedot" />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/create-user"
                  element={
                    <RequireAdmin>
                      <PlaceholderPage title="Luo käyttäjä" />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/required-user-details"
                  element={
                    <RequireAdmin>
                      <PlaceholderPage title="Pakolliset käyttäjätiedot" />
                    </RequireAdmin>
                  }
                />
                <Route
                  path="/all-bookings"
                  element={
                    <RequireAdmin>
                      <PlaceholderPage title="Kaikki varaukset" />
                    </RequireAdmin>
                  }
                />

                <Route path="*" element={<NotFoundPage />} />
              </Routes>
            </AppShell>
          </BrowserRouter>
        </AppProvider>
      </LocalizationProvider>
    </ThemeProvider>
  );
}
