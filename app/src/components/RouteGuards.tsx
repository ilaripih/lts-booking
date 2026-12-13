import { Box, CircularProgress } from "@mui/material";
import { Navigate, useLocation } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useApp } from "../context/AppContext";
import { isSafeLoginRedirect } from "../router/searchSchemas";

function CenteredLoader() {
  const { t } = useTranslation();
  return (
    <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 8 }}>
      <CircularProgress aria-label={t("common.loading")} />
    </Box>
  );
}

function buildLoginRedirectSearch(pathname: string, searchStr: string): { from?: string } {
  const fullPath = `${pathname}${searchStr}`;
  if (fullPath === "/calendar" || !isSafeLoginRedirect(fullPath)) {
    return {};
  }
  return { from: fullPath };
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, sessionLoading } = useApp();
  const location = useLocation();

  if (sessionLoading) {
    return <CenteredLoader />;
  }
  if (!user) {
    return (
      <Navigate
        to="/login"
        search={buildLoginRedirectSearch(location.pathname, location.searchStr)}
        replace
      />
    );
  }
  return <>{children}</>;
}

export function HomeRedirect() {
  const { user, publicCalendar, sessionLoading, settingsLoading } = useApp();

  if (sessionLoading || settingsLoading) {
    return <CenteredLoader />;
  }
  return <Navigate to={user || publicCalendar ? "/calendar" : "/login"} replace />;
}

export function RequireCalendarAccess({ children }: { children: ReactNode }) {
  const { user, publicCalendar, sessionLoading, settingsLoading } = useApp();
  const location = useLocation();

  if (sessionLoading || settingsLoading) {
    return <CenteredLoader />;
  }
  if (!user && !publicCalendar) {
    return (
      <Navigate
        to="/login"
        search={buildLoginRedirectSearch(location.pathname, location.searchStr)}
        replace
      />
    );
  }
  return <>{children}</>;
}

export function RequireAdmin({ children }: { children: ReactNode }) {
  const { user, isAdmin, sessionLoading } = useApp();
  const location = useLocation();

  if (sessionLoading) {
    return <CenteredLoader />;
  }
  if (!user) {
    return (
      <Navigate
        to="/login"
        search={buildLoginRedirectSearch(location.pathname, location.searchStr)}
        replace
      />
    );
  }
  if (!isAdmin) {
    return <Navigate to="/calendar" replace />;
  }
  return <>{children}</>;
}
