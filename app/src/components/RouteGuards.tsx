import { Box, CircularProgress } from "@mui/material";
import { Navigate, useRouter } from "@tanstack/react-router";
import { useEffect, useRef, type ReactNode } from "react";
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

/**
 * Redirects to `/login` once on mount using the current resolved location.
 *
 * Avoids subscribing to `useLocation()` (which reflects the live pending location),
 * otherwise starting the `/login?from=...` transition would re-render the guard with
 * `pathname === "/login"` before unmount and trigger a second redirect without `from`.
 */
function RedirectToLogin() {
  const router = useRouter();
  const redirectedRef = useRef(false);

  useEffect(() => {
    if (redirectedRef.current) {
      return;
    }
    redirectedRef.current = true;
    const currentLocation = router.state.resolvedLocation ?? router.state.location;
    void router.navigate({
      to: "/login",
      search: buildLoginRedirectSearch(currentLocation.pathname, currentLocation.searchStr),
      replace: true,
    });
  }, [router]);

  return null;
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, sessionLoading } = useApp();

  if (sessionLoading) {
    return <CenteredLoader />;
  }
  if (!user) {
    return <RedirectToLogin />;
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

  if (sessionLoading || settingsLoading) {
    return <CenteredLoader />;
  }
  if (!user && !publicCalendar) {
    return <RedirectToLogin />;
  }
  return <>{children}</>;
}

export function RequireAdmin({ children }: { children: ReactNode }) {
  const { user, isAdmin, sessionLoading } = useApp();

  if (sessionLoading) {
    return <CenteredLoader />;
  }
  if (!user) {
    return <RedirectToLogin />;
  }
  if (!isAdmin) {
    return <Navigate to="/calendar" replace />;
  }
  return <>{children}</>;
}
