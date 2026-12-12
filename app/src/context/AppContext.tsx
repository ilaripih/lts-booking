import { createContext, useCallback, useContext, useEffect, useRef, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { api, getLogoUrl } from "../api/client";
import {
  clearUserScopedQueries,
  patchSettingsCache,
  sessionQueryOptions,
  useCourtsQuery,
  useSessionQuery,
  useSettingsQuery,
} from "../api/queries/core";
import { queryKeys } from "../api/queryKeys";
import { DEFAULT_PRIMARY_COLOR, HEX_COLOR_PATTERN } from "../theme";
import type { Court, SessionUser, SystemCustomization } from "../types/api";

const EMPTY_COURTS: Court[] = [];

export const DEFAULT_CUSTOMIZATION: SystemCustomization = {
  system_name: "",
  primary_color: "",
  secondary_color: "",
  logo_version: "",
};

export function isAdminLevel(level: string | undefined): boolean {
  return level === "admin" || level === "owner";
}

export function isOwnerLevel(level: string | undefined): boolean {
  return level === "owner";
}

export interface AppContextValue {
  user: SessionUser | null;
  isAdmin: boolean;
  isOwner: boolean;
  sessionLoading: boolean;
  settingsLoading: boolean;
  publicCalendar: boolean;
  courts: Court[];
  courtsLoading: boolean;
  customization: SystemCustomization;
  setUser: (user: SessionUser | null) => void;
  setCustomization: (customization: SystemCustomization) => void;
  setPublicCalendar: (publicCalendar: boolean) => void;
  refreshSession: () => Promise<void>;
  refreshCourts: () => Promise<void>;
  refreshCustomization: () => Promise<void>;
  logout: () => Promise<void>;
}

export const AppContext = createContext<AppContextValue | null>(null);

function syncDocumentMetadata(customization: SystemCustomization, defaultTitle: string): void {
  const title = customization.system_name || defaultTitle;
  document.title = title;

  const logoUrl = getLogoUrl(customization.logo_version);
  let iconLink = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
  if (!iconLink) {
    iconLink = document.createElement("link");
    iconLink.rel = "icon";
    document.head.appendChild(iconLink);
  }
  iconLink.href = logoUrl ?? "/favicon.ico";

  const themeColor = HEX_COLOR_PATTERN.test(customization.primary_color)
    ? customization.primary_color
    : DEFAULT_PRIMARY_COLOR;
  let themeColorMeta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (!themeColorMeta) {
    themeColorMeta = document.createElement("meta");
    themeColorMeta.name = "theme-color";
    document.head.appendChild(themeColorMeta);
  }
  themeColorMeta.content = themeColor;
}

export function AppProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const logoutPromiseRef = useRef<Promise<void> | null>(null);

  const sessionQuery = useSessionQuery();
  const settingsQuery = useSettingsQuery();

  const user = sessionQuery.data ?? null;
  const sessionLoading = sessionQuery.isPending;
  const settingsLoading = settingsQuery.isPending;
  const publicCalendar = settingsQuery.data?.public_calendar ?? false;
  const customization: SystemCustomization = settingsQuery.data
    ? {
        system_name: settingsQuery.data.system_name,
        primary_color: settingsQuery.data.primary_color,
        secondary_color: settingsQuery.data.secondary_color,
        logo_version: settingsQuery.data.logo_version,
      }
    : DEFAULT_CUSTOMIZATION;

  const canAccessCalendar = Boolean(user || publicCalendar);
  const courtsQuery = useCourtsQuery(canAccessCalendar);
  const courts = canAccessCalendar ? (courtsQuery.data ?? EMPTY_COURTS) : EMPTY_COURTS;
  const courtsLoading = canAccessCalendar ? courtsQuery.isPending : false;

  const setUser = useCallback(
    (nextUser: SessionUser | null) => {
      if (!nextUser) {
        clearUserScopedQueries(queryClient);
        return;
      }
      const prevUser = queryClient.getQueryData<SessionUser | null>(queryKeys.session);
      if (prevUser && prevUser.username !== nextUser.username) {
        clearUserScopedQueries(queryClient);
      } else {
        void queryClient.cancelQueries({ queryKey: queryKeys.session }, { revert: false });
      }
      queryClient.setQueryData<SessionUser | null>(queryKeys.session, nextUser);
    },
    [queryClient],
  );

  const setCustomization = useCallback(
    (nextCustomization: SystemCustomization) => {
      patchSettingsCache(queryClient, {
        system_name: nextCustomization.system_name,
        primary_color: nextCustomization.primary_color,
        secondary_color: nextCustomization.secondary_color,
        logo_version: nextCustomization.logo_version,
      });
    },
    [queryClient],
  );

  const setPublicCalendar = useCallback(
    (nextPublicCalendar: boolean) => {
      patchSettingsCache(queryClient, { public_calendar: nextPublicCalendar });
      if (!nextPublicCalendar && !queryClient.getQueryData<SessionUser | null>(queryKeys.session)) {
        queryClient.removeQueries({ queryKey: queryKeys.courts });
      }
    },
    [queryClient],
  );

  const refreshSession = useCallback(async () => {
    try {
      const sessionUser = await queryClient.fetchQuery({
        ...sessionQueryOptions(),
        staleTime: 0,
      });
      if (!sessionUser) {
        clearUserScopedQueries(queryClient);
      }
    } catch {
      clearUserScopedQueries(queryClient);
    }
  }, [queryClient]);

  const refreshCourts = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey: queryKeys.courts });
  }, [queryClient]);

  const refreshCustomization = useCallback(async () => {
    await queryClient.invalidateQueries({ queryKey: queryKeys.settings });
  }, [queryClient]);

  const logout = useCallback(async () => {
    if (logoutPromiseRef.current) {
      return logoutPromiseRef.current;
    }
    const pending = (async () => {
      try {
        await api.logout();
      } finally {
        clearUserScopedQueries(queryClient);
        logoutPromiseRef.current = null;
      }
    })();
    logoutPromiseRef.current = pending;
    return pending;
  }, [queryClient]);

  const { t } = useTranslation();
  const defaultTitle = t("nav.appTitle");

  useEffect(() => {
    syncDocumentMetadata(
      {
        system_name: customization.system_name,
        primary_color: customization.primary_color,
        secondary_color: customization.secondary_color,
        logo_version: customization.logo_version,
      },
      defaultTitle,
    );
  }, [
    customization.system_name,
    customization.primary_color,
    customization.secondary_color,
    customization.logo_version,
    defaultTitle,
  ]);

  const isAdmin = isAdminLevel(user?.level);
  const isOwner = isOwnerLevel(user?.level);

  return (
    <AppContext
      value={{
        user,
        isAdmin,
        isOwner,
        sessionLoading,
        settingsLoading,
        publicCalendar,
        courts,
        courtsLoading,
        customization,
        setUser,
        setCustomization,
        setPublicCalendar,
        refreshSession,
        refreshCourts,
        refreshCustomization,
        logout,
      }}
    >
      {children}
    </AppContext>
  );
}

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) {
    throw new Error("useApp must be used inside AppProvider");
  }
  return ctx;
}
