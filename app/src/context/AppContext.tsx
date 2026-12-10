import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useTranslation } from "react-i18next";
import { api, getLogoUrl } from "../api/client";
import { DEFAULT_PRIMARY_COLOR, HEX_COLOR_PATTERN } from "../theme";
import type { Court, SessionUser, SystemCustomization } from "../types/api";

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
  const [user, setUserState] = useState<SessionUser | null>(null);
  const [sessionLoading, setSessionLoading] = useState(true);
  const [settingsLoading, setSettingsLoading] = useState(true);
  const [publicCalendar, setPublicCalendarState] = useState(false);
  const [courts, setCourts] = useState<Court[]>([]);
  const [courtsLoading, setCourtsLoading] = useState(true);
  const [customization, setCustomization] = useState<SystemCustomization>(DEFAULT_CUSTOMIZATION);
  const logoutPromiseRef = useRef<Promise<void> | null>(null);

  const canAccessCalendar = Boolean(user || publicCalendar);

  const setUser = useCallback(
    (nextUser: SessionUser | null) => {
      if (nextUser && !user && !publicCalendar) {
        setCourtsLoading(true);
      } else if (!nextUser && !publicCalendar) {
        setCourts([]);
        setCourtsLoading(false);
      }
      setUserState(nextUser);
    },
    [user, publicCalendar],
  );

  const setPublicCalendar = useCallback(
    (nextPublicCalendar: boolean) => {
      if (nextPublicCalendar && !user && !publicCalendar) {
        setCourtsLoading(true);
      } else if (!nextPublicCalendar && !user) {
        setCourts([]);
        setCourtsLoading(false);
      }
      setPublicCalendarState(nextPublicCalendar);
    },
    [user, publicCalendar],
  );

  async function refreshSession() {
    try {
      const sessionUser = await api.getSession();
      setUser(sessionUser);
    } catch {
      setUser(null);
    } finally {
      setSessionLoading(false);
    }
  }

  async function refreshCourts() {
    try {
      const list = await api.getCourts();
      setCourts(list);
    } catch {
      // Keep previous courts state if fetch fails temporarily.
    } finally {
      setCourtsLoading(false);
    }
  }

  async function refreshCustomization() {
    try {
      const settings = await api.getSettings();
      setPublicCalendar(settings.public_calendar);
      setCustomization({
        system_name: settings.system_name,
        primary_color: settings.primary_color,
        secondary_color: settings.secondary_color,
        logo_version: settings.logo_version,
      });
    } catch {
      // Keep previous customization state if fetch fails temporarily.
    }
  }

  const logout = useCallback(async () => {
    if (logoutPromiseRef.current) {
      return logoutPromiseRef.current;
    }
    const pending = (async () => {
      try {
        await api.logout();
      } finally {
        setUserState(null);
        logoutPromiseRef.current = null;
      }
    })();
    logoutPromiseRef.current = pending;
    return pending;
  }, []);

  useEffect(() => {
    let active = true;

    async function loadInitial() {
      const [sessionResult, settingsResult] = await Promise.allSettled([
        api.getSession(),
        api.getSettings(),
      ]);

      if (!active) {
        return;
      }

      const nextUser = sessionResult.status === "fulfilled" ? sessionResult.value : null;
      setUserState(nextUser);
      setSessionLoading(false);

      let nextPublicCalendar = false;
      if (settingsResult.status === "fulfilled") {
        nextPublicCalendar = settingsResult.value.public_calendar;
        setPublicCalendarState(nextPublicCalendar);
        setCustomization({
          system_name: settingsResult.value.system_name,
          primary_color: settingsResult.value.primary_color,
          secondary_color: settingsResult.value.secondary_color,
          logo_version: settingsResult.value.logo_version,
        });
      }
      setSettingsLoading(false);

      if (!nextUser && !nextPublicCalendar) {
        setCourts([]);
        setCourtsLoading(false);
      }
    }

    void loadInitial();

    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (sessionLoading || settingsLoading || !canAccessCalendar) {
      return undefined;
    }

    let active = true;

    async function loadCourts() {
      try {
        const list = await api.getCourts();
        if (active) {
          setCourts(list);
        }
      } catch {
        // Keep previous courts state if fetch fails temporarily.
      } finally {
        if (active) {
          setCourtsLoading(false);
        }
      }
    }

    void loadCourts();

    return () => {
      active = false;
    };
  }, [canAccessCalendar, sessionLoading, settingsLoading]);

  const { t } = useTranslation();
  const defaultTitle = t("nav.appTitle");

  useEffect(() => {
    syncDocumentMetadata(customization, defaultTitle);
  }, [customization, defaultTitle]);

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
        courts: canAccessCalendar ? courts : [],
        courtsLoading: canAccessCalendar ? courtsLoading : false,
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
