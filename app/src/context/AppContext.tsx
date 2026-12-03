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
  courts: Court[];
  courtsLoading: boolean;
  customization: SystemCustomization;
  setUser: (user: SessionUser | null) => void;
  setCustomization: (customization: SystemCustomization) => void;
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
  const [user, setUser] = useState<SessionUser | null>(null);
  const [sessionLoading, setSessionLoading] = useState(true);
  const [courts, setCourts] = useState<Court[]>([]);
  const [courtsLoading, setCourtsLoading] = useState(true);
  const [customization, setCustomization] = useState<SystemCustomization>(DEFAULT_CUSTOMIZATION);
  const logoutPromiseRef = useRef<Promise<void> | null>(null);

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
        setUser(null);
        logoutPromiseRef.current = null;
      }
    })();
    logoutPromiseRef.current = pending;
    return pending;
  }, []);

  useEffect(() => {
    let active = true;

    async function loadInitial() {
      const [sessionResult, courtsResult, settingsResult] = await Promise.allSettled([
        api.getSession(),
        api.getCourts(),
        api.getSettings(),
      ]);

      if (!active) {
        return;
      }

      if (sessionResult.status === "fulfilled") {
        setUser(sessionResult.value);
      } else {
        setUser(null);
      }
      setSessionLoading(false);

      if (courtsResult.status === "fulfilled") {
        setCourts(courtsResult.value);
      }
      setCourtsLoading(false);

      if (settingsResult.status === "fulfilled") {
        setCustomization({
          system_name: settingsResult.value.system_name,
          primary_color: settingsResult.value.primary_color,
          secondary_color: settingsResult.value.secondary_color,
          logo_version: settingsResult.value.logo_version,
        });
      }
    }

    void loadInitial();

    return () => {
      active = false;
    };
  }, []);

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
        courts,
        courtsLoading,
        customization,
        setUser,
        setCustomization,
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
