import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "../api/client";
import type { Court, SessionUser } from "../types/api";

export interface AppContextValue {
  user: SessionUser | null;
  isAdmin: boolean;
  sessionLoading: boolean;
  courts: Court[];
  courtsLoading: boolean;
  setUser: (user: SessionUser | null) => void;
  refreshSession: () => Promise<void>;
  refreshCourts: () => Promise<void>;
  logout: () => Promise<void>;
}

export const AppContext = createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [sessionLoading, setSessionLoading] = useState(true);
  const [courts, setCourts] = useState<Court[]>([]);
  const [courtsLoading, setCourtsLoading] = useState(true);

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

  async function logout() {
    try {
      await api.logout();
    } finally {
      setUser(null);
    }
  }

  useEffect(() => {
    let active = true;

    async function loadInitial() {
      const [sessionResult, courtsResult] = await Promise.allSettled([
        api.getSession(),
        api.getCourts(),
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
    }

    void loadInitial();

    return () => {
      active = false;
    };
  }, []);

  const isAdmin = user?.level === "admin";

  return (
    <AppContext
      value={{
        user,
        isAdmin,
        sessionLoading,
        courts,
        courtsLoading,
        setUser,
        refreshSession,
        refreshCourts,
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
