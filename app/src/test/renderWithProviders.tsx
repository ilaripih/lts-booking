import { ThemeProvider } from "@mui/material";
import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import { render, type RenderOptions } from "@testing-library/react";
import { useState, type ReactElement, type ReactNode } from "react";
import { MemoryRouter, type InitialEntry } from "react-router";
import { vi } from "vitest";
import { createQueryClient } from "../api/queryClient";
import {
  AppContext,
  DEFAULT_CUSTOMIZATION,
  isAdminLevel,
  isOwnerLevel,
  type AppContextValue,
} from "../context/AppContext";
import { createAppTheme, theme as defaultTheme } from "../theme";
import type { SessionUser, Settings, SystemCustomization } from "../types/api";
import { FI_LOCALE_NAME } from "../utils/dateTime";

export interface TestRenderOptions extends Omit<RenderOptions, "wrapper"> {
  initialEntries?: InitialEntry[];
  appContext?: Partial<AppContextValue>;
  queryClient?: QueryClient;
}

export function createTestQueryClient(): QueryClient {
  return createQueryClient({
    queries: {
      retry: false,
      gcTime: 0,
    },
    mutations: {
      retry: false,
      gcTime: 0,
    },
  });
}

export function makeSettings(overrides?: Partial<Settings>): Settings {
  return {
    open_registration: true,
    public_calendar: false,
    groups: [],
    user_details: [],
    help_text: "",
    system_name: "",
    primary_color: "",
    secondary_color: "",
    logo_version: "",
    ...overrides,
  };
}

export function createMockAppContext(overrides?: Partial<AppContextValue>): AppContextValue {
  return {
    user: null,
    isAdmin: false,
    isOwner: false,
    sessionLoading: false,
    settingsLoading: false,
    publicCalendar: false,
    courts: [],
    courtsLoading: false,
    customization: { ...DEFAULT_CUSTOMIZATION },
    setUser: vi.fn(),
    setCustomization: vi.fn(),
    setPublicCalendar: vi.fn(),
    refreshSession: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
    refreshCourts: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
    refreshCustomization: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
    logout: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
    ...overrides,
  };
}

function StatefulTestAppProvider({
  initial,
  children,
}: {
  initial: AppContextValue;
  children: ReactNode;
}) {
  const [user, setUserState] = useState<SessionUser | null>(initial.user);
  const [customization, setCustomizationState] = useState<SystemCustomization>(
    initial.customization,
  );
  const [publicCalendar, setPublicCalendarState] = useState<boolean>(initial.publicCalendar);

  const value: AppContextValue = {
    ...initial,
    user,
    isAdmin: initial.isAdmin || initial.isOwner || isAdminLevel(user?.level),
    isOwner: initial.isOwner || isOwnerLevel(user?.level),
    publicCalendar,
    customization,
    setUser: (next) => {
      initial.setUser(next);
      setUserState(next);
    },
    setCustomization: (next) => {
      initial.setCustomization(next);
      setCustomizationState(next);
    },
    setPublicCalendar: (next) => {
      initial.setPublicCalendar(next);
      setPublicCalendarState(next);
    },
  };

  const dynamicTheme =
    customization.primary_color || customization.secondary_color
      ? createAppTheme({
          primaryColor: customization.primary_color,
          secondaryColor: customization.secondary_color,
        })
      : defaultTheme;

  return (
    <ThemeProvider theme={dynamicTheme}>
      <AppContext value={value}>{children}</AppContext>
    </ThemeProvider>
  );
}

export function renderWithProviders(ui: ReactElement, options: TestRenderOptions = {}) {
  const {
    initialEntries = ["/"],
    appContext,
    queryClient = createTestQueryClient(),
    ...renderOptions
  } = options;
  const ctxValue = createMockAppContext(appContext);

  const result = render(ui, {
    wrapper: ({ children }) => (
      <QueryClientProvider client={queryClient}>
        <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={FI_LOCALE_NAME}>
          <StatefulTestAppProvider initial={ctxValue}>
            <MemoryRouter initialEntries={initialEntries}>{children}</MemoryRouter>
          </StatefulTestAppProvider>
        </LocalizationProvider>
      </QueryClientProvider>
    ),
    ...renderOptions,
  });

  return { ...result, appContext: ctxValue, queryClient };
}
