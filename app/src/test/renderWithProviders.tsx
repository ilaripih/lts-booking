import { ThemeProvider } from "@mui/material";
import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { render, type RenderOptions } from "@testing-library/react";
import { useState, type ReactElement, type ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { vi } from "vitest";
import { AppContext, type AppContextValue } from "../context/AppContext";
import { theme } from "../theme";
import type { SessionUser } from "../types/api";
import { FI_LOCALE_NAME } from "../utils/dateTime";

export interface TestRenderOptions extends Omit<RenderOptions, "wrapper"> {
  initialEntries?: string[];
  appContext?: Partial<AppContextValue>;
}

export function createMockAppContext(overrides?: Partial<AppContextValue>): AppContextValue {
  return {
    user: null,
    isAdmin: false,
    sessionLoading: false,
    courts: [],
    courtsLoading: false,
    setUser: vi.fn(),
    refreshSession: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
    refreshCourts: vi.fn<() => Promise<void>>().mockResolvedValue(undefined),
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

  const value: AppContextValue = {
    ...initial,
    user,
    isAdmin: initial.isAdmin || user?.level === "admin",
    setUser: (next) => {
      initial.setUser(next);
      setUserState(next);
    },
  };

  return <AppContext value={value}>{children}</AppContext>;
}

export function renderWithProviders(ui: ReactElement, options: TestRenderOptions = {}) {
  const { initialEntries = ["/"], appContext, ...renderOptions } = options;
  const ctxValue = createMockAppContext(appContext);

  const result = render(ui, {
    wrapper: ({ children }) => (
      <ThemeProvider theme={theme}>
        <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={FI_LOCALE_NAME}>
          <StatefulTestAppProvider initial={ctxValue}>
            <MemoryRouter initialEntries={initialEntries}>{children}</MemoryRouter>
          </StatefulTestAppProvider>
        </LocalizationProvider>
      </ThemeProvider>
    ),
    ...renderOptions,
  });

  return { ...result, appContext: ctxValue };
}
