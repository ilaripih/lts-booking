import { ThemeProvider } from "@mui/material";
import { AdapterDayjs } from "@mui/x-date-pickers/AdapterDayjs";
import { LocalizationProvider } from "@mui/x-date-pickers/LocalizationProvider";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
  type AnyRoute,
  type AnyRouter,
} from "@tanstack/react-router";
import { render, type RenderOptions } from "@testing-library/react";
import { useState, type ReactElement, type ReactNode } from "react";
import { vi } from "vitest";
import { createQueryClient } from "../api/queryClient";
import {
  AppContext,
  DEFAULT_CUSTOMIZATION,
  isAdminLevel,
  isOwnerLevel,
  type AppContextValue,
} from "../context/AppContext";
import {
  calendarSearchValidator,
  editBookingSearchValidator,
  loginSearchValidator,
  tokenSearchValidator,
} from "../router/searchSchemas";
import { createAppTheme, theme as defaultTheme } from "../theme";
import type { SessionUser, Settings } from "../types/api";
import { FI_LOCALE_NAME } from "../utils/dateTime";

export interface TestRouteDefinition {
  path: string;
  element: ReactNode;
}

export interface TestRenderOptions extends Omit<RenderOptions, "wrapper"> {
  initialEntries?: string[];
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
    privacy_policy: {},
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
    isAdmin: initial.isAdmin || initial.isOwner || isAdminLevel(user?.level),
    isOwner: initial.isOwner || isOwnerLevel(user?.level),
    setUser: (next) => {
      initial.setUser(next);
      setUserState(next);
    },
  };

  const dynamicTheme =
    initial.customization.primary_color || initial.customization.secondary_color
      ? createAppTheme({
          primaryColor: initial.customization.primary_color,
          secondaryColor: initial.customization.secondary_color,
        })
      : defaultTheme;

  return (
    <ThemeProvider theme={dynamicTheme}>
      <AppContext value={value}>{children}</AppContext>
    </ThemeProvider>
  );
}

function getSearchValidatorForPath(path: string) {
  switch (path) {
    case "/calendar":
      return calendarSearchValidator;
    case "/login":
      return loginSearchValidator;
    case "/activate":
    case "/reset-password":
      return tokenSearchValidator;
    case "/edit-booking/$bookingId":
      return editBookingSearchValidator;
    default:
      return undefined;
  }
}

export function createTestRouter(
  routes: TestRouteDefinition[],
  initialEntries: string[] = ["/"],
  rootComponent?: () => ReactNode,
): AnyRouter {
  const rootRoute = createRootRoute({
    component: rootComponent ?? (() => <Outlet />),
  });

  const childRoutes: AnyRoute[] = routes.map(({ path, element }) => {
    const validateSearch = getSearchValidatorForPath(path);
    return createRoute({
      getParentRoute: () => rootRoute,
      path,
      ...(validateSearch ? { validateSearch } : {}),
      component: () => <>{element}</>,
    });
  });

  const routeTree = rootRoute.addChildren(childRoutes);
  const history = createMemoryHistory({ initialEntries });

  return createRouter({
    routeTree,
    history,
    defaultPendingMinMs: 0,
  });
}

export function renderWithRoutes(routes: TestRouteDefinition[], options: TestRenderOptions = {}) {
  const {
    initialEntries = ["/"],
    appContext,
    queryClient = createTestQueryClient(),
    ...renderOptions
  } = options;
  const ctxValue = createMockAppContext(appContext);
  const router = createTestRouter(routes, initialEntries);

  const result = render(<RouterProvider router={router} />, {
    wrapper: ({ children }) => (
      <QueryClientProvider client={queryClient}>
        <LocalizationProvider dateAdapter={AdapterDayjs} adapterLocale={FI_LOCALE_NAME}>
          <StatefulTestAppProvider initial={ctxValue}>{children}</StatefulTestAppProvider>
        </LocalizationProvider>
      </QueryClientProvider>
    ),
    ...renderOptions,
  });

  return { ...result, appContext: ctxValue, queryClient, router };
}

export function renderWithProviders(ui: ReactElement, options: TestRenderOptions = {}) {
  const { initialEntries = ["/"], ...rest } = options;
  const activeEntry = initialEntries[initialEntries.length - 1] ?? "/";
  const pathname = activeEntry.split(/[?#]/, 1)[0] || "/";
  return renderWithRoutes([{ path: pathname, element: ui }], {
    initialEntries,
    ...rest,
  });
}
