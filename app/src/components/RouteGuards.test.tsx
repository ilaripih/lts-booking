import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, useLocation, useSearch } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { AppProvider } from "../context/AppContext";
import {
  createTestQueryClient,
  createTestRouter,
  makeSettings,
  renderWithRoutes,
} from "../test/renderWithProviders";
import { RequireAdmin, RequireAuth, RequireCalendarAccess } from "./RouteGuards";

function LoginProbe() {
  const location = useLocation();
  const search = useSearch({ from: "/login" });
  return (
    <div>
      <div data-testid="login-href">{location.href}</div>
      <div data-testid="login-from">{search.from ?? ""}</div>
    </div>
  );
}

describe("RouteGuards", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("preserves the requested path in ?from when RequireAuth redirects to /login", async () => {
    renderWithRoutes(
      [
        {
          path: "/my-bookings",
          element: (
            <RequireAuth>
              <div>My bookings</div>
            </RequireAuth>
          ),
        },
        { path: "/login", element: <LoginProbe /> },
      ],
      { initialEntries: ["/my-bookings"], appContext: { user: null } },
    );

    expect(await screen.findByTestId("login-href")).toHaveTextContent("/login?from=%2Fmy-bookings");
    expect(screen.getByTestId("login-from")).toHaveTextContent("/my-bookings");
  });

  it("preserves ?from=%2Fmy-bookings after async session bootstrap resolves unauthenticated", async () => {
    vi.spyOn(api, "getSession").mockResolvedValue(null);
    vi.spyOn(api, "getSettings").mockResolvedValue(makeSettings({ public_calendar: false }));
    vi.spyOn(api, "getCourts").mockResolvedValue([]);

    const queryClient = createTestQueryClient();
    const router = createTestRouter(
      [
        {
          path: "/my-bookings",
          element: (
            <RequireAuth>
              <div>My bookings</div>
            </RequireAuth>
          ),
        },
        { path: "/login", element: <LoginProbe /> },
      ],
      ["/my-bookings"],
    );

    render(
      <QueryClientProvider client={queryClient}>
        <AppProvider>
          <RouterProvider router={router} />
        </AppProvider>
      </QueryClientProvider>,
    );

    expect(await screen.findByTestId("login-href")).toHaveTextContent("/login?from=%2Fmy-bookings");
    expect(screen.getByTestId("login-from")).toHaveTextContent("/my-bookings");
  });

  it("preserves calendar search params in ?from when private calendar redirects to /login", async () => {
    renderWithRoutes(
      [
        {
          path: "/calendar",
          element: (
            <RequireCalendarAccess>
              <div>Calendar</div>
            </RequireCalendarAccess>
          ),
        },
        { path: "/login", element: <LoginProbe /> },
      ],
      {
        initialEntries: ["/calendar?date=2026-12-05&group=Padel"],
        appContext: { user: null, publicCalendar: false },
      },
    );

    expect(await screen.findByTestId("login-from")).toHaveTextContent(
      "/calendar?date=2026-12-05&group=Padel",
    );
  });

  it("omits ?from when bare private /calendar redirects to /login", async () => {
    renderWithRoutes(
      [
        {
          path: "/calendar",
          element: (
            <RequireCalendarAccess>
              <div>Calendar</div>
            </RequireCalendarAccess>
          ),
        },
        { path: "/login", element: <LoginProbe /> },
      ],
      {
        initialEntries: ["/calendar"],
        appContext: { user: null, publicCalendar: false },
      },
    );

    expect(await screen.findByTestId("login-href")).toHaveTextContent("/login");
    expect(screen.getByTestId("login-from")).toHaveTextContent("");
  });

  it("preserves ?from for unauthenticated RequireAdmin and redirects non-admin users to /calendar", async () => {
    const first = renderWithRoutes(
      [
        {
          path: "/users",
          element: (
            <RequireAdmin>
              <div>Users</div>
            </RequireAdmin>
          ),
        },
        { path: "/login", element: <LoginProbe /> },
      ],
      { initialEntries: ["/users"], appContext: { user: null, isAdmin: false } },
    );

    expect(await screen.findByTestId("login-href")).toHaveTextContent("/login?from=%2Fusers");
    first.unmount();

    renderWithRoutes(
      [
        {
          path: "/users",
          element: (
            <RequireAdmin>
              <div>Users</div>
            </RequireAdmin>
          ),
        },
        { path: "/calendar", element: <div>Calendar destination</div> },
      ],
      {
        initialEntries: ["/users"],
        appContext: {
          user: {
            username: "matti",
            name: "Matti",
            email: "matti@example.fi",
            street_address: "Katu 1",
            postal_code: "53100",
            phone_number: "040",
            level: "user",
          },
          isAdmin: false,
        },
      },
    );

    expect(await screen.findByText("Calendar destination")).toBeInTheDocument();
  });
});
