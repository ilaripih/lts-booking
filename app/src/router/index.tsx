import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  Outlet,
  type RouterHistory,
} from "@tanstack/react-router";
import { TanStackRouterDevtools } from "@tanstack/react-router-devtools";
import { AppShell } from "../components/AppShell";
import {
  HomeRedirect,
  RequireAdmin,
  RequireAuth,
  RequireCalendarAccess,
} from "../components/RouteGuards";
import { ActivateAccountPage } from "../pages/ActivateAccountPage";
import { AllBookingsPage } from "../pages/AllBookingsPage";
import { AuditLogPage } from "../pages/AuditLogPage";
import { CalendarPage } from "../pages/CalendarPage";
import { ChangePasswordPage } from "../pages/ChangePasswordPage";
import { CourtPage } from "../pages/CourtPage";
import { CourtsPage } from "../pages/CourtsPage";
import { CreateUserPage } from "../pages/CreateUserPage";
import { CustomizationPage } from "../pages/CustomizationPage";
import { EditBookingPage } from "../pages/EditBookingPage";
import { ForgotPasswordPage } from "../pages/ForgotPasswordPage";
import { HelpPage } from "../pages/HelpPage";
import { LoginPage } from "../pages/LoginPage";
import { LogoutPage } from "../pages/LogoutPage";
import { MyBookingsPage } from "../pages/MyBookingsPage";
import { NotFoundPage } from "../pages/NotFoundPage";
import { RequiredUserDetailsPage } from "../pages/RequiredUserDetailsPage";
import { ResetPasswordPage } from "../pages/ResetPasswordPage";
import { SettingsPage } from "../pages/SettingsPage";
import { SignUpPage } from "../pages/SignUpPage";
import { StatisticsPage } from "../pages/StatisticsPage";
import { UserPage } from "../pages/UserPage";
import { UsersPage } from "../pages/UsersPage";
import {
  calendarSearchValidator,
  editBookingSearchValidator,
  loginSearchValidator,
  tokenSearchValidator,
} from "./searchSchemas";

export interface AppRouterContext {
  queryClient: QueryClient;
}

function RootLayout() {
  return (
    <AppShell>
      <Outlet />
      {import.meta.env.DEV && import.meta.env.MODE !== "test" && (
        <TanStackRouterDevtools position="bottom-left" />
      )}
    </AppShell>
  );
}

const rootRoute = createRootRouteWithContext<AppRouterContext>()({
  component: RootLayout,
  notFoundComponent: NotFoundPage,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: HomeRedirect,
});

const calendarRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/calendar",
  validateSearch: calendarSearchValidator,
  component: function CalendarRouteComponent() {
    return (
      <RequireCalendarAccess>
        <CalendarPage />
      </RequireCalendarAccess>
    );
  },
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  validateSearch: loginSearchValidator,
  component: LoginPage,
});

const signUpRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/signup",
  component: SignUpPage,
});

const activateRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/activate",
  validateSearch: tokenSearchValidator,
  component: ActivateAccountPage,
});

const forgotPasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/forgot-password",
  component: ForgotPasswordPage,
});

const resetPasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/reset-password",
  validateSearch: tokenSearchValidator,
  component: ResetPasswordPage,
});

const logoutRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/logout",
  component: LogoutPage,
});

const helpRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/help",
  component: HelpPage,
});

const editBookingRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/edit-booking/$bookingId",
  validateSearch: editBookingSearchValidator,
  component: function EditBookingRouteComponent() {
    return (
      <RequireAuth>
        <EditBookingPage />
      </RequireAuth>
    );
  },
});

const myBookingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/my-bookings",
  component: function MyBookingsRouteComponent() {
    return (
      <RequireAuth>
        <MyBookingsPage />
      </RequireAuth>
    );
  },
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings",
  component: function SettingsRouteComponent() {
    return (
      <RequireAuth>
        <SettingsPage />
      </RequireAuth>
    );
  },
});

const settingsUserRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings/$username",
  component: function SettingsUserRouteComponent() {
    return (
      <RequireAuth>
        <SettingsPage />
      </RequireAuth>
    );
  },
});

const changePasswordRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/change-password",
  component: function ChangePasswordRouteComponent() {
    return (
      <RequireAuth>
        <ChangePasswordPage />
      </RequireAuth>
    );
  },
});

const courtsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/courts",
  component: function CourtsRouteComponent() {
    return (
      <RequireAdmin>
        <CourtsPage />
      </RequireAdmin>
    );
  },
});

const courtRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/court/$courtId",
  component: function CourtRouteComponent() {
    return (
      <RequireAdmin>
        <CourtPage />
      </RequireAdmin>
    );
  },
});

const usersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/users",
  component: function UsersRouteComponent() {
    return (
      <RequireAdmin>
        <UsersPage />
      </RequireAdmin>
    );
  },
});

const userRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/user/$username",
  component: function UserRouteComponent() {
    return (
      <RequireAdmin>
        <UserPage />
      </RequireAdmin>
    );
  },
});

const createUserRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/create-user",
  component: function CreateUserRouteComponent() {
    return (
      <RequireAdmin>
        <CreateUserPage />
      </RequireAdmin>
    );
  },
});

const requiredUserDetailsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/required-user-details",
  component: function RequiredUserDetailsRouteComponent() {
    return (
      <RequireAdmin>
        <RequiredUserDetailsPage />
      </RequireAdmin>
    );
  },
});

const allBookingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/all-bookings",
  component: function AllBookingsRouteComponent() {
    return (
      <RequireAdmin>
        <AllBookingsPage />
      </RequireAdmin>
    );
  },
});

const statisticsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/statistics",
  component: function StatisticsRouteComponent() {
    return (
      <RequireAdmin>
        <StatisticsPage />
      </RequireAdmin>
    );
  },
});

const customizationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/customization",
  component: function CustomizationRouteComponent() {
    return (
      <RequireAdmin>
        <CustomizationPage />
      </RequireAdmin>
    );
  },
});

const auditLogRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/audit-log",
  component: function AuditLogRouteComponent() {
    return (
      <RequireAdmin>
        <AuditLogPage />
      </RequireAdmin>
    );
  },
});

export const routeTree = rootRoute.addChildren([
  indexRoute,
  calendarRoute,
  loginRoute,
  signUpRoute,
  activateRoute,
  forgotPasswordRoute,
  resetPasswordRoute,
  logoutRoute,
  helpRoute,
  editBookingRoute,
  myBookingsRoute,
  settingsRoute,
  settingsUserRoute,
  changePasswordRoute,
  courtsRoute,
  courtRoute,
  usersRoute,
  userRoute,
  createUserRoute,
  requiredUserDetailsRoute,
  allBookingsRoute,
  statisticsRoute,
  customizationRoute,
  auditLogRoute,
]);

export function createAppRouter(options: { queryClient: QueryClient; history?: RouterHistory }) {
  return createRouter({
    routeTree,
    context: {
      queryClient: options.queryClient,
    },
    history: options.history,
    defaultNotFoundComponent: NotFoundPage,
  });
}

export type AppRouter = ReturnType<typeof createAppRouter>;

declare module "@tanstack/react-router" {
  interface Register {
    router: AppRouter;
  }
}
