import { Box, CircularProgress } from "@mui/material";
import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  Outlet,
  type RouterHistory,
} from "@tanstack/react-router";
import { TanStackRouterDevtools } from "@tanstack/react-router-devtools";
import { lazy, Suspense } from "react";
import { useTranslation } from "react-i18next";
import { AppShell } from "../components/AppShell";
import {
  HomeRedirect,
  RequireAdmin,
  RequireAuth,
  RequireCalendarAccess,
} from "../components/RouteGuards";
import { NotFoundPage } from "../pages/NotFoundPage";
import {
  calendarSearchValidator,
  editBookingSearchValidator,
  loginSearchValidator,
  tokenSearchValidator,
} from "./searchSchemas";

const ActivateAccountPage = lazy(() =>
  import("../pages/ActivateAccountPage").then((m) => ({ default: m.ActivateAccountPage })),
);
const AllBookingsPage = lazy(() =>
  import("../pages/AllBookingsPage").then((m) => ({ default: m.AllBookingsPage })),
);
const AuditLogPage = lazy(() =>
  import("../pages/AuditLogPage").then((m) => ({ default: m.AuditLogPage })),
);
const CalendarPage = lazy(() =>
  import("../pages/CalendarPage").then((m) => ({ default: m.CalendarPage })),
);
const ChangePasswordPage = lazy(() =>
  import("../pages/ChangePasswordPage").then((m) => ({ default: m.ChangePasswordPage })),
);
const CourtPage = lazy(() => import("../pages/CourtPage").then((m) => ({ default: m.CourtPage })));
const CourtsPage = lazy(() =>
  import("../pages/CourtsPage").then((m) => ({ default: m.CourtsPage })),
);
const CreateUserPage = lazy(() =>
  import("../pages/CreateUserPage").then((m) => ({ default: m.CreateUserPage })),
);
const CustomizationPage = lazy(() =>
  import("../pages/CustomizationPage").then((m) => ({ default: m.CustomizationPage })),
);
const EditBookingPage = lazy(() =>
  import("../pages/EditBookingPage").then((m) => ({ default: m.EditBookingPage })),
);
const ForgotPasswordPage = lazy(() =>
  import("../pages/ForgotPasswordPage").then((m) => ({ default: m.ForgotPasswordPage })),
);
const HelpPage = lazy(() => import("../pages/HelpPage").then((m) => ({ default: m.HelpPage })));
const LoginPage = lazy(() => import("../pages/LoginPage").then((m) => ({ default: m.LoginPage })));
const LogoutPage = lazy(() =>
  import("../pages/LogoutPage").then((m) => ({ default: m.LogoutPage })),
);
const MyBookingsPage = lazy(() =>
  import("../pages/MyBookingsPage").then((m) => ({ default: m.MyBookingsPage })),
);
const PrivacyPolicyPage = lazy(() =>
  import("../pages/PrivacyPolicyPage").then((m) => ({ default: m.PrivacyPolicyPage })),
);
const RequiredUserDetailsPage = lazy(() =>
  import("../pages/RequiredUserDetailsPage").then((m) => ({ default: m.RequiredUserDetailsPage })),
);
const ResetPasswordPage = lazy(() =>
  import("../pages/ResetPasswordPage").then((m) => ({ default: m.ResetPasswordPage })),
);
const SettingsPage = lazy(() =>
  import("../pages/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);
const SignUpPage = lazy(() =>
  import("../pages/SignUpPage").then((m) => ({ default: m.SignUpPage })),
);
const StatisticsPage = lazy(() =>
  import("../pages/StatisticsPage").then((m) => ({ default: m.StatisticsPage })),
);
const UserPage = lazy(() => import("../pages/UserPage").then((m) => ({ default: m.UserPage })));
const UsersPage = lazy(() => import("../pages/UsersPage").then((m) => ({ default: m.UsersPage })));

export interface AppRouterContext {
  queryClient: QueryClient;
}

function RouteFallback() {
  const { t } = useTranslation();
  return (
    <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 8 }}>
      <CircularProgress aria-label={t("common.loading")} />
    </Box>
  );
}

function RootLayout() {
  return (
    <AppShell>
      <Suspense fallback={<RouteFallback />}>
        <Outlet />
      </Suspense>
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

const privacyRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/privacy",
  component: PrivacyPolicyPage,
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
  privacyRoute,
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
