import BarChartIcon from "@mui/icons-material/BarChart";
import CalendarMonthIcon from "@mui/icons-material/CalendarMonth";
import EventNoteIcon from "@mui/icons-material/EventNote";
import HelpCenterOutlinedIcon from "@mui/icons-material/HelpCenterOutlined";
import HistoryIcon from "@mui/icons-material/History";
import LanguageIcon from "@mui/icons-material/Language";
import ListAltIcon from "@mui/icons-material/ListAlt";
import LoginIcon from "@mui/icons-material/Login";
import LogoutIcon from "@mui/icons-material/Logout";
import ManageAccountsIcon from "@mui/icons-material/ManageAccounts";
import MenuIcon from "@mui/icons-material/Menu";
import PaletteIcon from "@mui/icons-material/Palette";
import PeopleIcon from "@mui/icons-material/People";
import PrivacyTipOutlinedIcon from "@mui/icons-material/PrivacyTipOutlined";
import SportsTennisIcon from "@mui/icons-material/SportsTennis";
import {
  AppBar,
  Box,
  Button,
  Chip,
  Divider,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Menu,
  MenuItem,
  Toolbar,
  Typography,
} from "@mui/material";
import { alpha } from "@mui/material/styles";
import { linkOptions, useLocation } from "@tanstack/react-router";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { getLogoUrl } from "../api/client";
import { useApp } from "../context/AppContext";
import { LANGUAGE_LABELS, normalizeLanguage, setAppLanguage, SUPPORTED_LANGUAGES } from "../i18n";
import { RouterListItemButton } from "./RouterLinks";

const DRAWER_WIDTH = 250;

// Available height for a full-height page Card inside <main> so its bottom margin
// matches the top/left/right padding of <main> (xs: 56px toolbar + 2*12px padding;
// sm+: 64px toolbar + 2*24px padding).
export const FULL_HEIGHT_PAGE_CARD_HEIGHT = {
  xs: "calc(100dvh - 80px)",
  sm: "calc(100dvh - 112px)",
} as const;

// On tablet/desktop (sm+), primary DataGrid page Cards fill the viewport with matching
// margins. On portrait phones (xs), Cards grow with their content so the entire page
// scrolls naturally and the DataGrid is never crushed by stacked controls.
export const RESPONSIVE_DATAGRID_CARD_HEIGHT = {
  xs: "auto",
  sm: FULL_HEIGHT_PAGE_CARD_HEIGHT.sm,
} as const;

// Responsive wrapper styles for the primary DataGrid on full-height list pages:
// guarantees a generous scrollable table on mobile while stretching to fill remaining
// Card height on sm+.
export const RESPONSIVE_DATAGRID_CONTAINER_SX = {
  flex: { xs: "0 0 auto", sm: 1 },
  height: { xs: "clamp(420px, 65dvh, 640px)", sm: "auto" },
  minHeight: { xs: 420, sm: 0 },
  width: "100%",
  display: "flex",
  flexDirection: "column",
} as const;

type NavLinkTarget =
  | {
      to:
        | "/calendar"
        | "/courts"
        | "/users"
        | "/my-bookings"
        | "/all-bookings"
        | "/statistics"
        | "/customization"
        | "/audit-log"
        | "/help"
        | "/privacy"
        | "/logout"
        | "/login";
    }
  | {
      to: "/settings/$username";
      params: { username: string };
    };

interface NavItem {
  key: string;
  label: string;
  link: NavLinkTarget;
  icon: ReactNode;
  matchPrefix: string;
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, isAdmin, publicCalendar, customization } = useApp();
  const { t, i18n } = useTranslation();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [langAnchorEl, setLangAnchorEl] = useState<HTMLElement | null>(null);
  const prevPathnameRef = useRef(location.pathname);

  const currentLang = normalizeLanguage(i18n.language);
  const appTitle = customization.system_name || t("nav.appTitle");
  const logoUrl = getLogoUrl(customization.logo_version);
  const langMenuOpen = Boolean(langAnchorEl);
  const canViewCalendar = Boolean(user || publicCalendar);

  useEffect(() => {
    if (prevPathnameRef.current !== location.pathname) {
      prevPathnameRef.current = location.pathname;
      window.scrollTo(0, 0);
    }
  }, [location.pathname]);

  const navItems: NavItem[] = [
    ...(canViewCalendar
      ? [
          {
            key: "/calendar",
            label: t("nav.calendar"),
            link: linkOptions({ to: "/calendar" }),
            icon: <CalendarMonthIcon aria-hidden="true" />,
            matchPrefix: "/calendar",
          },
        ]
      : []),
    ...(isAdmin
      ? [
          {
            key: "/courts",
            label: t("nav.courts"),
            link: linkOptions({ to: "/courts" }),
            icon: <SportsTennisIcon aria-hidden="true" />,
            matchPrefix: "/court",
          },
          {
            key: "/users",
            label: t("nav.users"),
            link: linkOptions({ to: "/users" }),
            icon: <PeopleIcon aria-hidden="true" />,
            matchPrefix: "/user",
          },
        ]
      : []),
    ...(user
      ? [
          {
            key: "/settings",
            label: t("nav.mySettings"),
            link: linkOptions({
              to: "/settings/$username",
              params: { username: user.username },
            }),
            icon: <ManageAccountsIcon aria-hidden="true" />,
            matchPrefix: "/settings",
          },
          {
            key: "/my-bookings",
            label: t("nav.myBookings"),
            link: linkOptions({ to: "/my-bookings" }),
            icon: <EventNoteIcon aria-hidden="true" />,
            matchPrefix: "/my-bookings",
          },
        ]
      : []),
    ...(isAdmin
      ? [
          {
            key: "/all-bookings",
            label: t("nav.allBookings"),
            link: linkOptions({ to: "/all-bookings" }),
            icon: <ListAltIcon aria-hidden="true" />,
            matchPrefix: "/all-bookings",
          },
          {
            key: "/statistics",
            label: t("nav.statistics"),
            link: linkOptions({ to: "/statistics" }),
            icon: <BarChartIcon aria-hidden="true" />,
            matchPrefix: "/statistics",
          },
          {
            key: "/customization",
            label: t("nav.customization"),
            link: linkOptions({ to: "/customization" }),
            icon: <PaletteIcon aria-hidden="true" />,
            matchPrefix: "/customization",
          },
          {
            key: "/audit-log",
            label: t("nav.auditLog"),
            link: linkOptions({ to: "/audit-log" }),
            icon: <HistoryIcon aria-hidden="true" />,
            matchPrefix: "/audit-log",
          },
        ]
      : []),
    {
      key: "/help",
      label: t("nav.help"),
      link: linkOptions({ to: "/help" }),
      icon: <HelpCenterOutlinedIcon aria-hidden="true" />,
      matchPrefix: "/help",
    },
    {
      key: "/privacy",
      label: t("nav.privacyPolicy"),
      link: linkOptions({ to: "/privacy" }),
      icon: <PrivacyTipOutlinedIcon aria-hidden="true" />,
      matchPrefix: "/privacy",
    },
  ];

  const authItem: NavItem = user
    ? {
        key: "/logout",
        label: t("nav.logout"),
        link: linkOptions({ to: "/logout" }),
        icon: <LogoutIcon aria-hidden="true" />,
        matchPrefix: "/logout",
      }
    : {
        key: "/login",
        label: t("nav.login"),
        link: linkOptions({ to: "/login" }),
        icon: <LoginIcon aria-hidden="true" />,
        matchPrefix: "/login",
      };

  function isSelected(item: NavItem): boolean {
    if (item.matchPrefix === "/calendar" && location.pathname === "/") {
      return true;
    }
    if (item.matchPrefix === "/user") {
      return (
        location.pathname === "/users" ||
        location.pathname.startsWith("/user/") ||
        location.pathname === "/create-user" ||
        location.pathname === "/required-user-details"
      );
    }
    if (item.matchPrefix === "/court") {
      return location.pathname === "/courts" || location.pathname.startsWith("/court/");
    }
    if (item.matchPrefix === "/login") {
      return (
        location.pathname === "/login" ||
        location.pathname === "/signup" ||
        location.pathname === "/forgot-password" ||
        location.pathname === "/activate" ||
        location.pathname === "/reset-password"
      );
    }
    return location.pathname.startsWith(item.matchPrefix);
  }

  const drawerContent = (
    <Box
      component="nav"
      aria-label={t("nav.menu")}
      sx={{ display: "flex", flexDirection: "column", height: "100%" }}
    >
      <Toolbar sx={{ px: 2.5, gap: 1.5 }}>
        {logoUrl ? (
          <Box
            component="img"
            src={logoUrl}
            alt={appTitle}
            sx={{
              maxHeight: 36,
              maxWidth: 120,
              width: "auto",
              objectFit: "contain",
              flexShrink: 0,
              display: "block",
            }}
          />
        ) : (
          <SportsTennisIcon color="primary" aria-hidden="true" />
        )}
        <Typography
          variant="h6"
          component="div"
          noWrap
          sx={{ fontWeight: 700, color: "text.primary", minWidth: 0 }}
        >
          {t("nav.menu")}
        </Typography>
      </Toolbar>
      <Divider />
      <List sx={{ px: 1.5, py: 1, flexGrow: 1 }}>
        {navItems.map((item) => {
          const selected = isSelected(item);
          return (
            <ListItem key={item.key} disablePadding sx={{ mb: 0.5 }}>
              <RouterListItemButton
                {...item.link}
                selected={selected}
                aria-current={selected ? "page" : undefined}
                onClick={() => setMobileOpen(false)}
                sx={(theme) => ({
                  borderRadius: 2,
                  minHeight: 44,
                  "&.Mui-selected": {
                    bgcolor: alpha(
                      theme.palette.primary.main,
                      theme.palette.mode === "dark" ? 0.24 : 0.1,
                    ),
                    color:
                      theme.palette.mode === "dark"
                        ? theme.palette.primary.light
                        : theme.palette.primary.dark,
                    "& .MuiListItemIcon-root": {
                      color:
                        theme.palette.mode === "dark"
                          ? theme.palette.primary.light
                          : theme.palette.primary.dark,
                    },
                    "&:hover": {
                      bgcolor: alpha(
                        theme.palette.primary.main,
                        theme.palette.mode === "dark" ? 0.32 : 0.15,
                      ),
                    },
                  },
                })}
              >
                <ListItemIcon sx={{ minWidth: 38 }}>{item.icon}</ListItemIcon>
                <ListItemText
                  primary={item.label}
                  slotProps={{
                    primary: {
                      sx: { fontWeight: selected ? 600 : 500, fontSize: "0.95rem" },
                    },
                  }}
                />
              </RouterListItemButton>
            </ListItem>
          );
        })}
      </List>
      <Divider />
      <List sx={{ px: 1.5, py: 1 }}>
        <ListItem disablePadding>
          <RouterListItemButton
            {...authItem.link}
            selected={isSelected(authItem)}
            aria-current={isSelected(authItem) ? "page" : undefined}
            onClick={() => setMobileOpen(false)}
            sx={{ borderRadius: 2, minHeight: 44 }}
          >
            <ListItemIcon sx={{ minWidth: 38 }}>{authItem.icon}</ListItemIcon>
            <ListItemText
              primary={authItem.label}
              slotProps={{
                primary: { sx: { fontWeight: 500, fontSize: "0.95rem" } },
              }}
            />
          </RouterListItemButton>
        </ListItem>
      </List>
    </Box>
  );

  return (
    <Box sx={{ display: "flex", minHeight: "100dvh", bgcolor: "background.default" }}>
      <Box
        component="a"
        href="#main-content"
        sx={(theme) => ({
          position: "fixed",
          top: 8,
          left: 8,
          zIndex: theme.zIndex.modal + 1,
          px: 2,
          py: 1,
          borderRadius: 1.5,
          bgcolor: "background.paper",
          color: "text.primary",
          border: "2px solid",
          borderColor: theme.palette.mode === "dark" ? "primary.light" : "primary.main",
          fontWeight: 600,
          textDecoration: "none",
          boxShadow: 4,
          transform: "translateY(-150%)",
          "&:focus": {
            transform: "translateY(0)",
          },
        })}
      >
        {t("nav.skipToContent")}
      </Box>
      <AppBar
        position="fixed"
        sx={(theme) => ({
          width: { md: `calc(100% - ${DRAWER_WIDTH}px)` },
          ml: { md: `${DRAWER_WIDTH}px` },
          bgcolor: "primary.main",
          color: "primary.contrastText",
          borderBottom: `1px solid ${alpha(theme.palette.primary.contrastText, 0.14)}`,
        })}
      >
        <Toolbar
          sx={{
            gap: 1,
            "@media (max-height: 500px) and (orientation: landscape)": {
              minHeight: 42,
              px: 1.5,
            },
          }}
        >
          <IconButton
            color="inherit"
            aria-label={t("nav.menu")}
            aria-expanded={mobileOpen}
            aria-controls="mobile-nav-drawer"
            edge="start"
            onClick={() => setMobileOpen((prev) => !prev)}
            sx={{ mr: 0.5, display: { md: "none" }, minWidth: 44, minHeight: 44 }}
          >
            <MenuIcon />
          </IconButton>
          <Typography
            variant="h6"
            noWrap
            component="div"
            sx={{ fontWeight: 700, flexGrow: 1, minWidth: 0 }}
          >
            {appTitle}
          </Typography>
          <Button
            id="language-menu-button"
            color="inherit"
            size="small"
            startIcon={<LanguageIcon aria-hidden="true" />}
            aria-label={t("common.language")}
            aria-haspopup="menu"
            aria-expanded={langMenuOpen}
            aria-controls={langMenuOpen ? "language-menu" : undefined}
            onClick={(e) => setLangAnchorEl(e.currentTarget)}
            sx={{
              minWidth: 44,
              minHeight: 40,
              px: 1.25,
              fontWeight: 600,
              textTransform: "uppercase",
              flexShrink: 0,
              "&:focus-visible": {
                outline: "2px solid currentColor",
                outlineOffset: 2,
              },
            }}
          >
            {currentLang}
          </Button>
          <Menu
            id="language-menu"
            anchorEl={langAnchorEl}
            open={langMenuOpen}
            onClose={() => setLangAnchorEl(null)}
            slotProps={{
              list: {
                "aria-labelledby": "language-menu-button",
              },
            }}
          >
            {SUPPORTED_LANGUAGES.map((lang) => (
              <MenuItem
                key={lang}
                lang={lang}
                selected={lang === currentLang}
                onClick={() => {
                  setLangAnchorEl(null);
                  void setAppLanguage(lang);
                }}
              >
                {LANGUAGE_LABELS[lang]}
              </MenuItem>
            ))}
          </Menu>
          {user && (
            <Chip
              label={user.name || user.username}
              title={user.name || user.username}
              size="small"
              sx={(theme) => ({
                bgcolor: alpha(theme.palette.primary.contrastText, 0.16),
                color: "primary.contrastText",
                fontWeight: 600,
                maxWidth: { xs: 112, sm: 220 },
                flexShrink: 0,
                "& .MuiChip-label": {
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                },
              })}
            />
          )}
        </Toolbar>
      </AppBar>

      <Box sx={{ width: { md: DRAWER_WIDTH }, flexShrink: { md: 0 } }}>
        <Drawer
          id="mobile-nav-drawer"
          variant="temporary"
          open={mobileOpen}
          onClose={() => setMobileOpen(false)}
          sx={{
            display: { xs: "block", md: "none" },
            "& .MuiDrawer-paper": {
              boxSizing: "border-box",
              width: DRAWER_WIDTH,
            },
          }}
        >
          {drawerContent}
        </Drawer>
        <Drawer
          variant="permanent"
          open
          sx={{
            display: { xs: "none", md: "block" },
            "& .MuiDrawer-paper": {
              boxSizing: "border-box",
              width: DRAWER_WIDTH,
              borderRight: "1px solid",
              borderColor: "divider",
            },
          }}
        >
          {drawerContent}
        </Drawer>
      </Box>

      <Box
        sx={{
          flexGrow: 1,
          minWidth: 0,
          width: { xs: "100%", md: `calc(100% - ${DRAWER_WIDTH}px)` },
          display: "flex",
          flexDirection: "column",
        }}
      >
        <Toolbar
          sx={{
            "@media (max-height: 500px) and (orientation: landscape)": {
              minHeight: 42,
            },
          }}
        />
        <Box
          component="main"
          id="main-content"
          tabIndex={-1}
          sx={{
            flexGrow: 1,
            width: "100%",
            maxWidth: 1600,
            mx: "auto",
            p: { xs: 1.5, sm: 3 },
            "@media (max-height: 500px) and (orientation: landscape)": {
              px: 1,
              py: 0.75,
            },
            "&:focus": {
              outline: "none",
            },
          }}
        >
          {children}
        </Box>
      </Box>
    </Box>
  );
}
