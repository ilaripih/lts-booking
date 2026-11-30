import BarChartIcon from "@mui/icons-material/BarChart";
import CalendarMonthIcon from "@mui/icons-material/CalendarMonth";
import EventNoteIcon from "@mui/icons-material/EventNote";
import HelpCenterOutlinedIcon from "@mui/icons-material/HelpCenterOutlined";
import LanguageIcon from "@mui/icons-material/Language";
import ListAltIcon from "@mui/icons-material/ListAlt";
import LoginIcon from "@mui/icons-material/Login";
import LogoutIcon from "@mui/icons-material/Logout";
import ManageAccountsIcon from "@mui/icons-material/ManageAccounts";
import MenuIcon from "@mui/icons-material/Menu";
import PaletteIcon from "@mui/icons-material/Palette";
import PeopleIcon from "@mui/icons-material/People";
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
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Menu,
  MenuItem,
  Toolbar,
  Typography,
} from "@mui/material";
import { alpha } from "@mui/material/styles";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, useLocation } from "react-router";
import { getLogoUrl } from "../api/client";
import { useApp } from "../context/AppContext";
import { LANGUAGE_LABELS, normalizeLanguage, setAppLanguage, SUPPORTED_LANGUAGES } from "../i18n";

const DRAWER_WIDTH = 250;

// Available height for a full-height page Card inside <main> so its bottom margin
// matches the top/left/right padding of <main> (xs: 56px toolbar + 2*12px padding;
// sm+: 64px toolbar + 2*24px padding).
export const FULL_HEIGHT_PAGE_CARD_HEIGHT = {
  xs: "calc(100dvh - 80px)",
  sm: "calc(100dvh - 112px)",
} as const;

interface NavItem {
  label: string;
  to: string;
  icon: ReactNode;
  matchPrefix: string;
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, isAdmin, customization } = useApp();
  const { t, i18n } = useTranslation();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [langAnchorEl, setLangAnchorEl] = useState<HTMLElement | null>(null);

  const currentLang = normalizeLanguage(i18n.language);
  const appTitle = customization.system_name || t("nav.appTitle");
  const logoUrl = getLogoUrl(customization.logo_version);

  const navItems: NavItem[] = [
    {
      label: t("nav.calendar"),
      to: "/calendar",
      icon: <CalendarMonthIcon />,
      matchPrefix: "/calendar",
    },
    ...(isAdmin
      ? [
          {
            label: t("nav.courts"),
            to: "/courts",
            icon: <SportsTennisIcon />,
            matchPrefix: "/court",
          },
          {
            label: t("nav.users"),
            to: "/users",
            icon: <PeopleIcon />,
            matchPrefix: "/user",
          },
        ]
      : []),
    ...(user
      ? [
          {
            label: t("nav.mySettings"),
            to: `/settings/${user.username}`,
            icon: <ManageAccountsIcon />,
            matchPrefix: "/settings",
          },
          {
            label: t("nav.myBookings"),
            to: "/my-bookings",
            icon: <EventNoteIcon />,
            matchPrefix: "/my-bookings",
          },
        ]
      : []),
    ...(isAdmin
      ? [
          {
            label: t("nav.allBookings"),
            to: "/all-bookings",
            icon: <ListAltIcon />,
            matchPrefix: "/all-bookings",
          },
          {
            label: t("nav.statistics"),
            to: "/statistics",
            icon: <BarChartIcon />,
            matchPrefix: "/statistics",
          },
          {
            label: t("nav.customization"),
            to: "/customization",
            icon: <PaletteIcon />,
            matchPrefix: "/customization",
          },
        ]
      : []),
    {
      label: t("nav.help"),
      to: "/help",
      icon: <HelpCenterOutlinedIcon />,
      matchPrefix: "/help",
    },
  ];

  const authItem: NavItem = user
    ? {
        label: t("nav.logout"),
        to: "/logout",
        icon: <LogoutIcon />,
        matchPrefix: "/logout",
      }
    : {
        label: t("nav.login"),
        to: "/login",
        icon: <LoginIcon />,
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
    return location.pathname.startsWith(item.matchPrefix);
  }

  const drawerContent = (
    <Box sx={{ display: "flex", flexDirection: "column", height: "100%" }}>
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
          <SportsTennisIcon color="primary" />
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
            <ListItem key={item.to} disablePadding sx={{ mb: 0.5 }}>
              <ListItemButton
                component={RouterLink}
                to={item.to}
                selected={selected}
                onClick={() => setMobileOpen(false)}
                sx={(theme) => ({
                  borderRadius: 2,
                  "&.Mui-selected": {
                    bgcolor: alpha(
                      theme.palette.primary.main,
                      theme.palette.mode === "dark" ? 0.22 : 0.1,
                    ),
                    color:
                      theme.palette.mode === "dark"
                        ? theme.palette.primary.light
                        : theme.palette.primary.main,
                    "& .MuiListItemIcon-root": {
                      color:
                        theme.palette.mode === "dark"
                          ? theme.palette.primary.light
                          : theme.palette.primary.main,
                    },
                    "&:hover": {
                      bgcolor: alpha(
                        theme.palette.primary.main,
                        theme.palette.mode === "dark" ? 0.3 : 0.15,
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
              </ListItemButton>
            </ListItem>
          );
        })}
      </List>
      <Divider />
      <List sx={{ px: 1.5, py: 1 }}>
        <ListItem disablePadding>
          <ListItemButton
            component={RouterLink}
            to={authItem.to}
            selected={isSelected(authItem)}
            onClick={() => setMobileOpen(false)}
            sx={{ borderRadius: 2 }}
          >
            <ListItemIcon sx={{ minWidth: 38 }}>{authItem.icon}</ListItemIcon>
            <ListItemText
              primary={authItem.label}
              slotProps={{
                primary: { sx: { fontWeight: 500, fontSize: "0.95rem" } },
              }}
            />
          </ListItemButton>
        </ListItem>
      </List>
    </Box>
  );

  return (
    <Box sx={{ display: "flex", minHeight: "100dvh", bgcolor: "background.default" }}>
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
        <Toolbar>
          <IconButton
            color="inherit"
            aria-label={t("nav.menu")}
            edge="start"
            onClick={() => setMobileOpen((prev) => !prev)}
            sx={{ mr: 2, display: { md: "none" } }}
          >
            <MenuIcon />
          </IconButton>
          <Typography variant="h6" noWrap component="div" sx={{ fontWeight: 700, flexGrow: 1 }}>
            {appTitle}
          </Typography>
          <Button
            color="inherit"
            size="small"
            startIcon={<LanguageIcon />}
            aria-label={t("common.language")}
            aria-haspopup="menu"
            aria-expanded={Boolean(langAnchorEl)}
            onClick={(e) => setLangAnchorEl(e.currentTarget)}
            sx={{
              mr: user ? 1 : 0,
              minWidth: "auto",
              fontWeight: 600,
              textTransform: "uppercase",
            }}
          >
            {currentLang}
          </Button>
          <Menu
            anchorEl={langAnchorEl}
            open={Boolean(langAnchorEl)}
            onClose={() => setLangAnchorEl(null)}
          >
            {SUPPORTED_LANGUAGES.map((lang) => (
              <MenuItem
                key={lang}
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
              size="small"
              sx={(theme) => ({
                bgcolor: alpha(theme.palette.primary.contrastText, 0.16),
                color: "primary.contrastText",
                fontWeight: 600,
              })}
            />
          )}
        </Toolbar>
      </AppBar>

      <Box
        component="nav"
        aria-label={t("nav.menu")}
        sx={{ width: { md: DRAWER_WIDTH }, flexShrink: { md: 0 } }}
      >
        <Drawer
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
        component="main"
        sx={{
          flexGrow: 1,
          width: { xs: "100%", md: `calc(100% - ${DRAWER_WIDTH}px)` },
          p: { xs: 1.5, sm: 3 },
          mt: { xs: "56px", sm: "64px" },
        }}
      >
        {children}
      </Box>
    </Box>
  );
}
