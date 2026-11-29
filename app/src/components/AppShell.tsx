import CalendarMonthIcon from "@mui/icons-material/CalendarMonth";
import EventNoteIcon from "@mui/icons-material/EventNote";
import HelpCenterOutlinedIcon from "@mui/icons-material/HelpCenterOutlined";
import ListAltIcon from "@mui/icons-material/ListAlt";
import LoginIcon from "@mui/icons-material/Login";
import LogoutIcon from "@mui/icons-material/Logout";
import ManageAccountsIcon from "@mui/icons-material/ManageAccounts";
import MenuIcon from "@mui/icons-material/Menu";
import PeopleIcon from "@mui/icons-material/People";
import SportsTennisIcon from "@mui/icons-material/SportsTennis";
import {
  AppBar,
  Box,
  Chip,
  Divider,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Toolbar,
  Typography,
} from "@mui/material";
import { useState, type ReactNode } from "react";
import { Link as RouterLink, useLocation } from "react-router";
import { useApp } from "../context/AppContext";
import { t } from "../i18n/localize";

const DRAWER_WIDTH = 250;

interface NavItem {
  label: string;
  to: string;
  icon: ReactNode;
  matchPrefix: string;
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, isAdmin } = useApp();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems: NavItem[] = [
    {
      label: t("calendar"),
      to: "/calendar",
      icon: <CalendarMonthIcon />,
      matchPrefix: "/calendar",
    },
    ...(isAdmin
      ? [
          {
            label: t("courts"),
            to: "/courts",
            icon: <SportsTennisIcon />,
            matchPrefix: "/court",
          },
          {
            label: t("users"),
            to: "/users",
            icon: <PeopleIcon />,
            matchPrefix: "/user",
          },
        ]
      : []),
    ...(user
      ? [
          {
            label: t("my_settings"),
            to: `/settings/${user.username}`,
            icon: <ManageAccountsIcon />,
            matchPrefix: "/settings",
          },
          {
            label: t("my_bookings"),
            to: "/my-bookings",
            icon: <EventNoteIcon />,
            matchPrefix: "/my-bookings",
          },
        ]
      : []),
    ...(isAdmin
      ? [
          {
            label: t("all_bookings"),
            to: "/all-bookings",
            icon: <ListAltIcon />,
            matchPrefix: "/all-bookings",
          },
        ]
      : []),
    {
      label: t("help"),
      to: "/help",
      icon: <HelpCenterOutlinedIcon />,
      matchPrefix: "/help",
    },
  ];

  const authItem: NavItem = user
    ? {
        label: t("logout"),
        to: "/logout",
        icon: <LogoutIcon />,
        matchPrefix: "/logout",
      }
    : {
        label: t("login"),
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
        <SportsTennisIcon color="primary" />
        <Typography variant="h6" component="div" sx={{ fontWeight: 700, color: "text.primary" }}>
          {t("menu")}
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
                sx={{
                  borderRadius: 2,
                  "&.Mui-selected": {
                    bgcolor: "rgba(30, 86, 160, 0.1)",
                    color: "primary.main",
                    "& .MuiListItemIcon-root": {
                      color: "primary.main",
                    },
                    "&:hover": {
                      bgcolor: "rgba(30, 86, 160, 0.15)",
                    },
                  },
                }}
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
    <Box sx={{ display: "flex", minHeight: "100vh", bgcolor: "background.default" }}>
      <AppBar
        position="fixed"
        sx={{
          width: { md: `calc(100% - ${DRAWER_WIDTH}px)` },
          ml: { md: `${DRAWER_WIDTH}px` },
          bgcolor: "primary.main",
          borderBottom: "1px solid rgba(255, 255, 255, 0.12)",
        }}
      >
        <Toolbar>
          <IconButton
            color="inherit"
            aria-label={t("menu")}
            edge="start"
            onClick={() => setMobileOpen((prev) => !prev)}
            sx={{ mr: 2, display: { md: "none" } }}
          >
            <MenuIcon />
          </IconButton>
          <Typography variant="h6" noWrap component="div" sx={{ fontWeight: 700, flexGrow: 1 }}>
            {t("lts_booking")}
          </Typography>
          {user && (
            <Chip
              label={user.name || user.username}
              size="small"
              sx={{
                bgcolor: "rgba(255, 255, 255, 0.18)",
                color: "common.white",
                fontWeight: 600,
              }}
            />
          )}
        </Toolbar>
      </AppBar>

      <Box
        component="nav"
        aria-label={t("menu")}
        sx={{ width: { md: DRAWER_WIDTH }, flexShrink: { md: 0 } }}
      >
        <Drawer
          variant="temporary"
          open={mobileOpen}
          onClose={() => setMobileOpen(false)}
          ModalProps={{ keepMounted: true }}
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
              borderRight: "1px solid rgba(15, 23, 42, 0.08)",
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
          mt: "64px",
        }}
      >
        {children}
      </Box>
    </Box>
  );
}
