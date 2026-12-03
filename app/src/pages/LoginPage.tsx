import LoginIcon from "@mui/icons-material/Login";
import PersonAddIcon from "@mui/icons-material/PersonAdd";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Divider,
  Link as MuiLink,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, Navigate, useLocation } from "react-router";
import { api, getErrorCode, getLogoUrl } from "../api/client";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import type { SessionUser } from "../types/api";

function isUserDetailsMissing(user: SessionUser): boolean {
  return (
    !user.name || !user.email || !user.street_address || !user.postal_code || !user.phone_number
  );
}

export function LoginPage() {
  const { user, sessionLoading, setUser, customization } = useApp();
  const { t } = useTranslation();
  const location = useLocation();

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [openRegistration, setOpenRegistration] = useState(false);
  const [error, setError] = useState("");
  const [dismissedNotice, setDismissedNotice] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [postLoginTarget, setPostLoginTarget] = useState<{ path: string; state?: unknown } | null>(
    null,
  );

  const accountClosedNotice =
    !dismissedNotice &&
    typeof location.state === "object" &&
    location.state !== null &&
    "accountClosed" in location.state &&
    location.state.accountClosed === true;

  const logoUrl = getLogoUrl(customization.logo_version);
  const appTitle = customization.system_name || t("nav.appTitle");

  useEffect(() => {
    let active = true;
    async function loadSettings() {
      try {
        const settings = await api.getSettings();
        if (active) {
          setOpenRegistration(settings.open_registration);
        }
      } catch {
        // Keep default false if settings fail to load.
      }
    }
    void loadSettings();
    return () => {
      active = false;
    };
  }, []);

  if (sessionLoading) {
    return (
      <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 8 }}>
        <CircularProgress aria-label={t("common.loading")} />
      </Box>
    );
  }

  if (user) {
    const target = postLoginTarget ?? {
      path: isUserDetailsMissing(user) ? `/settings/${user.username}` : "/calendar",
    };
    return <Navigate to={target.path} state={target.state} replace />;
  }

  function handleSuccess(loggedInUser: SessionUser) {
    setError("");
    if (isUserDetailsMissing(loggedInUser)) {
      setPostLoginTarget({ path: `/settings/${loggedInUser.username}` });
    } else {
      const fromState = location.state;
      const redirectPath =
        typeof fromState === "object" &&
        fromState !== null &&
        "from" in fromState &&
        typeof fromState.from === "string" &&
        fromState.from.startsWith("/") &&
        !fromState.from.startsWith("//") &&
        fromState.from !== "/login" &&
        fromState.from !== "/logout"
          ? fromState.from
          : "/calendar";
      const redirectState =
        redirectPath !== "/calendar" &&
        typeof fromState === "object" &&
        fromState !== null &&
        "fromState" in fromState
          ? fromState.fromState
          : undefined;
      setPostLoginTarget({ path: redirectPath, state: redirectState });
    }
    setUser(loggedInUser);
  }

  async function handleFormSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDismissedNotice(true);
    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setError("missing_parameter");
      return;
    }

    setSubmitting(true);
    setError("");
    try {
      const result = await api.login(trimmedUser, password);
      handleSuccess(result);
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 480, mx: "auto", mt: { xs: 1, sm: 4 } }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        {logoUrl && (
          <Box sx={{ display: "flex", justifyContent: "center", mb: 2.5 }}>
            <Box
              component="img"
              src={logoUrl}
              alt={appTitle}
              sx={{
                maxHeight: 88,
                maxWidth: "100%",
                width: "auto",
                objectFit: "contain",
                display: "block",
              }}
            />
          </Box>
        )}

        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("auth.login")}
        </Typography>

        {accountClosedNotice && !error && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t("user.closeAccountSuccess")}
          </Alert>
        )}

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}

        <Box component="form" onSubmit={(e) => void handleFormSubmit(e)} noValidate>
          <Stack spacing={2.5}>
            <TextField
              id="username"
              label={t("common.username")}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              fullWidth
              autoComplete="username"
              disabled={submitting}
            />
            <TextField
              id="password"
              type="password"
              label={t("common.password")}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              fullWidth
              autoComplete="current-password"
              disabled={submitting}
            />

            <Stack
              direction="row"
              spacing={1.5}
              useFlexGap
              sx={{
                pt: 0.5,
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
              }}
            >
              <Button
                type="submit"
                variant="contained"
                startIcon={<LoginIcon aria-hidden="true" />}
                disabled={submitting}
              >
                {t("nav.login")}
              </Button>
              <MuiLink
                component={RouterLink}
                to="/forgot-password"
                variant="body2"
                underline="hover"
              >
                {t("auth.forgotPassword")}
              </MuiLink>
            </Stack>
          </Stack>
        </Box>

        {openRegistration && (
          <>
            <Divider sx={{ my: 2.5 }} />
            <Stack
              direction="row"
              spacing={1.5}
              useFlexGap
              sx={{ flexWrap: "wrap", alignItems: "center", justifyContent: "space-between" }}
            >
              <Typography variant="body2" color="text.secondary">
                {t("auth.loginRegisterHelp")}
              </Typography>
              <Button
                component={RouterLink}
                to="/signup"
                variant="outlined"
                size="small"
                startIcon={<PersonAddIcon aria-hidden="true" />}
              >
                {t("auth.signUp")}
              </Button>
            </Stack>
          </>
        )}
      </CardContent>
    </Card>
  );
}
