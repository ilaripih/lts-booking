import LoginIcon from "@mui/icons-material/Login";
import PersonAddIcon from "@mui/icons-material/PersonAdd";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Navigate, useLocation } from "react-router";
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
  const [submitting, setSubmitting] = useState(false);
  const [postLoginTarget, setPostLoginTarget] = useState<{ path: string; state?: unknown } | null>(
    null,
  );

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

  async function submitAuth(mode: "login" | "signup") {
    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setError("missing_parameter");
      return;
    }

    setSubmitting(true);
    setError("");
    try {
      const result =
        mode === "login"
          ? await api.login(trimmedUser, password)
          : await api.signup(trimmedUser, password);
      handleSuccess(result);
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSubmitting(false);
    }
  }

  function handleFormSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void submitAuth("login");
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

        <Typography variant="h1" sx={{ mb: 1.5 }}>
          {t("auth.loginOrSignUp")}
        </Typography>

        {openRegistration && (
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
            {t("auth.loginRegisterHelp")}
          </Typography>
        )}

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}

        <Box component="form" onSubmit={handleFormSubmit} noValidate>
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

            <Stack direction="row" spacing={1.5} useFlexGap sx={{ pt: 0.5, flexWrap: "wrap" }}>
              <Button
                type="submit"
                variant="contained"
                startIcon={<LoginIcon aria-hidden="true" />}
                disabled={submitting}
              >
                {t("nav.login")}
              </Button>
              {openRegistration && (
                <Button
                  type="button"
                  variant="outlined"
                  startIcon={<PersonAddIcon aria-hidden="true" />}
                  disabled={submitting}
                  onClick={() => void submitAuth("signup")}
                >
                  {t("auth.signUp")}
                </Button>
              )}
            </Stack>
          </Stack>
        </Box>
      </CardContent>
    </Card>
  );
}
