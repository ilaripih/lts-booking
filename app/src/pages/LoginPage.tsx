import ArrowBackIcon from "@mui/icons-material/ArrowBack";
import LoginIcon from "@mui/icons-material/Login";
import PersonAddIcon from "@mui/icons-material/PersonAdd";
import VerifiedUserIcon from "@mui/icons-material/VerifiedUser";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Divider,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useQueryClient } from "@tanstack/react-query";
import { Navigate, useNavigate, useSearch } from "@tanstack/react-router";
import { useEffect, useLayoutEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode, getLogoUrl, isTwoFactorChallenge } from "../api/client";
import { useLoginMutation, useLoginTwoFactorMutation } from "../api/queries/auth";
import { clearUserScopedQueries, useSettingsQuery } from "../api/queries/core";
import { RouterButton, RouterMuiLink } from "../components/RouterLinks";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import type { SessionUser } from "../types/api";

const TWO_FACTOR_CHALLENGE_STORAGE_KEY = "lts-booking-2fa-challenge";
const TWO_FACTOR_CHALLENGE_TTL_MS = 5 * 60 * 1000;

interface StoredTwoFactorChallenge {
  challengeToken: string;
  expiresAt: number;
  useRecoveryCode: boolean;
}

function clearStoredTwoFactorChallenge(): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.sessionStorage.removeItem(TWO_FACTOR_CHALLENGE_STORAGE_KEY);
  } catch {
    // Ignore storage errors (e.g. restricted/private mode).
  }
}

function loadStoredTwoFactorChallenge(): StoredTwoFactorChallenge | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.sessionStorage.getItem(TWO_FACTOR_CHALLENGE_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw);
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      "challengeToken" in parsed &&
      "expiresAt" in parsed &&
      typeof parsed.challengeToken === "string" &&
      parsed.challengeToken.length > 0 &&
      typeof parsed.expiresAt === "number" &&
      Number.isFinite(parsed.expiresAt) &&
      parsed.expiresAt > Date.now()
    ) {
      const useRecoveryCode =
        "useRecoveryCode" in parsed && typeof parsed.useRecoveryCode === "boolean"
          ? parsed.useRecoveryCode
          : false;
      return {
        challengeToken: parsed.challengeToken,
        expiresAt: parsed.expiresAt,
        useRecoveryCode,
      };
    }
    clearStoredTwoFactorChallenge();
    return null;
  } catch {
    clearStoredTwoFactorChallenge();
    return null;
  }
}

function saveStoredTwoFactorChallenge(challenge: StoredTwoFactorChallenge): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.sessionStorage.setItem(TWO_FACTOR_CHALLENGE_STORAGE_KEY, JSON.stringify(challenge));
  } catch {
    // Ignore storage errors (e.g. restricted/private mode).
  }
}

function isUserDetailsMissing(user: SessionUser): boolean {
  return (
    !user.name || !user.email || !user.street_address || !user.postal_code || !user.phone_number
  );
}

function NavigateToHref({ href, replace }: { href: string; replace?: boolean }) {
  const navigate = useNavigate();
  useEffect(() => {
    void navigate({ href, replace });
  }, [href, navigate, replace]);
  return null;
}

type PostLoginTarget =
  | { kind: "calendar" }
  | { kind: "settings"; username: string }
  | { kind: "href"; href: string };

export function LoginPage() {
  const { user, sessionLoading, setUser, customization } = useApp();
  const { t } = useTranslation();
  const search = useSearch({ from: "/login" });
  const queryClient = useQueryClient();
  const settingsQuery = useSettingsQuery();
  const loginMutation = useLoginMutation();
  const loginTwoFactorMutation = useLoginTwoFactorMutation();

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [pendingChallenge, setPendingChallenge] = useState<StoredTwoFactorChallenge | null>(
    loadStoredTwoFactorChallenge,
  );
  const [twoFactorCode, setTwoFactorCode] = useState("");
  const [error, setError] = useState("");
  const [dismissedNotice, setDismissedNotice] = useState(false);
  const [postLoginTarget, setPostLoginTarget] = useState<PostLoginTarget | null>(null);

  const submitting = loginMutation.isPending || loginTwoFactorMutation.isPending;
  const openRegistration = settingsQuery.data?.open_registration ?? false;
  const accountClosedNotice = !dismissedNotice && search.accountClosed === true;

  const logoUrl = getLogoUrl(customization.logo_version);
  const appTitle = customization.system_name || t("nav.appTitle");

  useLayoutEffect(() => {
    if (accountClosedNotice && user) {
      clearUserScopedQueries(queryClient);
      setUser(null);
    }
  }, [accountClosedNotice, queryClient, setUser, user]);

  useEffect(() => {
    if (user) {
      clearStoredTwoFactorChallenge();
    }
  }, [user]);

  if (sessionLoading) {
    return (
      <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 8 }}>
        <CircularProgress aria-label={t("common.loading")} />
      </Box>
    );
  }

  if (user && !accountClosedNotice) {
    const target: PostLoginTarget =
      postLoginTarget ??
      (isUserDetailsMissing(user)
        ? { kind: "settings", username: user.username }
        : { kind: "calendar" });
    if (target.kind === "settings") {
      return <Navigate to="/settings/$username" params={{ username: target.username }} replace />;
    }
    if (target.kind === "href") {
      return <NavigateToHref href={target.href} replace />;
    }
    return <Navigate to="/calendar" replace />;
  }

  function handleSuccess(loggedInUser: SessionUser) {
    clearStoredTwoFactorChallenge();
    setPendingChallenge(null);
    setTwoFactorCode("");
    setError("");
    if (isUserDetailsMissing(loggedInUser)) {
      setPostLoginTarget({ kind: "settings", username: loggedInUser.username });
    } else if (search.from) {
      setPostLoginTarget({ kind: "href", href: search.from });
    } else {
      setPostLoginTarget({ kind: "calendar" });
    }
    setUser(loggedInUser);
  }

  function handleBackToPasswordStep(nextError = "") {
    clearStoredTwoFactorChallenge();
    setPendingChallenge(null);
    setTwoFactorCode("");
    setPassword("");
    setError(nextError);
  }

  function handleToggleRecoveryMode() {
    if (!pendingChallenge) {
      return;
    }
    const updated: StoredTwoFactorChallenge = {
      ...pendingChallenge,
      useRecoveryCode: !pendingChallenge.useRecoveryCode,
    };
    saveStoredTwoFactorChallenge(updated);
    setPendingChallenge(updated);
    setTwoFactorCode("");
    setError("");
  }

  async function handleFormSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDismissedNotice(true);
    const trimmedUser = username.trim();
    if (!trimmedUser || !password) {
      setError("missing_parameter");
      return;
    }

    setError("");
    try {
      const result = await loginMutation.mutateAsync({ username: trimmedUser, password });
      if (isTwoFactorChallenge(result)) {
        const challenge: StoredTwoFactorChallenge = {
          challengeToken: result.challenge_token,
          expiresAt: Date.now() + TWO_FACTOR_CHALLENGE_TTL_MS,
          useRecoveryCode: false,
        };
        setPassword("");
        saveStoredTwoFactorChallenge(challenge);
        setPendingChallenge(challenge);
        setTwoFactorCode("");
        return;
      }
      handleSuccess(result);
    } catch (err) {
      setError(getErrorCode(err));
    }
  }

  async function handleTwoFactorSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!pendingChallenge) {
      return;
    }
    if (pendingChallenge.expiresAt <= Date.now()) {
      handleBackToPasswordStep("invalid_or_expired_challenge");
      return;
    }
    const trimmedCode = twoFactorCode.trim();
    if (!trimmedCode) {
      setError("missing_parameter");
      return;
    }

    setError("");
    try {
      const loggedInUser = await loginTwoFactorMutation.mutateAsync({
        challengeToken: pendingChallenge.challengeToken,
        code: trimmedCode,
        useRecoveryCode: pendingChallenge.useRecoveryCode,
      });
      handleSuccess(loggedInUser);
    } catch (err) {
      const code = getErrorCode(err);
      if (code === "invalid_or_expired_challenge") {
        handleBackToPasswordStep(code);
      } else {
        setError(code);
      }
    }
  }

  const awaitingTwoFactor = pendingChallenge !== null;
  const useRecoveryCode = pendingChallenge?.useRecoveryCode ?? false;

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
          {awaitingTwoFactor ? t("twoFactor.loginHeading") : t("auth.login")}
        </Typography>

        {accountClosedNotice && !error && !awaitingTwoFactor && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t("user.closeAccountSuccess")}
          </Alert>
        )}

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}

        {awaitingTwoFactor ? (
          <Box component="form" onSubmit={(e) => void handleTwoFactorSubmit(e)} noValidate>
            <Stack spacing={2.5}>
              <Typography variant="body2" color="text.secondary">
                {useRecoveryCode
                  ? t("twoFactor.loginRecoveryPrompt")
                  : t("twoFactor.loginCodePrompt")}
              </Typography>
              <TextField
                id="two-factor-code"
                label={
                  useRecoveryCode
                    ? t("twoFactor.recoveryCodeLabel")
                    : t("twoFactor.verificationCodeLabel")
                }
                value={twoFactorCode}
                onChange={(e) => setTwoFactorCode(e.target.value)}
                required
                fullWidth
                autoComplete={useRecoveryCode ? "off" : "one-time-code"}
                slotProps={{
                  htmlInput: useRecoveryCode
                    ? { maxLength: 32, autoCapitalize: "characters" }
                    : { inputMode: "numeric", maxLength: 10 },
                }}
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
                  startIcon={<VerifiedUserIcon aria-hidden="true" />}
                  disabled={submitting}
                >
                  {t("twoFactor.verifyButton")}
                </Button>
                <Button
                  type="button"
                  variant="text"
                  size="small"
                  disabled={submitting}
                  onClick={handleToggleRecoveryMode}
                >
                  {useRecoveryCode
                    ? t("twoFactor.useAuthenticatorCode")
                    : t("twoFactor.useRecoveryCode")}
                </Button>
              </Stack>

              <Box>
                <Button
                  type="button"
                  variant="text"
                  color="inherit"
                  size="small"
                  startIcon={<ArrowBackIcon aria-hidden="true" />}
                  disabled={submitting}
                  onClick={() => handleBackToPasswordStep("")}
                >
                  {t("auth.backToLogin")}
                </Button>
              </Box>
            </Stack>
          </Box>
        ) : (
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
                <RouterMuiLink to="/forgot-password" variant="body2" underline="hover">
                  {t("auth.forgotPassword")}
                </RouterMuiLink>
              </Stack>
            </Stack>
          </Box>
        )}

        {!awaitingTwoFactor && openRegistration && (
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
              <RouterButton
                to="/signup"
                variant="outlined"
                size="small"
                startIcon={<PersonAddIcon aria-hidden="true" />}
              >
                {t("auth.signUp")}
              </RouterButton>
            </Stack>
          </>
        )}

        <Divider sx={{ my: 2.5 }} />
        <Typography variant="body2" color="text.secondary">
          <RouterMuiLink to="/privacy" underline="hover">
            {t("nav.privacyPolicy")}
          </RouterMuiLink>
        </Typography>
      </CardContent>
    </Card>
  );
}
