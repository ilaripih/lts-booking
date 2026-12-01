import LockResetIcon from "@mui/icons-material/LockReset";
import LoginIcon from "@mui/icons-material/Login";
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
import { Link as RouterLink, useSearchParams } from "react-router";
import { api, getErrorCode, getLogoUrl } from "../api/client";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import {
  MIN_PASSWORD_LENGTH,
  passwordCharacterCount,
  validateNewPassword,
} from "../utils/password";

export function ResetPasswordPage() {
  const { customization } = useApp();
  const { t } = useTranslation();
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token") ?? "";

  const [verifiedToken, setVerifiedToken] = useState("");
  const [username, setUsername] = useState("");
  const [tokenError, setTokenError] = useState("");

  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [formError, setFormError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [resetDone, setResetDone] = useState(false);

  const logoUrl = getLogoUrl(customization.logo_version);
  const appTitle = customization.system_name || t("nav.appTitle");

  useEffect(() => {
    if (!token) {
      return undefined;
    }

    let active = true;
    async function verify() {
      try {
        const result = await api.verifyToken(token, "password_reset");
        if (active) {
          setUsername(result.username);
          setTokenError("");
          setVerifiedToken(token);
        }
      } catch (err) {
        if (active) {
          setTokenError(getErrorCode(err));
          setVerifiedToken(token);
        }
      }
    }

    void verify();
    return () => {
      active = false;
    };
  }, [token]);

  const checking = Boolean(token) && verifiedToken !== token;
  const effectiveTokenError = token ? tokenError : "invalid_or_expired_token";

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");

    if (!password || !confirmPassword) {
      setFormError("missing_parameter");
      return;
    }
    const passwordErr = validateNewPassword(password);
    if (passwordErr) {
      setFormError(passwordErr);
      return;
    }
    if (password !== confirmPassword) {
      setFormError("passwords_do_not_match");
      return;
    }

    setSubmitting(true);
    try {
      await api.resetPassword(token, password);
      setResetDone(true);
    } catch (err) {
      const code = getErrorCode(err);
      if (code === "invalid_or_expired_token" || code === "account_disabled") {
        setTokenError(code);
      } else {
        setFormError(code);
      }
    } finally {
      setSubmitting(false);
    }
  }

  const charCount = passwordCharacterCount(password);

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
          {t("auth.resetPasswordTitle")}
        </Typography>

        {checking ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : resetDone ? (
          <Stack spacing={2.5}>
            <Alert severity="success">{t("auth.passwordResetSuccess")}</Alert>
            <Box>
              <Button
                component={RouterLink}
                to="/login"
                variant="contained"
                startIcon={<LoginIcon aria-hidden="true" />}
              >
                {t("nav.login")}
              </Button>
            </Box>
          </Stack>
        ) : effectiveTokenError ? (
          <Stack spacing={2.5}>
            <Alert severity="error">{translateError(t, effectiveTokenError)}</Alert>
            <Stack direction="row" spacing={1.5} useFlexGap sx={{ flexWrap: "wrap" }}>
              <Button component={RouterLink} to="/forgot-password" variant="contained">
                {t("auth.requestNewLink")}
              </Button>
              <Button component={RouterLink} to="/login" variant="outlined">
                {t("auth.backToLogin")}
              </Button>
            </Stack>
          </Stack>
        ) : (
          <>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
              {t("auth.resetPasswordHelp", { username })}
            </Typography>

            {formError && (
              <Alert severity="error" sx={{ mb: 2.5 }}>
                {translateError(t, formError)}
              </Alert>
            )}

            <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
              <Stack spacing={2.5}>
                <TextField
                  id="new_password"
                  type="password"
                  label={t("auth.newPassword")}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  fullWidth
                  autoComplete="new-password"
                  helperText={`${t("errors.short_password")} (${t("auth.passwordLengthProgress", {
                    count: charCount,
                    min: MIN_PASSWORD_LENGTH,
                  })})`}
                  disabled={submitting}
                />
                <TextField
                  id="confirm_password"
                  type="password"
                  label={t("auth.confirmPassword")}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                  fullWidth
                  autoComplete="new-password"
                  disabled={submitting}
                />

                <Box sx={{ pt: 0.5 }}>
                  <Button
                    type="submit"
                    variant="contained"
                    startIcon={<LockResetIcon aria-hidden="true" />}
                    disabled={submitting}
                  >
                    {t("auth.resetPasswordButton")}
                  </Button>
                </Box>
              </Stack>
            </Box>
          </>
        )}
      </CardContent>
    </Card>
  );
}
