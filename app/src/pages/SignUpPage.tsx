import ArrowBackIcon from "@mui/icons-material/ArrowBack";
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
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, Navigate } from "react-router";
import { getErrorCode, getLogoUrl } from "../api/client";
import { useSettingsQuery } from "../api/queries/core";
import { useSignupMutation } from "../api/queries/users";
import { useApp } from "../context/AppContext";
import { normalizeLanguage, translateError } from "../i18n";
import { isValidEmail } from "../utils/password";

export function SignUpPage() {
  const { user, sessionLoading, customization } = useApp();
  const { t, i18n } = useTranslation();
  const settingsQuery = useSettingsQuery();
  const signupMutation = useSignupMutation();

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [error, setError] = useState("");
  const [submittedEmail, setSubmittedEmail] = useState("");

  const submitting = signupMutation.isPending;
  const openRegistration = settingsQuery.data?.open_registration ?? false;
  const logoUrl = getLogoUrl(customization.logo_version);
  const appTitle = customization.system_name || t("nav.appTitle");

  if (sessionLoading || settingsQuery.isPending) {
    return (
      <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 8 }}>
        <CircularProgress aria-label={t("common.loading")} />
      </Box>
    );
  }

  if (user) {
    return <Navigate to="/calendar" replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");

    const trimmedUsername = username.trim();
    const trimmedEmail = email.trim();
    if (!trimmedUsername || !trimmedEmail) {
      setError("missing_parameter");
      return;
    }
    if (trimmedUsername.length < 4) {
      setError("invalid_username");
      return;
    }
    if (!isValidEmail(trimmedEmail)) {
      setError("invalid_email");
      return;
    }

    try {
      await signupMutation.mutateAsync({
        username: trimmedUsername,
        email: trimmedEmail,
        language: normalizeLanguage(i18n.language),
      });
      setSubmittedEmail(trimmedEmail);
    } catch (err) {
      setError(getErrorCode(err));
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

        <Typography variant="h1" sx={{ mb: 1.5 }}>
          {t("auth.signUpTitle")}
        </Typography>

        {submittedEmail ? (
          <Stack spacing={2.5}>
            <Alert severity="success">{t("auth.signUpSuccess", { email: submittedEmail })}</Alert>
            <Box>
              <Button
                component={RouterLink}
                to="/login"
                variant="contained"
                startIcon={<ArrowBackIcon aria-hidden="true" />}
              >
                {t("auth.backToLogin")}
              </Button>
            </Box>
          </Stack>
        ) : !openRegistration ? (
          <Stack spacing={2.5}>
            <Alert severity="info">{t("errors.open_registration_disallowed")}</Alert>
            <Box>
              <Button
                component={RouterLink}
                to="/login"
                variant="outlined"
                startIcon={<ArrowBackIcon aria-hidden="true" />}
              >
                {t("auth.backToLogin")}
              </Button>
            </Box>
          </Stack>
        ) : (
          <>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
              {t("auth.signUpHelp")}
            </Typography>

            {error && (
              <Alert severity="error" sx={{ mb: 2.5 }}>
                {translateError(t, error)}
              </Alert>
            )}

            <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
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
                  id="email"
                  type="email"
                  label={t("common.email")}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  fullWidth
                  autoComplete="email"
                  disabled={submitting}
                />

                <Box sx={{ pt: 0.5 }}>
                  <Button
                    type="submit"
                    variant="contained"
                    startIcon={<PersonAddIcon aria-hidden="true" />}
                    disabled={submitting}
                  >
                    {t("auth.signUp")}
                  </Button>
                </Box>
              </Stack>
            </Box>

            <Divider sx={{ my: 2.5 }} />

            <Typography variant="body2" color="text.secondary">
              {t("auth.alreadyHaveAccount")}{" "}
              <MuiLink component={RouterLink} to="/login" underline="hover">
                {t("nav.login")}
              </MuiLink>
            </Typography>
          </>
        )}
      </CardContent>
    </Card>
  );
}
