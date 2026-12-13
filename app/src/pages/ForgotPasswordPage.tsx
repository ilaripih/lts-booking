import ArrowBackIcon from "@mui/icons-material/ArrowBack";
import SendIcon from "@mui/icons-material/Send";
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
import { Navigate } from "@tanstack/react-router";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode, getLogoUrl } from "../api/client";
import { useForgotPasswordMutation } from "../api/queries/auth";
import { RouterButton, RouterMuiLink } from "../components/RouterLinks";
import { useApp } from "../context/AppContext";
import { normalizeLanguage, translateError } from "../i18n";
import { isValidEmail } from "../utils/password";

export function ForgotPasswordPage() {
  const { user, sessionLoading, customization } = useApp();
  const { t, i18n } = useTranslation();
  const forgotPasswordMutation = useForgotPasswordMutation();

  const [email, setEmail] = useState("");
  const [error, setError] = useState("");
  const [sent, setSent] = useState(false);

  const submitting = forgotPasswordMutation.isPending;
  const logoUrl = getLogoUrl(customization.logo_version);
  const appTitle = customization.system_name || t("nav.appTitle");

  if (sessionLoading) {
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

    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      setError("missing_parameter");
      return;
    }
    if (!isValidEmail(trimmedEmail)) {
      setError("invalid_email");
      return;
    }

    try {
      await forgotPasswordMutation.mutateAsync({
        email: trimmedEmail,
        language: normalizeLanguage(i18n.language),
      });
      setSent(true);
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
          {t("auth.forgotPasswordTitle")}
        </Typography>

        {sent ? (
          <Stack spacing={2.5}>
            <Alert severity="success">{t("auth.forgotPasswordSent")}</Alert>
            <Box>
              <RouterButton
                to="/login"
                variant="contained"
                startIcon={<ArrowBackIcon aria-hidden="true" />}
              >
                {t("auth.backToLogin")}
              </RouterButton>
            </Box>
          </Stack>
        ) : (
          <>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
              {t("auth.forgotPasswordHelp")}
            </Typography>

            {error && (
              <Alert severity="error" sx={{ mb: 2.5 }}>
                {translateError(t, error)}
              </Alert>
            )}

            <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
              <Stack spacing={2.5}>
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
                    startIcon={<SendIcon aria-hidden="true" />}
                    disabled={submitting}
                  >
                    {t("auth.sendResetLink")}
                  </Button>
                </Box>
              </Stack>
            </Box>

            <Divider sx={{ my: 2.5 }} />

            <RouterMuiLink to="/login" variant="body2" underline="hover">
              {t("auth.backToLogin")}
            </RouterMuiLink>
          </>
        )}
      </CardContent>
    </Card>
  );
}
