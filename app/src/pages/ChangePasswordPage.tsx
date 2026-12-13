import SaveIcon from "@mui/icons-material/Save";
import { Alert, Box, Button, Card, CardContent, Stack, TextField, Typography } from "@mui/material";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "@tanstack/react-router";
import { getErrorCode } from "../api/client";
import { useUpdateUserPasswordMutation } from "../api/queries/users";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import {
  MIN_PASSWORD_LENGTH,
  passwordCharacterCount,
  validateNewPassword,
} from "../utils/password";

export function ChangePasswordPage() {
  const { user } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const updatePasswordMutation = useUpdateUserPasswordMutation();

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const saving = updatePasswordMutation.isPending;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSuccess("");

    if (!currentPassword || !newPassword || !confirmPassword) {
      setError("missing_parameter");
      return;
    }

    const passwordErr = validateNewPassword(newPassword);
    if (passwordErr) {
      setError(passwordErr);
      return;
    }

    if (newPassword !== confirmPassword) {
      setError("passwords_do_not_match");
      return;
    }

    try {
      await updatePasswordMutation.mutateAsync({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setSuccess("auth.passwordUpdated");
    } catch (err) {
      setError(getErrorCode(err));
    }
  }

  const charCount = passwordCharacterCount(newPassword);

  return (
    <Card sx={{ maxWidth: 480, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("auth.changePassword")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t(success)}
          </Alert>
        )}

        <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
          <Stack spacing={2.5}>
            <TextField
              id="current_password"
              type="password"
              label={t("auth.currentPassword")}
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
              fullWidth
              autoComplete="current-password"
              disabled={saving}
            />
            <TextField
              id="new_password"
              type="password"
              label={t("auth.newPassword")}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
              fullWidth
              autoComplete="new-password"
              helperText={`${t("errors.short_password")} (${t("auth.passwordLengthProgress", {
                count: charCount,
                min: MIN_PASSWORD_LENGTH,
              })})`}
              disabled={saving}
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
              disabled={saving}
            />
            <Stack direction="row" spacing={1.5} useFlexGap sx={{ pt: 0.5, flexWrap: "wrap" }}>
              <Button
                type="submit"
                variant="contained"
                startIcon={<SaveIcon aria-hidden="true" />}
                disabled={saving}
              >
                {t("common.save")}
              </Button>
              <Button
                type="button"
                variant="text"
                color="inherit"
                disabled={saving}
                onClick={() =>
                  void navigate(
                    user
                      ? {
                          to: "/settings/$username",
                          params: { username: user.username },
                          replace: true,
                        }
                      : { to: "/settings", replace: true },
                  )
                }
              >
                {t("common.cancel")}
              </Button>
            </Stack>
          </Stack>
        </Box>
      </CardContent>
    </Card>
  );
}
