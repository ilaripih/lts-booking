import SaveIcon from "@mui/icons-material/Save";
import { Alert, Box, Button, Card, CardContent, Stack, TextField, Typography } from "@mui/material";
import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
import { t } from "../i18n/localize";

export function ChangePasswordPage() {
  const { user } = useApp();
  const navigate = useNavigate();

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [saving, setSaving] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSuccess("");

    if (!currentPassword || !newPassword) {
      setError("missing_parameter");
      return;
    }

    if (newPassword.length < 6) {
      setError("short_password");
      return;
    }

    setSaving(true);
    try {
      await api.updateUserPassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setSuccess("password_updated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 480, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("change_password")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {t(error)}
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
              label={t("current_password")}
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
              label={t("new_password")}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
              fullWidth
              autoComplete="new-password"
              helperText={t("short_password")}
              disabled={saving}
            />
            <Stack direction="row" spacing={1.5} sx={{ pt: 0.5 }}>
              <Button type="submit" variant="contained" startIcon={<SaveIcon />} disabled={saving}>
                {t("save")}
              </Button>
              <Button
                type="button"
                variant="text"
                color="inherit"
                disabled={saving}
                onClick={() =>
                  void navigate(user ? `/settings/${user.username}` : "/settings", {
                    replace: true,
                  })
                }
              >
                {t("cancel")}
              </Button>
            </Stack>
          </Stack>
        </Box>
      </CardContent>
    </Card>
  );
}
