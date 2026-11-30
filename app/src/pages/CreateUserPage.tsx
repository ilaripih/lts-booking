import PersonAddIcon from "@mui/icons-material/PersonAdd";
import { Alert, Box, Button, Card, CardContent, Stack, TextField, Typography } from "@mui/material";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";
import { api, getErrorCode } from "../api/client";
import { translateError } from "../i18n";

export function CreateUserPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");

    const trimmedUsername = username.trim();
    if (!trimmedUsername || !password) {
      setError("missing_parameter");
      return;
    }
    if (trimmedUsername.length < 4) {
      setError("invalid_username");
      return;
    }
    if (password.length < 6) {
      setError("short_password");
      return;
    }

    setSaving(true);
    try {
      await api.signup(trimmedUsername, password);
      void navigate("/users");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 520, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 1.5 }}>
          {t("user.createUser")}
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
          {t("user.createUserHelp")}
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
              autoComplete="off"
              required
              fullWidth
              disabled={saving}
            />
            <TextField
              id="password"
              type="password"
              label={t("common.password")}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              required
              fullWidth
              helperText={t("errors.short_password")}
              disabled={saving}
            />
            <Stack direction="row" spacing={1.5} useFlexGap sx={{ pt: 0.5, flexWrap: "wrap" }}>
              <Button
                type="submit"
                variant="contained"
                startIcon={<PersonAddIcon aria-hidden="true" />}
                disabled={saving}
              >
                {t("common.save")}
              </Button>
              <Button
                type="button"
                variant="text"
                color="inherit"
                disabled={saving}
                onClick={() => void navigate("/users")}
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
