import PersonAddIcon from "@mui/icons-material/PersonAdd";
import { Alert, Box, Button, Card, CardContent, Stack, TextField, Typography } from "@mui/material";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "@tanstack/react-router";
import { getErrorCode } from "../api/client";
import { useSignupMutation } from "../api/queries/users";
import { normalizeLanguage, translateError } from "../i18n";
import { isValidEmail } from "../utils/password";

export function CreateUserPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const signupMutation = useSignupMutation();
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [error, setError] = useState("");
  const [created, setCreated] = useState<{ username: string; email: string } | null>(null);

  const saving = signupMutation.isPending;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setCreated(null);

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
      setCreated({ username: trimmedUsername, email: trimmedEmail });
      setUsername("");
      setEmail("");
    } catch (err) {
      setError(getErrorCode(err));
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
        {created && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t("user.createUserSuccess", created)}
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
              id="email"
              type="email"
              label={t("common.email")}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="off"
              required
              fullWidth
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
                onClick={() => void navigate({ to: "/users" })}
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
