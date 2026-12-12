import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  TextField,
} from "@mui/material";
import { useId, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, getErrorCode } from "../api/client";
import { normalizeLanguage, translateError } from "../i18n";

interface AdminResetTwoFactorDialogProps {
  username: string | null;
  onClose: () => void;
  onSuccess: (username: string) => void;
}

export function AdminResetTwoFactorDialog({
  username,
  onClose,
  onSuccess,
}: AdminResetTwoFactorDialogProps) {
  const { t, i18n } = useTranslation();
  const titleId = useId();
  const descId = useId();

  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const open = Boolean(username);

  function handleClose() {
    if (submitting) {
      return;
    }
    setPassword("");
    setError("");
    onClose();
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!username) {
      return;
    }
    setError("");

    if (!password) {
      setError("missing_parameter");
      return;
    }

    setSubmitting(true);
    try {
      await api.adminResetTwoFactor(username, password, normalizeLanguage(i18n.language));
      const target = username;
      setPassword("");
      setError("");
      onSuccess(target);
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog
      open={open}
      onClose={handleClose}
      maxWidth="xs"
      fullWidth
      aria-labelledby={titleId}
      aria-describedby={descId}
    >
      <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
        <DialogTitle id={titleId}>{t("twoFactor.adminResetDialogTitle")}</DialogTitle>
        <DialogContent>
          <DialogContentText id={descId} sx={{ mb: 2 }}>
            {t("twoFactor.adminResetConfirmPrompt", { username: username ?? "" })}
          </DialogContentText>
          {error && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {translateError(t, error)}
            </Alert>
          )}
          <TextField
            id="admin-reset-2fa-password"
            type="password"
            label={t("auth.currentPassword")}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
            fullWidth
            disabled={submitting}
          />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={handleClose} disabled={submitting}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" color="warning" variant="contained" disabled={submitting}>
            {t("twoFactor.adminResetButton")}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
}
