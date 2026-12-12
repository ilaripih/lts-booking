import SaveIcon from "@mui/icons-material/Save";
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
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode } from "../api/client";
import { useSettingsQuery, useUpdateSettingsMutation } from "../api/queries/core";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";

export function HelpPage() {
  const { isAdmin } = useApp();
  const { t } = useTranslation();
  const settingsQuery = useSettingsQuery();
  const updateSettingsMutation = useUpdateSettingsMutation();
  const [draftHelpText, setDraftHelpText] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const helpText = draftHelpText ?? settingsQuery.data?.help_text ?? "";
  const loading = settingsQuery.isPending;
  const displayedError = error || (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSuccess("");
    setSaving(true);
    try {
      await updateSettingsMutation.mutateAsync({ help_text: helpText });
      setDraftHelpText(null);
      setSuccess("help.helpTextUpdated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 800, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("help.title")}
        </Typography>

        {displayedError && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, displayedError)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t(success)}
          </Alert>
        )}

        {loading ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : isAdmin ? (
          <Box component="form" onSubmit={(e) => void handleSubmit(e)}>
            <Stack spacing={2.5}>
              <TextField
                label={t("help.helpText")}
                value={helpText}
                onChange={(e) => setDraftHelpText(e.target.value)}
                multiline
                minRows={8}
                fullWidth
                disabled={saving}
              />
              <Box>
                <Button
                  type="submit"
                  variant="contained"
                  startIcon={<SaveIcon />}
                  disabled={saving}
                >
                  {t("common.save")}
                </Button>
              </Box>
            </Stack>
          </Box>
        ) : (
          <Typography
            component="div"
            variant="body1"
            sx={{ whiteSpace: "pre-wrap", lineHeight: 1.7, color: "text.primary" }}
          >
            {helpText}
          </Typography>
        )}
      </CardContent>
    </Card>
  );
}
