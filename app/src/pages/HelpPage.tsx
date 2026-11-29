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
import { useEffect, useState, type FormEvent } from "react";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
import { t } from "../i18n/localize";

export function HelpPage() {
  const { isAdmin } = useApp();
  const [helpText, setHelpText] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      try {
        const settings = await api.getSettings();
        if (active) {
          setHelpText(settings.help_text);
        }
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSuccess("");
    setSaving(true);
    try {
      await api.updateSettings({ help_text: helpText });
      setSuccess("help_text_updated");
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
          {t("help")}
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

        {loading ? (
          <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress />
          </Box>
        ) : isAdmin ? (
          <Box component="form" onSubmit={(e) => void handleSubmit(e)}>
            <Stack spacing={2.5}>
              <TextField
                label={t("help_text")}
                value={helpText}
                onChange={(e) => setHelpText(e.target.value)}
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
                  {t("save")}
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
