import DeleteIcon from "@mui/icons-material/Delete";
import RestartAltIcon from "@mui/icons-material/RestartAlt";
import SaveIcon from "@mui/icons-material/Save";
import UploadFileIcon from "@mui/icons-material/UploadFile";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Divider,
  Paper,
  Stack,
  TextField,
  ThemeProvider,
  Typography,
  useTheme,
} from "@mui/material";
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { api, getErrorCode, getLogoUrl } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { t } from "../i18n/localize";
import {
  createAppTheme,
  DEFAULT_PRIMARY_COLOR,
  DEFAULT_SECONDARY_COLOR,
  HEX_COLOR_PATTERN,
} from "../theme";

const MAX_LOGO_BYTES = 512 * 1024;
const MAX_SYSTEM_NAME_LENGTH = 100;

export function CustomizationPage() {
  const { customization, setCustomization } = useApp();
  const outerTheme = useTheme();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [systemName, setSystemName] = useState("");
  const [primaryColor, setPrimaryColor] = useState(DEFAULT_PRIMARY_COLOR);
  const [secondaryColor, setSecondaryColor] = useState(DEFAULT_SECONDARY_COLOR);
  const [logoVersion, setLogoVersion] = useState("");

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [logoBusy, setLogoBusy] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const settings = await api.getSettings();
        if (!active) {
          return;
        }
        setSystemName(settings.system_name);
        setPrimaryColor(settings.primary_color || DEFAULT_PRIMARY_COLOR);
        setSecondaryColor(settings.secondary_color || DEFAULT_SECONDARY_COLOR);
        setLogoVersion(settings.logo_version);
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

  const previewPrimary = HEX_COLOR_PATTERN.test(primaryColor.trim())
    ? primaryColor.trim().toLowerCase()
    : DEFAULT_PRIMARY_COLOR;
  const previewSecondary = HEX_COLOR_PATTERN.test(secondaryColor.trim())
    ? secondaryColor.trim().toLowerCase()
    : DEFAULT_SECONDARY_COLOR;
  const previewTheme = createAppTheme({
    mode: outerTheme.palette.mode,
    primaryColor: previewPrimary,
    secondaryColor: previewSecondary,
  });
  const previewTitle = systemName.trim() || t("lts_booking");
  const logoUrl = getLogoUrl(logoVersion);

  async function handleSaveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSuccess("");

    const trimmedName = systemName.trim();
    const trimmedPrimary = primaryColor.trim().toLowerCase();
    const trimmedSecondary = secondaryColor.trim().toLowerCase();

    if (trimmedName.length > MAX_SYSTEM_NAME_LENGTH) {
      setError("invalid_system_name");
      return;
    }
    if (trimmedPrimary && !HEX_COLOR_PATTERN.test(trimmedPrimary)) {
      setError("invalid_color");
      return;
    }
    if (trimmedSecondary && !HEX_COLOR_PATTERN.test(trimmedSecondary)) {
      setError("invalid_color");
      return;
    }

    const storedPrimary = trimmedPrimary === DEFAULT_PRIMARY_COLOR ? "" : trimmedPrimary;
    const storedSecondary = trimmedSecondary === DEFAULT_SECONDARY_COLOR ? "" : trimmedSecondary;

    setSaving(true);
    try {
      await api.updateSettings({
        system_name: trimmedName,
        primary_color: storedPrimary,
        secondary_color: storedSecondary,
      });
      setSystemName(trimmedName);
      setPrimaryColor(storedPrimary || DEFAULT_PRIMARY_COLOR);
      setSecondaryColor(storedSecondary || DEFAULT_SECONDARY_COLOR);
      setCustomization({
        ...customization,
        system_name: trimmedName,
        primary_color: storedPrimary,
        secondary_color: storedSecondary,
        logo_version: logoVersion,
      });
      setSuccess("customization_updated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  function handleResetColors() {
    setPrimaryColor(DEFAULT_PRIMARY_COLOR);
    setSecondaryColor(DEFAULT_SECONDARY_COLOR);
  }

  async function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    // Reset input value so re-selecting the same file still triggers onChange.
    event.target.value = "";
    if (!file) {
      return;
    }

    setError("");
    setSuccess("");

    if (file.size > MAX_LOGO_BYTES) {
      setError("logo_too_large");
      return;
    }

    setLogoBusy(true);
    try {
      const result = await api.uploadLogo(file);
      setLogoVersion(result.logo_version);
      setCustomization({
        ...customization,
        logo_version: result.logo_version,
      });
      setSuccess("logo_uploaded");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setLogoBusy(false);
    }
  }

  async function handleDeleteLogo() {
    setConfirmDeleteOpen(false);
    setError("");
    setSuccess("");
    setLogoBusy(true);
    try {
      await api.deleteLogo();
      setLogoVersion("");
      setCustomization({
        ...customization,
        logo_version: "",
      });
      setSuccess("logo_deleted");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setLogoBusy(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 760, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("customization")}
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
        ) : (
          <Stack spacing={4}>
            <Box component="form" onSubmit={(e) => void handleSaveSettings(e)} noValidate>
              <Stack spacing={3}>
                <TextField
                  id="system_name"
                  label={t("system_name")}
                  placeholder={t("lts_booking")}
                  helperText={t("system_name_help")}
                  value={systemName}
                  onChange={(e) => setSystemName(e.target.value)}
                  fullWidth
                  disabled={saving}
                  slotProps={{ htmlInput: { maxLength: MAX_SYSTEM_NAME_LENGTH } }}
                />

                <Box>
                  <Stack
                    direction={{ xs: "column", sm: "row" }}
                    spacing={1.5}
                    sx={{
                      justifyContent: "space-between",
                      alignItems: { xs: "flex-start", sm: "center" },
                      mb: 2,
                    }}
                  >
                    <Typography variant="h2">{t("color_scheme")}</Typography>
                    <Button
                      type="button"
                      variant="outlined"
                      size="small"
                      startIcon={<RestartAltIcon />}
                      onClick={handleResetColors}
                      disabled={saving}
                    >
                      {t("reset_default_colors")}
                    </Button>
                  </Stack>

                  <Stack direction={{ xs: "column", sm: "row" }} spacing={2.5}>
                    <Stack direction="row" spacing={1.5} sx={{ alignItems: "center", flex: 1 }}>
                      <Box
                        component="input"
                        type="color"
                        aria-label={`${t("primary_color")} (${t("color_preview")})`}
                        value={previewPrimary}
                        onChange={(e: ChangeEvent<HTMLInputElement>) =>
                          setPrimaryColor(e.target.value)
                        }
                        disabled={saving}
                        sx={{
                          width: 48,
                          height: 48,
                          p: 0.25,
                          border: "1px solid",
                          borderColor: "divider",
                          borderRadius: 1.5,
                          bgcolor: "transparent",
                          cursor: "pointer",
                          flexShrink: 0,
                        }}
                      />
                      <TextField
                        id="primary_color"
                        label={t("primary_color")}
                        value={primaryColor}
                        onChange={(e) => setPrimaryColor(e.target.value)}
                        placeholder={DEFAULT_PRIMARY_COLOR}
                        fullWidth
                        disabled={saving}
                        error={
                          primaryColor.trim().length > 0 &&
                          !HEX_COLOR_PATTERN.test(primaryColor.trim())
                        }
                      />
                    </Stack>

                    <Stack direction="row" spacing={1.5} sx={{ alignItems: "center", flex: 1 }}>
                      <Box
                        component="input"
                        type="color"
                        aria-label={`${t("secondary_color")} (${t("color_preview")})`}
                        value={previewSecondary}
                        onChange={(e: ChangeEvent<HTMLInputElement>) =>
                          setSecondaryColor(e.target.value)
                        }
                        disabled={saving}
                        sx={{
                          width: 48,
                          height: 48,
                          p: 0.25,
                          border: "1px solid",
                          borderColor: "divider",
                          borderRadius: 1.5,
                          bgcolor: "transparent",
                          cursor: "pointer",
                          flexShrink: 0,
                        }}
                      />
                      <TextField
                        id="secondary_color"
                        label={t("secondary_color")}
                        value={secondaryColor}
                        onChange={(e) => setSecondaryColor(e.target.value)}
                        placeholder={DEFAULT_SECONDARY_COLOR}
                        fullWidth
                        disabled={saving}
                        error={
                          secondaryColor.trim().length > 0 &&
                          !HEX_COLOR_PATTERN.test(secondaryColor.trim())
                        }
                      />
                    </Stack>
                  </Stack>

                  <ThemeProvider theme={previewTheme}>
                    <Paper
                      variant="outlined"
                      sx={{
                        mt: 2.5,
                        overflow: "hidden",
                        borderColor: "divider",
                      }}
                    >
                      <Box
                        sx={{
                          px: 2,
                          py: 1.25,
                          bgcolor: "primary.main",
                          color: "primary.contrastText",
                          display: "flex",
                          alignItems: "center",
                          gap: 1.5,
                        }}
                      >
                        <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
                          {previewTitle}
                        </Typography>
                        <Typography variant="caption" sx={{ opacity: 0.85 }}>
                          {t("color_preview")}
                        </Typography>
                      </Box>
                      <Stack
                        direction="row"
                        spacing={1.5}
                        sx={{ p: 2, flexWrap: "wrap", bgcolor: "background.paper" }}
                      >
                        <Button variant="contained" color="primary" size="small" type="button">
                          {t("primary_color")}
                        </Button>
                        <Button variant="contained" color="secondary" size="small" type="button">
                          {t("secondary_color")}
                        </Button>
                        <Button variant="outlined" color="primary" size="small" type="button">
                          {t("book")}
                        </Button>
                      </Stack>
                    </Paper>
                  </ThemeProvider>
                </Box>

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

            <Divider />

            <Box>
              <Typography variant="h2" sx={{ mb: 0.75 }}>
                {t("logo")}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
                {t("logo_help")}
              </Typography>

              <Stack
                direction={{ xs: "column", sm: "row" }}
                spacing={2.5}
                sx={{ alignItems: { xs: "flex-start", sm: "center" } }}
              >
                <Paper
                  variant="outlined"
                  sx={{
                    width: 140,
                    height: 96,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    p: 1.5,
                    bgcolor: "action.hover",
                    borderColor: "divider",
                    flexShrink: 0,
                  }}
                >
                  {logoUrl ? (
                    <Box
                      component="img"
                      src={logoUrl}
                      alt={previewTitle}
                      sx={{
                        maxWidth: "100%",
                        maxHeight: "100%",
                        objectFit: "contain",
                        display: "block",
                      }}
                    />
                  ) : (
                    <Typography
                      variant="caption"
                      color="text.secondary"
                      sx={{ textAlign: "center" }}
                    >
                      {t("no_custom_logo")}
                    </Typography>
                  )}
                </Paper>

                <Stack direction="row" spacing={1.5} sx={{ flexWrap: "wrap" }}>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".png,.svg,image/png,image/svg+xml"
                    hidden
                    onChange={(e) => void handleFileChange(e)}
                  />
                  <Button
                    variant="outlined"
                    startIcon={<UploadFileIcon />}
                    disabled={logoBusy}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    {t("upload_logo")}
                  </Button>
                  {logoUrl && (
                    <Button
                      variant="outlined"
                      color="error"
                      startIcon={<DeleteIcon />}
                      disabled={logoBusy}
                      onClick={() => setConfirmDeleteOpen(true)}
                    >
                      {t("delete_logo")}
                    </Button>
                  )}
                </Stack>
              </Stack>
            </Box>
          </Stack>
        )}

        <ConfirmDialog
          open={confirmDeleteOpen}
          title={t("delete_logo")}
          message={t("delete_logo_confirm")}
          confirmColor="error"
          onCancel={() => setConfirmDeleteOpen(false)}
          onConfirm={() => void handleDeleteLogo()}
        />
      </CardContent>
    </Card>
  );
}
