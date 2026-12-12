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
  FormControlLabel,
  Paper,
  Stack,
  Switch,
  TextField,
  ThemeProvider,
  Typography,
  useTheme,
} from "@mui/material";
import { useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode, getLogoUrl } from "../api/client";
import {
  useDeleteLogoMutation,
  useSettingsQuery,
  useUpdateSettingsMutation,
  useUploadLogoMutation,
} from "../api/queries/core";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import {
  createAppTheme,
  DEFAULT_PRIMARY_COLOR,
  DEFAULT_SECONDARY_COLOR,
  HEX_COLOR_PATTERN,
} from "../theme";

const MAX_LOGO_BYTES = 512 * 1024;
const MAX_SYSTEM_NAME_LENGTH = 100;

export function CustomizationPage() {
  const { isOwner, customization, setCustomization, setPublicCalendar } = useApp();
  const { t } = useTranslation();
  const outerTheme = useTheme();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const settingsQuery = useSettingsQuery();
  const updateSettingsMutation = useUpdateSettingsMutation();
  const uploadLogoMutation = useUploadLogoMutation();
  const deleteLogoMutation = useDeleteLogoMutation();

  const [draftSystemName, setDraftSystemName] = useState<string | null>(null);
  const [draftPrimaryColor, setDraftPrimaryColor] = useState<string | null>(null);
  const [draftSecondaryColor, setDraftSecondaryColor] = useState<string | null>(null);
  const [optimisticPublicCalendar, setOptimisticPublicCalendar] = useState<boolean | null>(null);

  const [saving, setSaving] = useState(false);
  const [logoBusy, setLogoBusy] = useState(false);
  const [publicCalendarBusy, setPublicCalendarBusy] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const systemName = draftSystemName ?? settingsQuery.data?.system_name ?? "";
  const primaryColor =
    draftPrimaryColor ?? (settingsQuery.data?.primary_color || DEFAULT_PRIMARY_COLOR);
  const secondaryColor =
    draftSecondaryColor ?? (settingsQuery.data?.secondary_color || DEFAULT_SECONDARY_COLOR);
  const logoVersion = settingsQuery.data?.logo_version ?? "";
  const publicCalendarEnabled =
    optimisticPublicCalendar ?? settingsQuery.data?.public_calendar ?? false;
  const loading = settingsQuery.isPending;
  const displayedError = error || (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");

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
  const previewTitle = systemName.trim() || t("nav.appTitle");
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
      await updateSettingsMutation.mutateAsync({
        system_name: trimmedName,
        primary_color: storedPrimary,
        secondary_color: storedSecondary,
      });
      setDraftSystemName(null);
      setDraftPrimaryColor(null);
      setDraftSecondaryColor(null);
      setCustomization({
        ...customization,
        system_name: trimmedName,
        primary_color: storedPrimary,
        secondary_color: storedSecondary,
        logo_version: logoVersion,
      });
      setSuccess("customization.updated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  function handleResetColors() {
    setDraftPrimaryColor(DEFAULT_PRIMARY_COLOR);
    setDraftSecondaryColor(DEFAULT_SECONDARY_COLOR);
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
      const result = await uploadLogoMutation.mutateAsync(file);
      setCustomization({
        ...customization,
        logo_version: result.logo_version,
      });
      setSuccess("customization.logoUploaded");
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
      await deleteLogoMutation.mutateAsync();
      setCustomization({
        ...customization,
        logo_version: "",
      });
      setSuccess("customization.logoDeleted");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setLogoBusy(false);
    }
  }

  async function handleTogglePublicCalendar(checked: boolean) {
    if (!isOwner) {
      return;
    }
    setError("");
    setSuccess("");
    setOptimisticPublicCalendar(checked);
    setPublicCalendarBusy(true);
    try {
      await updateSettingsMutation.mutateAsync({ public_calendar: checked });
      setPublicCalendar(checked);
      setSuccess("customization.publicCalendarUpdated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setOptimisticPublicCalendar(null);
      setPublicCalendarBusy(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 760, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("customization.title")}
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
        ) : (
          <Stack spacing={4}>
            <Box component="form" onSubmit={(e) => void handleSaveSettings(e)} noValidate>
              <Stack spacing={3}>
                <TextField
                  id="system_name"
                  label={t("customization.systemName")}
                  placeholder={t("nav.appTitle")}
                  helperText={t("customization.systemNameHelp")}
                  value={systemName}
                  onChange={(e) => setDraftSystemName(e.target.value)}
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
                    <Typography variant="h2">{t("customization.colorScheme")}</Typography>
                    <Button
                      type="button"
                      variant="outlined"
                      size="small"
                      startIcon={<RestartAltIcon aria-hidden="true" />}
                      onClick={handleResetColors}
                      disabled={saving}
                    >
                      {t("customization.resetDefaultColors")}
                    </Button>
                  </Stack>

                  <Stack direction={{ xs: "column", sm: "row" }} spacing={2.5}>
                    <Stack direction="row" spacing={1.5} sx={{ alignItems: "center", flex: 1 }}>
                      <Box
                        component="input"
                        type="color"
                        aria-label={`${t("customization.primaryColor")} (${t("customization.colorPreview")})`}
                        value={previewPrimary}
                        onChange={(e: ChangeEvent<HTMLInputElement>) =>
                          setDraftPrimaryColor(e.target.value)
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
                        label={t("customization.primaryColor")}
                        value={primaryColor}
                        onChange={(e) => setDraftPrimaryColor(e.target.value)}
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
                        aria-label={`${t("customization.secondaryColor")} (${t("customization.colorPreview")})`}
                        value={previewSecondary}
                        onChange={(e: ChangeEvent<HTMLInputElement>) =>
                          setDraftSecondaryColor(e.target.value)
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
                        label={t("customization.secondaryColor")}
                        value={secondaryColor}
                        onChange={(e) => setDraftSecondaryColor(e.target.value)}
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
                      component="section"
                      variant="outlined"
                      aria-label={t("customization.colorPreview")}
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
                          flexWrap: "wrap",
                        }}
                      >
                        <Typography variant="subtitle1" component="p" sx={{ fontWeight: 700 }}>
                          {previewTitle}
                        </Typography>
                        <Typography variant="caption" sx={{ opacity: 0.85 }}>
                          {t("customization.colorPreview")}
                        </Typography>
                      </Box>
                      <Stack
                        direction="row"
                        spacing={1.25}
                        useFlexGap
                        sx={{ p: 2, flexWrap: "wrap", bgcolor: "background.paper" }}
                      >
                        <Button variant="contained" color="primary" size="small" type="button">
                          {t("customization.primaryColor")}
                        </Button>
                        <Button variant="contained" color="secondary" size="small" type="button">
                          {t("customization.secondaryColor")}
                        </Button>
                        <Button variant="outlined" color="primary" size="small" type="button">
                          {t("calendar.book")}
                        </Button>
                      </Stack>
                    </Paper>
                  </ThemeProvider>
                </Box>

                <Box>
                  <Button
                    type="submit"
                    variant="contained"
                    startIcon={<SaveIcon aria-hidden="true" />}
                    disabled={saving}
                  >
                    {t("common.save")}
                  </Button>
                </Box>
              </Stack>
            </Box>

            <Divider />

            <Box>
              <Typography variant="h2" sx={{ mb: 0.75 }}>
                {t("customization.logo")}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
                {t("customization.logoHelp")}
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
                      {t("customization.noCustomLogo")}
                    </Typography>
                  )}
                </Paper>

                <Stack direction="row" spacing={1.25} useFlexGap sx={{ flexWrap: "wrap" }}>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".png,.svg,image/png,image/svg+xml"
                    hidden
                    onChange={(e) => void handleFileChange(e)}
                  />
                  <Button
                    variant="outlined"
                    startIcon={<UploadFileIcon aria-hidden="true" />}
                    disabled={logoBusy}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    {t("customization.uploadLogo")}
                  </Button>
                  {logoUrl && (
                    <Button
                      variant="outlined"
                      color="error"
                      startIcon={<DeleteIcon aria-hidden="true" />}
                      disabled={logoBusy}
                      onClick={() => setConfirmDeleteOpen(true)}
                    >
                      {t("customization.deleteLogo")}
                    </Button>
                  )}
                </Stack>
              </Stack>
            </Box>

            <Divider />

            <Box>
              <Typography variant="h2" sx={{ mb: 0.75 }}>
                {t("customization.calendarVisibility")}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                {t("customization.publicCalendarHelp")}
              </Typography>
              <FormControlLabel
                control={
                  <Switch
                    checked={publicCalendarEnabled}
                    disabled={!isOwner || publicCalendarBusy}
                    onChange={(e) => void handleTogglePublicCalendar(e.target.checked)}
                  />
                }
                label={t("customization.publicCalendarToggle")}
              />
              {!isOwner && (
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ display: "block", mt: 0.5 }}
                >
                  {t("customization.publicCalendarOwnerOnly")}
                </Typography>
              )}
            </Box>
          </Stack>
        )}

        <ConfirmDialog
          open={confirmDeleteOpen}
          title={t("customization.deleteLogo")}
          message={t("customization.deleteLogoConfirm")}
          confirmColor="error"
          onCancel={() => setConfirmDeleteOpen(false)}
          onConfirm={() => void handleDeleteLogo()}
        />
      </CardContent>
    </Card>
  );
}
