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
  ThemeProvider,
  Typography,
  useTheme,
} from "@mui/material";
import { revalidateLogic } from "@tanstack/react-form";
import { useRef, useState, type ChangeEvent } from "react";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { getErrorCode, getLogoUrl } from "../api/client";
import {
  useDeleteLogoMutation,
  useSettingsQuery,
  useUpdateSettingsMutation,
  useUploadLogoMutation,
} from "../api/queries/core";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { SmtpSettingsSection } from "../components/SmtpSettingsSection";
import { useApp } from "../context/AppContext";
import { syncCleanField, useAppForm, useSyncQueryForm } from "../forms";
import { translateError, type TranslationKey } from "../i18n";
import {
  createAppTheme,
  DEFAULT_PRIMARY_COLOR,
  DEFAULT_SECONDARY_COLOR,
  HEX_COLOR_PATTERN,
} from "../theme";

const MAX_LOGO_BYTES = 512 * 1024;
const MAX_SYSTEM_NAME_LENGTH = 100;

const optionalHexColorSchema = z.string().refine(
  (value) => {
    const trimmed = value.trim();
    return trimmed.length === 0 || HEX_COLOR_PATTERN.test(trimmed);
  },
  { message: "invalid_color" },
);

const customizationFormSchema = z.object({
  system_name: z.string().refine((value) => value.trim().length <= MAX_SYSTEM_NAME_LENGTH, {
    message: "invalid_system_name",
  }),
  primary_color: optionalHexColorSchema,
  secondary_color: optionalHexColorSchema,
});

type CustomizationFormValues = z.infer<typeof customizationFormSchema>;

export function CustomizationPage() {
  const { isOwner } = useApp();
  const { t } = useTranslation();
  const settingsQuery = useSettingsQuery();
  const saveSettingsMutation = useUpdateSettingsMutation();
  const togglePublicCalendarMutation = useUpdateSettingsMutation();
  const uploadLogoMutation = useUploadLogoMutation();
  const deleteLogoMutation = useDeleteLogoMutation();

  const [optimisticPublicCalendar, setOptimisticPublicCalendar] = useState<boolean | null>(null);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const saving = saveSettingsMutation.isPending;
  const logoBusy = uploadLogoMutation.isPending || deleteLogoMutation.isPending;
  const publicCalendarBusy = togglePublicCalendarMutation.isPending;
  const loading = settingsQuery.isPending;
  const displayedError = error || (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");

  const serverValues: CustomizationFormValues = {
    system_name: settingsQuery.data?.system_name ?? "",
    primary_color: settingsQuery.data?.primary_color || DEFAULT_PRIMARY_COLOR,
    secondary_color: settingsQuery.data?.secondary_color || DEFAULT_SECONDARY_COLOR,
  };
  const logoVersion = settingsQuery.data?.logo_version ?? "";
  const publicCalendarEnabled =
    optimisticPublicCalendar ?? settingsQuery.data?.public_calendar ?? false;

  async function handleSaveSettings(
    values: CustomizationFormValues,
  ): Promise<CustomizationFormValues | null> {
    setError("");
    setSuccess("");

    const trimmedName = values.system_name.trim();
    const trimmedPrimary = values.primary_color.trim().toLowerCase();
    const trimmedSecondary = values.secondary_color.trim().toLowerCase();
    const storedPrimary = trimmedPrimary === DEFAULT_PRIMARY_COLOR ? "" : trimmedPrimary;
    const storedSecondary = trimmedSecondary === DEFAULT_SECONDARY_COLOR ? "" : trimmedSecondary;

    try {
      await saveSettingsMutation.mutateAsync({
        system_name: trimmedName,
        primary_color: storedPrimary,
        secondary_color: storedSecondary,
      });
      setSuccess("customization.updated");
      return {
        system_name: trimmedName,
        primary_color: storedPrimary || DEFAULT_PRIMARY_COLOR,
        secondary_color: storedSecondary || DEFAULT_SECONDARY_COLOR,
      };
    } catch (err) {
      setError(getErrorCode(err));
      return null;
    }
  }

  async function handleUploadLogo(file: File) {
    setError("");
    setSuccess("");

    if (file.size > MAX_LOGO_BYTES) {
      setError("logo_too_large");
      return;
    }

    try {
      await uploadLogoMutation.mutateAsync(file);
      setSuccess("customization.logoUploaded");
    } catch (err) {
      setError(getErrorCode(err));
    }
  }

  async function handleDeleteLogo() {
    setConfirmDeleteOpen(false);
    setError("");
    setSuccess("");
    try {
      await deleteLogoMutation.mutateAsync();
      setSuccess("customization.logoDeleted");
    } catch (err) {
      setError(getErrorCode(err));
    }
  }

  async function handleTogglePublicCalendar(checked: boolean) {
    if (!isOwner) {
      return;
    }
    setError("");
    setSuccess("");
    setOptimisticPublicCalendar(checked);
    try {
      await togglePublicCalendarMutation.mutateAsync({ public_calendar: checked });
      setSuccess("customization.publicCalendarUpdated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setOptimisticPublicCalendar(null);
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
          <CustomizationSections
            serverValues={serverValues}
            logoVersion={logoVersion}
            publicCalendarEnabled={publicCalendarEnabled}
            isOwner={isOwner}
            saving={saving}
            logoBusy={logoBusy}
            publicCalendarBusy={publicCalendarBusy}
            onSaveSettings={handleSaveSettings}
            onUploadLogo={handleUploadLogo}
            onRequestDeleteLogo={() => setConfirmDeleteOpen(true)}
            onTogglePublicCalendar={handleTogglePublicCalendar}
          />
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

interface CustomizationSectionsProps {
  serverValues: CustomizationFormValues;
  logoVersion: string;
  publicCalendarEnabled: boolean;
  isOwner: boolean;
  saving: boolean;
  logoBusy: boolean;
  publicCalendarBusy: boolean;
  onSaveSettings: (values: CustomizationFormValues) => Promise<CustomizationFormValues | null>;
  onUploadLogo: (file: File) => Promise<void>;
  onRequestDeleteLogo: () => void;
  onTogglePublicCalendar: (checked: boolean) => Promise<void>;
}

function CustomizationSections({
  serverValues,
  logoVersion,
  publicCalendarEnabled,
  isOwner,
  saving,
  logoBusy,
  publicCalendarBusy,
  onSaveSettings,
  onUploadLogo,
  onRequestDeleteLogo,
  onTogglePublicCalendar,
}: CustomizationSectionsProps) {
  const { t } = useTranslation();
  const outerTheme = useTheme();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const logoUrl = getLogoUrl(logoVersion);

  const form = useAppForm({
    defaultValues: serverValues,
    validationLogic: revalidateLogic({ mode: "blur", modeAfterSubmission: "change" }),
    validators: {
      onDynamic: customizationFormSchema,
    },
    onSubmit: async ({ value }) => {
      const saved = await onSaveSettings(value);
      if (saved) {
        form.reset(saved);
      }
    },
  });

  useSyncQueryForm(form, serverValues, {
    onSyncDirty: (next) => {
      syncCleanField(form, "system_name", next.system_name);
      syncCleanField(form, "primary_color", next.primary_color);
      syncCleanField(form, "secondary_color", next.secondary_color);
    },
  });

  function handleResetColors() {
    form.setFieldValue("primary_color", DEFAULT_PRIMARY_COLOR);
    form.setFieldValue("secondary_color", DEFAULT_SECONDARY_COLOR);
  }

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    // Reset input value so re-selecting the same file still triggers onChange.
    event.target.value = "";
    if (!file) {
      return;
    }
    void onUploadLogo(file);
  }

  return (
    <Stack spacing={4}>
      <Box
        component="form"
        onSubmit={(e) => {
          e.preventDefault();
          void form.handleSubmit();
        }}
        noValidate
      >
        <Stack spacing={3}>
          <form.AppField name="system_name">
            {(field) => (
              <field.TextField
                id="system_name"
                label={t("customization.systemName")}
                placeholder={t("nav.appTitle")}
                helperText={t("customization.systemNameHelp")}
                fullWidth
                disabled={saving}
                slotProps={{ htmlInput: { maxLength: MAX_SYSTEM_NAME_LENGTH } }}
              />
            )}
          </form.AppField>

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
              <form.AppField name="primary_color">
                {(field) => {
                  const trimmed = field.state.value.trim();
                  const pickerPrimary = HEX_COLOR_PATTERN.test(trimmed)
                    ? trimmed.toLowerCase()
                    : DEFAULT_PRIMARY_COLOR;
                  return (
                    <Stack direction="row" spacing={1.5} sx={{ alignItems: "flex-start", flex: 1 }}>
                      <Box
                        component="input"
                        type="color"
                        aria-label={`${t("customization.primaryColor")} (${t("customization.colorPreview")})`}
                        value={pickerPrimary}
                        onChange={(e: ChangeEvent<HTMLInputElement>) =>
                          field.handleChange(e.target.value)
                        }
                        disabled={saving}
                        sx={{
                          width: 48,
                          height: 48,
                          mt: 0.5,
                          p: 0.25,
                          border: "1px solid",
                          borderColor: "divider",
                          borderRadius: 1.5,
                          bgcolor: "transparent",
                          cursor: "pointer",
                          flexShrink: 0,
                        }}
                      />
                      <field.TextField
                        id="primary_color"
                        label={t("customization.primaryColor")}
                        placeholder={DEFAULT_PRIMARY_COLOR}
                        fullWidth
                        disabled={saving}
                      />
                    </Stack>
                  );
                }}
              </form.AppField>

              <form.AppField name="secondary_color">
                {(field) => {
                  const trimmed = field.state.value.trim();
                  const pickerSecondary = HEX_COLOR_PATTERN.test(trimmed)
                    ? trimmed.toLowerCase()
                    : DEFAULT_SECONDARY_COLOR;
                  return (
                    <Stack direction="row" spacing={1.5} sx={{ alignItems: "flex-start", flex: 1 }}>
                      <Box
                        component="input"
                        type="color"
                        aria-label={`${t("customization.secondaryColor")} (${t("customization.colorPreview")})`}
                        value={pickerSecondary}
                        onChange={(e: ChangeEvent<HTMLInputElement>) =>
                          field.handleChange(e.target.value)
                        }
                        disabled={saving}
                        sx={{
                          width: 48,
                          height: 48,
                          mt: 0.5,
                          p: 0.25,
                          border: "1px solid",
                          borderColor: "divider",
                          borderRadius: 1.5,
                          bgcolor: "transparent",
                          cursor: "pointer",
                          flexShrink: 0,
                        }}
                      />
                      <field.TextField
                        id="secondary_color"
                        label={t("customization.secondaryColor")}
                        placeholder={DEFAULT_SECONDARY_COLOR}
                        fullWidth
                        disabled={saving}
                      />
                    </Stack>
                  );
                }}
              </form.AppField>
            </Stack>

            <form.Subscribe selector={(state) => state.values}>
              {(values) => {
                const previewPrimary = HEX_COLOR_PATTERN.test(values.primary_color.trim())
                  ? values.primary_color.trim().toLowerCase()
                  : DEFAULT_PRIMARY_COLOR;
                const previewSecondary = HEX_COLOR_PATTERN.test(values.secondary_color.trim())
                  ? values.secondary_color.trim().toLowerCase()
                  : DEFAULT_SECONDARY_COLOR;
                const previewTheme = createAppTheme({
                  mode: outerTheme.palette.mode,
                  primaryColor: previewPrimary,
                  secondaryColor: previewSecondary,
                });
                const previewTitle = values.system_name.trim() || t("nav.appTitle");

                return (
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
                );
              }}
            </form.Subscribe>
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
              <form.Subscribe selector={(state) => state.values.system_name}>
                {(systemName) => (
                  <Box
                    component="img"
                    src={logoUrl}
                    alt={systemName.trim() || t("nav.appTitle")}
                    sx={{
                      maxWidth: "100%",
                      maxHeight: "100%",
                      objectFit: "contain",
                      display: "block",
                    }}
                  />
                )}
              </form.Subscribe>
            ) : (
              <Typography variant="caption" color="text.secondary" sx={{ textAlign: "center" }}>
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
              onChange={handleFileChange}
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
                onClick={onRequestDeleteLogo}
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
              onChange={(e) => void onTogglePublicCalendar(e.target.checked)}
            />
          }
          label={t("customization.publicCalendarToggle")}
        />
        {!isOwner && (
          <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 0.5 }}>
            {t("customization.publicCalendarOwnerOnly")}
          </Typography>
        )}
      </Box>

      {isOwner && (
        <>
          <Divider />
          <SmtpSettingsSection />
        </>
      )}
    </Stack>
  );
}
