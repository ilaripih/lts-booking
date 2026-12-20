import SaveIcon from "@mui/icons-material/Save";
import SendIcon from "@mui/icons-material/Send";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  MenuItem,
  Paper,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { revalidateLogic } from "@tanstack/react-form";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { getErrorCode } from "../api/client";
import {
  useSmtpSettingsQuery,
  useTestSmtpSettingsMutation,
  useUpdateSmtpSettingsMutation,
} from "../api/queries/core";
import { useApp } from "../context/AppContext";
import { syncCleanField, useAppForm, useSyncQueryForm } from "../forms";
import { normalizeLanguage, translateError } from "../i18n";
import type { SmtpSettings, SmtpTlsMode } from "../types/api";

interface SmtpFormValues {
  host: string;
  port: string;
  tls_mode: "starttls" | "tls" | "none";
  from: string;
  username: string;
  password: string;
}

const DEFAULT_SMTP_PORT = "587";
const VALID_TLS_MODES = ["starttls", "tls", "none"] as const;

function normalizeTlsMode(
  mode: SmtpTlsMode | undefined,
  port: string,
): "starttls" | "tls" | "none" {
  if (mode === "starttls" || mode === "tls" || mode === "none") {
    return mode;
  }
  return port === "465" ? "tls" : "starttls";
}

function isValidPort(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) {
    return true;
  }
  if (!/^\d{1,5}$/.test(trimmed)) {
    return false;
  }
  const num = Number.parseInt(trimmed, 10);
  return num >= 1 && num <= 65535;
}

function isValidFromAddress(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) {
    return false;
  }
  const angleMatch = /<([^<>]+)>$/.exec(trimmed);
  const emailPart = angleMatch ? angleMatch[1].trim() : trimmed;
  return z.email().safeParse(emailPart).success;
}

const smtpFormSchema = z
  .object({
    host: z.string(),
    port: z.string(),
    tls_mode: z.enum(VALID_TLS_MODES),
    from: z.string(),
    username: z.string(),
    password: z.string(),
  })
  .superRefine((data, ctx) => {
    const host = data.host.trim();
    if (!host) {
      return;
    }
    if (host.includes("://") || /\s/.test(host) || host.includes("/")) {
      ctx.addIssue({
        code: "custom",
        path: ["host"],
        message: "invalid_smtp_host",
      });
    }
    if (!isValidPort(data.port)) {
      ctx.addIssue({
        code: "custom",
        path: ["port"],
        message: "invalid_smtp_port",
      });
    }
    if (!isValidFromAddress(data.from)) {
      ctx.addIssue({
        code: "custom",
        path: ["from"],
        message: "invalid_smtp_from",
      });
    }
  });

function toFormValues(settings: SmtpSettings | undefined): SmtpFormValues {
  const port = settings?.port || DEFAULT_SMTP_PORT;
  return {
    host: settings?.host ?? "",
    port,
    tls_mode: normalizeTlsMode(settings?.tls_mode, port),
    from: settings?.from ?? "",
    username: settings?.username ?? "",
    password: "",
  };
}

export function SmtpSettingsSection() {
  const { user } = useApp();
  const { t, i18n } = useTranslation();
  const smtpQuery = useSmtpSettingsQuery(true);
  const updateMutation = useUpdateSmtpSettingsMutation();
  const testMutation = useTestSmtpSettingsMutation();

  const [clearPassword, setClearPassword] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [saveSuccess, setSaveSuccess] = useState(false);

  const [testRecipient, setTestRecipient] = useState<string | null>(null);
  const [testError, setTestError] = useState("");
  const [testSentTo, setTestSentTo] = useState("");

  const loading = smtpQuery.isPending;
  const saving = updateMutation.isPending;
  const testing = testMutation.isPending;
  const settings = smtpQuery.data;
  const isConfigured = Boolean(settings?.host);
  const hasPassword = Boolean(settings?.has_password);
  const encryptionKeyConfigured = settings?.encryption_key_configured ?? true;

  const displayedLoadError = smtpQuery.error ? getErrorCode(smtpQuery.error) : "";
  const effectiveRecipient = testRecipient ?? user?.email ?? "";

  async function handleSave(values: SmtpFormValues): Promise<SmtpFormValues | null> {
    setSaveError("");
    setSaveSuccess(false);
    setTestError("");
    setTestSentTo("");

    const trimmedHost = values.host.trim();
    const payload =
      trimmedHost === ""
        ? { host: "" }
        : {
            host: trimmedHost,
            port: values.port.trim() || DEFAULT_SMTP_PORT,
            tls_mode: values.tls_mode,
            from: values.from.trim(),
            username: values.username.trim(),
            ...(values.password !== ""
              ? { password: values.password }
              : clearPassword
                ? { clear_password: true }
                : {}),
          };

    try {
      const updated = await updateMutation.mutateAsync(payload);
      setClearPassword(false);
      setSaveSuccess(true);
      return toFormValues(updated);
    } catch (err) {
      setSaveError(getErrorCode(err));
      return null;
    }
  }

  async function handleSendTestEmail(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setTestError("");
    setTestSentTo("");

    const trimmedTo = effectiveRecipient.trim();
    if (!trimmedTo || !z.email().safeParse(trimmedTo).success) {
      setTestError("invalid_email");
      return;
    }

    try {
      const result = await testMutation.mutateAsync({
        to: trimmedTo,
        language: normalizeLanguage(i18n.language),
      });
      setTestSentTo(result.sent_to);
    } catch (err) {
      setTestError(getErrorCode(err));
    }
  }

  const serverValues = toFormValues(settings);

  return (
    <Box component="section" aria-labelledby="smtp-settings-heading">
      <Stack
        direction={{ xs: "column", sm: "row" }}
        spacing={1}
        sx={{
          justifyContent: "space-between",
          alignItems: { xs: "flex-start", sm: "center" },
          mb: 1,
        }}
      >
        <Typography id="smtp-settings-heading" variant="h2">
          {t("smtp.title")}
        </Typography>
        {settings && (
          <Chip
            size="small"
            color={isConfigured ? "success" : "default"}
            label={isConfigured ? t("smtp.statusConfigured") : t("smtp.statusNotConfigured")}
          />
        )}
      </Stack>

      <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
        {t("smtp.description")}
      </Typography>

      {loading ? (
        <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 3 }}>
          <CircularProgress size={28} aria-label={t("common.loading")} />
        </Box>
      ) : (
        <>
          {displayedLoadError && (
            <Alert severity="error" sx={{ mb: 2.5 }}>
              {translateError(t, displayedLoadError)}
            </Alert>
          )}
          {settings && !encryptionKeyConfigured && (
            <Alert severity="warning" sx={{ mb: 2.5 }}>
              {t("smtp.encryptionKeyMissing")}
            </Alert>
          )}
          {saveError && (
            <Alert severity="error" sx={{ mb: 2.5 }}>
              {translateError(t, saveError)}
            </Alert>
          )}
          {saveSuccess && (
            <Alert severity="success" sx={{ mb: 2.5 }}>
              {t("smtp.saved")}
            </Alert>
          )}

          {settings && (
            <SmtpSettingsForm
              serverValues={serverValues}
              isConfigured={isConfigured}
              hasPassword={hasPassword}
              encryptionKeyConfigured={encryptionKeyConfigured}
              clearPassword={clearPassword}
              saving={saving}
              testing={testing}
              testRecipient={effectiveRecipient}
              testError={testError}
              testSentTo={testSentTo}
              onChangeClearPassword={setClearPassword}
              onChangeTestRecipient={(value) => {
                setTestRecipient(value);
                if (testError) {
                  setTestError("");
                }
              }}
              onSave={handleSave}
              onSendTestEmail={handleSendTestEmail}
            />
          )}
        </>
      )}
    </Box>
  );
}

interface SmtpSettingsFormProps {
  serverValues: SmtpFormValues;
  isConfigured: boolean;
  hasPassword: boolean;
  encryptionKeyConfigured: boolean;
  clearPassword: boolean;
  saving: boolean;
  testing: boolean;
  testRecipient: string;
  testError: string;
  testSentTo: string;
  onChangeClearPassword: (clear: boolean) => void;
  onChangeTestRecipient: (value: string) => void;
  onSave: (values: SmtpFormValues) => Promise<SmtpFormValues | null>;
  onSendTestEmail: (event: FormEvent<HTMLFormElement>) => Promise<void>;
}

function SmtpSettingsForm({
  serverValues,
  isConfigured,
  hasPassword,
  encryptionKeyConfigured,
  clearPassword,
  saving,
  testing,
  testRecipient,
  testError,
  testSentTo,
  onChangeClearPassword,
  onChangeTestRecipient,
  onSave,
  onSendTestEmail,
}: SmtpSettingsFormProps) {
  const { t } = useTranslation();

  const form = useAppForm({
    defaultValues: serverValues,
    validationLogic: revalidateLogic({ mode: "blur", modeAfterSubmission: "change" }),
    validators: {
      onDynamic: smtpFormSchema,
    },
    onSubmit: async ({ value }) => {
      const saved = await onSave(value);
      if (saved) {
        form.reset(saved);
      }
    },
  });

  useSyncQueryForm(form, serverValues, {
    onSyncDirty: (next) => {
      syncCleanField(form, "host", next.host);
      syncCleanField(form, "port", next.port);
      syncCleanField(form, "tls_mode", next.tls_mode);
      syncCleanField(form, "from", next.from);
      syncCleanField(form, "username", next.username);
    },
  });

  return (
    <Stack spacing={3}>
      <Box
        component="form"
        onSubmit={(e) => {
          e.preventDefault();
          void form.handleSubmit();
        }}
        noValidate
      >
        <Stack spacing={2.5}>
          <form.AppField name="host">
            {(field) => (
              <field.TextField
                id="smtp_host"
                label={t("smtp.host")}
                placeholder={t("smtp.hostPlaceholder")}
                helperText={t("smtp.hostHelp")}
                fullWidth
                disabled={saving}
              />
            )}
          </form.AppField>

          <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
            <form.AppField name="port">
              {(field) => (
                <field.TextField
                  id="smtp_port"
                  label={t("smtp.port")}
                  placeholder={DEFAULT_SMTP_PORT}
                  fullWidth
                  disabled={saving}
                  slotProps={{ htmlInput: { inputMode: "numeric" } }}
                />
              )}
            </form.AppField>

            <form.AppField
              name="tls_mode"
              listeners={{
                onChange: ({ value }) => {
                  const currentPort = form.getFieldValue("port").trim();
                  if (value === "tls" && (currentPort === "" || currentPort === "587")) {
                    form.setFieldValue("port", "465");
                  } else if (
                    value === "starttls" &&
                    (currentPort === "" || currentPort === "465")
                  ) {
                    form.setFieldValue("port", "587");
                  }
                },
              }}
            >
              {(field) => (
                <field.Select
                  label={t("smtp.tlsMode")}
                  labelId="smtp-tls-mode-label"
                  disabled={saving}
                >
                  <MenuItem value="starttls">{t("smtp.tlsModes.starttls")}</MenuItem>
                  <MenuItem value="tls">{t("smtp.tlsModes.tls")}</MenuItem>
                  <MenuItem value="none">{t("smtp.tlsModes.none")}</MenuItem>
                </field.Select>
              )}
            </form.AppField>
          </Stack>

          <form.AppField name="from">
            {(field) => (
              <field.TextField
                id="smtp_from"
                label={t("smtp.from")}
                placeholder={t("smtp.fromPlaceholder")}
                helperText={t("smtp.fromHelp")}
                fullWidth
                disabled={saving}
              />
            )}
          </form.AppField>

          <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
            <form.AppField name="username">
              {(field) => (
                <field.TextField
                  id="smtp_username"
                  label={t("smtp.username")}
                  autoComplete="off"
                  fullWidth
                  disabled={saving}
                />
              )}
            </form.AppField>

            <form.AppField
              name="password"
              listeners={{
                onChange: ({ value }) => {
                  if (value !== "" && clearPassword) {
                    onChangeClearPassword(false);
                  }
                },
              }}
            >
              {(field) => (
                <field.TextField
                  id="smtp_password"
                  type="password"
                  label={t("smtp.password")}
                  autoComplete="new-password"
                  helperText={
                    clearPassword
                      ? t("smtp.passwordWillBeCleared")
                      : hasPassword
                        ? t("smtp.passwordSavedHelp")
                        : t("smtp.passwordNewHelp")
                  }
                  fullWidth
                  disabled={saving || !encryptionKeyConfigured}
                />
              )}
            </form.AppField>
          </Stack>

          <Stack
            direction="row"
            spacing={1.5}
            useFlexGap
            sx={{ flexWrap: "wrap", alignItems: "center" }}
          >
            <Button
              type="submit"
              variant="contained"
              startIcon={<SaveIcon aria-hidden="true" />}
              disabled={saving}
            >
              {t("common.save")}
            </Button>
            {hasPassword && (
              <Button
                type="button"
                variant="outlined"
                color={clearPassword ? "inherit" : "warning"}
                disabled={saving}
                onClick={() => {
                  const next = !clearPassword;
                  onChangeClearPassword(next);
                  if (next) {
                    form.setFieldValue("password", "");
                  }
                }}
              >
                {clearPassword ? t("smtp.keepSavedPassword") : t("smtp.clearSavedPassword")}
              </Button>
            )}
          </Stack>
        </Stack>
      </Box>

      <Paper variant="outlined" sx={{ p: 2.5, borderColor: "divider" }}>
        <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 600, mb: 0.5 }}>
          {t("smtp.testTitle")}
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          {t("smtp.testDescription")}
        </Typography>

        {testError && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {translateError(t, testError)}
          </Alert>
        )}
        {testSentTo && (
          <Alert severity="success" sx={{ mb: 2 }}>
            {t("smtp.testSent", { email: testSentTo })}
          </Alert>
        )}

        <form.Subscribe selector={(state) => state.isDirty}>
          {(isDirty) => {
            const hasUnsavedChanges = isDirty || clearPassword;
            const canTest = isConfigured && !hasUnsavedChanges && !saving && !testing;

            return (
              <Box component="form" onSubmit={(e) => void onSendTestEmail(e)} noValidate>
                <Stack
                  direction={{ xs: "column", sm: "row" }}
                  spacing={1.5}
                  sx={{ alignItems: { xs: "stretch", sm: "flex-start" } }}
                >
                  <TextField
                    id="smtp_test_recipient"
                    type="email"
                    size="small"
                    label={t("smtp.testRecipient")}
                    value={testRecipient}
                    onChange={(e) => onChangeTestRecipient(e.target.value)}
                    disabled={!isConfigured || testing || saving}
                    fullWidth
                  />
                  <Button
                    type="submit"
                    variant="outlined"
                    startIcon={<SendIcon aria-hidden="true" />}
                    disabled={!canTest}
                    sx={{ flexShrink: 0, height: 40 }}
                  >
                    {t("smtp.sendTestEmail")}
                  </Button>
                </Stack>
                {isConfigured && hasUnsavedChanges && (
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ display: "block", mt: 1 }}
                  >
                    {t("smtp.saveBeforeTest")}
                  </Typography>
                )}
              </Box>
            );
          }}
        </form.Subscribe>
      </Paper>
    </Stack>
  );
}
