import DeleteIcon from "@mui/icons-material/Delete";
import LockResetIcon from "@mui/icons-material/LockReset";
import SaveIcon from "@mui/icons-material/Save";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Divider,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { revalidateLogic } from "@tanstack/react-form";
import { Navigate, useNavigate, useParams } from "@tanstack/react-router";
import { useId, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { getErrorCode, getErrorFields } from "../api/client";
import { useSettingsQuery } from "../api/queries/core";
import {
  useCloseAccountMutation,
  useUpdateUserDataMutation,
  useUserDetailsQuery,
} from "../api/queries/users";
import { RouterButton, RouterMuiLink } from "../components/RouterLinks";
import { TwoFactorSection } from "../components/TwoFactorSection";
import { isOwnerLevel, useApp } from "../context/AppContext";
import { syncCleanField, useAppForm, useSyncQueryForm } from "../forms";
import { translateError, type TranslationKey } from "../i18n";
import type { CustomField, CustomUserDetail } from "../types/api";

interface ProfileFormValues {
  name: string;
  email: string;
  street_address: string;
  postal_code: string;
  phone_number: string;
  custom: CustomField[];
}

const EMPTY_FIELDS: CustomUserDetail[] = [];

const requiredTextSchema = z
  .string()
  .refine((value) => value.trim().length > 0, { message: "missing_parameter" });

const emailSchema = z
  .string()
  .refine((value) => value.trim().length > 0, { message: "missing_parameter" })
  .refine((value) => z.email().safeParse(value.trim()).success, { message: "invalid_email" });

function buildInitialCustomValues(
  fields: CustomUserDetail[],
  userCustom: CustomField[],
): CustomField[] {
  return fields.map((field) => {
    const existing = userCustom.find((entry) => entry.name === field.name);
    if (field.type === 1) {
      const value =
        existing && field.options.includes(existing.value)
          ? existing.value
          : (field.options[0] ?? "");
      return { name: field.name, value };
    }
    return { name: field.name, value: existing?.value ?? "" };
  });
}

function customArrayToMap(custom: readonly CustomField[]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const entry of custom) {
    result[entry.name] = entry.value;
  }
  return result;
}

function isFieldVisible(
  field: CustomUserDetail,
  allFields: CustomUserDetail[],
  values: Record<string, string>,
): boolean {
  const dep = field.dependency;
  if (!dep?.name || !dep.value) {
    return true;
  }
  const parent = allFields.find((f) => f.type === 1 && f.name === dep.name);
  if (!parent) {
    return false;
  }
  return values[parent.name] === dep.value;
}

function createProfileFormSchema(fields: CustomUserDetail[], isAdmin: boolean) {
  return z
    .object({
      name: requiredTextSchema,
      email: emailSchema,
      street_address: requiredTextSchema,
      postal_code: requiredTextSchema,
      phone_number: requiredTextSchema,
      custom: z.array(
        z.object({
          name: z.string(),
          value: z.string(),
        }),
      ),
    })
    .superRefine((data, ctx) => {
      const customMap = customArrayToMap(data.custom);
      fields.forEach((field, index) => {
        if (field.restricted && !isAdmin) {
          return;
        }
        if (!isFieldVisible(field, fields, customMap)) {
          return;
        }
        const value = (data.custom[index]?.value ?? "").trim();
        if (!value) {
          ctx.addIssue({
            code: "custom",
            path: ["custom", index, "value"],
            message: "missing_parameter",
          });
        }
      });
    });
}

export function SettingsPage() {
  const { user, isAdmin } = useApp();
  const params = useParams({ from: "/settings/$username", shouldThrow: false });

  if (user && !isAdmin && params?.username && params.username !== user.username) {
    return <Navigate to="/settings/$username" params={{ username: user.username }} replace />;
  }

  const targetUsername = params?.username ?? user?.username ?? "";
  return <SettingsPageContent key={targetUsername} targetUsername={targetUsername} />;
}

function SettingsPageContent({ targetUsername }: { targetUsername: string }) {
  const { user, isAdmin, isOwner, setUser } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const isOwnProfile = Boolean(user && targetUsername === user.username);
  const closeDialogTitleId = useId();
  const closeDialogDescId = useId();

  const settingsQuery = useSettingsQuery();
  const userDetailsQuery = useUserDetailsQuery(targetUsername, Boolean(targetUsername));
  const updateUserDataMutation = useUpdateUserDataMutation();
  const closeAccountMutation = useCloseAccountMutation();

  const [error, setError] = useState("");
  const [errorFields, setErrorFields] = useState<string[]>([]);
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const [closeDialogOpen, setCloseDialogOpen] = useState(false);
  const [closePassword, setClosePassword] = useState("");
  const [closeError, setCloseError] = useState("");

  const userDetails = userDetailsQuery.data ?? null;
  const fields = settingsQuery.data?.user_details ?? EMPTY_FIELDS;
  const loading =
    (Boolean(targetUsername) && userDetailsQuery.isPending) || settingsQuery.isPending;
  const saving = updateUserDataMutation.isPending;
  const closing = closeAccountMutation.isPending;
  const displayedError =
    error ||
    (userDetailsQuery.error ? getErrorCode(userDetailsQuery.error) : "") ||
    (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");
  const displayedErrorText = (() => {
    const base = translateError(t, displayedError || "unauthorized");
    return error && errorFields.length > 0 ? `${base}: ${errorFields.join(", ")}` : base;
  })();
  const targetLevel = userDetails?.level ?? "";
  const cannotEditOwner = !isOwnProfile && isOwnerLevel(targetLevel) && !isOwner;

  const serverValues: ProfileFormValues = {
    name: userDetails?.name ?? "",
    email: userDetails?.email ?? "",
    street_address: userDetails?.street_address ?? "",
    postal_code: userDetails?.postal_code ?? "",
    phone_number: userDetails?.phone_number ?? "",
    custom: userDetails ? buildInitialCustomValues(fields, userDetails.custom) : [],
  };

  async function handleSaveProfile(values: ProfileFormValues): Promise<SaveProfileResult> {
    setSuccess("");
    setError("");
    setErrorFields([]);

    const trimmedStandard = {
      name: values.name.trim(),
      email: values.email.trim(),
      street_address: values.street_address.trim(),
      postal_code: values.postal_code.trim(),
      phone_number: values.phone_number.trim(),
    };

    const customMap = customArrayToMap(values.custom);
    const customPayload: CustomField[] = [];
    const normalizedCustom: CustomField[] = fields.map((field, index) => {
      const value = (values.custom[index]?.value ?? "").trim();
      if (!(field.restricted && !isAdmin) && isFieldVisible(field, fields, customMap)) {
        customPayload.push({ name: field.name, value });
      }
      return { name: field.name, value };
    });

    try {
      await updateUserDataMutation.mutateAsync({
        username: targetUsername,
        ...trimmedStandard,
        ...(fields.length > 0 ? { custom: customPayload } : {}),
      });
      if (isOwnProfile && user) {
        setUser({
          ...user,
          ...trimmedStandard,
        });
      }
      setSuccess("user.userDataUpdated");
      return {
        ok: true,
        values: {
          ...trimmedStandard,
          custom: normalizedCustom,
        },
      };
    } catch (err) {
      const code = getErrorCode(err);
      const errFields = getErrorFields(err);
      setError(code);
      setErrorFields(errFields);
      return { ok: false, code, fields: errFields };
    }
  }

  function handleOpenCloseDialog() {
    setClosePassword("");
    setCloseError("");
    setCloseDialogOpen(true);
  }

  function handleCancelCloseDialog() {
    if (closing) {
      return;
    }
    setCloseDialogOpen(false);
    setClosePassword("");
    setCloseError("");
  }

  async function handleCloseAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCloseError("");

    if (!closePassword) {
      setCloseError("missing_parameter");
      return;
    }

    try {
      await closeAccountMutation.mutateAsync(closePassword);
      setCloseDialogOpen(false);
      // Navigate before clearing session so RequireAuth does not preempt the
      // transition and overwrite the accountClosed search param. LoginPage clears
      // the session and user-scoped query cache synchronously on arrival.
      void navigate({ to: "/login", search: { accountClosed: true }, replace: true });
    } catch (err) {
      setCloseError(getErrorCode(err));
    }
  }

  return (
    <Card sx={{ maxWidth: 640, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Stack
          direction={{ xs: "column", sm: "row" }}
          spacing={1.5}
          sx={{
            justifyContent: "space-between",
            alignItems: { xs: "flex-start", sm: "center" },
            mb: 2.5,
          }}
        >
          <Typography variant="h1">
            {isOwnProfile ? t("user.mySettings") : targetUsername}
          </Typography>
          {isOwnProfile && (
            <RouterButton
              to="/change-password"
              variant="outlined"
              size="small"
              startIcon={<LockResetIcon />}
            >
              {t("auth.changePassword")}
            </RouterButton>
          )}
        </Stack>

        {(displayedError || cannotEditOwner) && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {displayedErrorText}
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
        ) : cannotEditOwner ? null : (
          <>
            {isOwnProfile && (
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
                {t("user.profilePrivacyHintPrefix")}
                <RouterMuiLink to="/privacy" underline="hover">
                  {t("user.profilePrivacyHintLink")}
                </RouterMuiLink>
                .
              </Typography>
            )}
            <ProfileEditorForm
              serverValues={serverValues}
              fields={fields}
              isAdmin={isAdmin}
              saving={saving}
              closing={closing}
              onSave={handleSaveProfile}
            />
          </>
        )}

        {!loading && isOwnProfile && (
          <>
            <Divider sx={{ my: 3.5 }} />
            <TwoFactorSection disabled={saving || closing} />
            <Divider sx={{ my: 3.5 }} />
            <Box component="section" aria-labelledby="close-account-heading">
              <Typography id="close-account-heading" variant="h2" sx={{ mb: 1 }}>
                {t("user.closeAccount")}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                {t("user.closeAccountHelp")}
              </Typography>
              <Button
                variant="outlined"
                color="error"
                startIcon={<DeleteIcon aria-hidden="true" />}
                disabled={saving || closing}
                onClick={handleOpenCloseDialog}
              >
                {t("user.closeAccount")}
              </Button>
            </Box>
          </>
        )}

        <Dialog
          open={closeDialogOpen}
          onClose={closing ? undefined : handleCancelCloseDialog}
          maxWidth="xs"
          fullWidth
          aria-labelledby={closeDialogTitleId}
          aria-describedby={closeDialogDescId}
        >
          <Box component="form" onSubmit={(e) => void handleCloseAccount(e)} noValidate>
            <DialogTitle id={closeDialogTitleId}>{t("user.closeAccount")}</DialogTitle>
            <DialogContent>
              <DialogContentText id={closeDialogDescId} sx={{ mb: 2 }}>
                {t("user.confirmCloseAccount")}
              </DialogContentText>
              {closeError && (
                <Alert severity="error" sx={{ mb: 2 }}>
                  {translateError(t, closeError)}
                </Alert>
              )}
              <TextField
                id="close-account-password"
                type="password"
                label={t("auth.currentPassword")}
                value={closePassword}
                onChange={(e) => setClosePassword(e.target.value)}
                autoComplete="current-password"
                required
                fullWidth
                disabled={closing}
              />
            </DialogContent>
            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button onClick={handleCancelCloseDialog} disabled={closing}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" color="error" variant="contained" disabled={closing}>
                {t("user.closeAccount")}
              </Button>
            </DialogActions>
          </Box>
        </Dialog>
      </CardContent>
    </Card>
  );
}

type SaveProfileResult =
  | { ok: true; values: ProfileFormValues }
  | { ok: false; code: string; fields: string[] };

interface ProfileEditorFormProps {
  serverValues: ProfileFormValues;
  fields: CustomUserDetail[];
  isAdmin: boolean;
  saving: boolean;
  closing: boolean;
  onSave: (values: ProfileFormValues) => Promise<SaveProfileResult>;
}

function ProfileEditorForm({
  serverValues,
  fields,
  isAdmin,
  saving,
  closing,
  onSave,
}: ProfileEditorFormProps) {
  const { t } = useTranslation();
  const profileSchema = createProfileFormSchema(fields, isAdmin);

  const form = useAppForm({
    defaultValues: serverValues,
    validationLogic: revalidateLogic({ mode: "blur", modeAfterSubmission: "change" }),
    validators: {
      onDynamic: profileSchema,
    },
    onSubmit: async ({ value }) => {
      fields.forEach((_fieldDef, index) => {
        const fieldPath = `custom[${index}].value` as const;
        if (form.getFieldMeta(fieldPath)?.errorMap.onServer) {
          form.setFieldMeta(fieldPath, (prev) => ({
            ...prev,
            errorMap: {
              ...prev.errorMap,
              onServer: undefined,
            },
          }));
        }
      });

      const result = await onSave(value);
      if (result.ok) {
        form.reset(result.values);
        return;
      }
      if (result.fields.length > 0) {
        const duplicateSet = new Set(result.fields);
        fields.forEach((fieldDef, index) => {
          if (duplicateSet.has(fieldDef.name)) {
            form.setFieldMeta(`custom[${index}].value`, (prev) => ({
              ...prev,
              isTouched: true,
              errorMap: {
                ...prev.errorMap,
                onServer: result.code,
              },
            }));
          }
        });
      }
    },
  });

  useSyncQueryForm(form, serverValues, {
    onSyncDirty: (next, prev) => {
      syncCleanField(form, "name", next.name);
      syncCleanField(form, "email", next.email);
      syncCleanField(form, "street_address", next.street_address);
      syncCleanField(form, "postal_code", next.postal_code);
      syncCleanField(form, "phone_number", next.phone_number);

      const sameCustomSchema =
        prev.custom.length === next.custom.length &&
        prev.custom.every((item, index) => item.name === next.custom[index]?.name);

      if (sameCustomSchema) {
        next.custom.forEach((entry, index) => {
          syncCleanField(form, `custom[${index}].value`, entry.value);
        });
      } else {
        const currentCustom = form.getFieldValue("custom");
        const dirtyValuesByName = new Map<string, string>();
        currentCustom.forEach((entry, index) => {
          if (form.getFieldMeta(`custom[${index}].value`)?.isDirty) {
            dirtyValuesByName.set(entry.name, entry.value);
          }
        });
        const mergedCustom: CustomField[] = next.custom.map((entry) => ({
          name: entry.name,
          value: dirtyValuesByName.get(entry.name) ?? entry.value,
        }));
        form.setFieldValue("custom", mergedCustom, { dontUpdateMeta: true, dontValidate: true });
      }
    },
  });

  function clearCustomServerError(index: number) {
    const fieldPath = `custom[${index}].value` as const;
    if (form.getFieldMeta(fieldPath)?.errorMap.onServer) {
      form.setFieldMeta(fieldPath, (prev) => ({
        ...prev,
        errorMap: {
          ...prev.errorMap,
          onServer: undefined,
        },
      }));
    }
  }

  return (
    <Box
      component="form"
      onSubmit={(e) => {
        e.preventDefault();
        void form.handleSubmit();
      }}
      noValidate
    >
      <Stack spacing={2.5}>
        <form.AppField name="name">
          {(field) => (
            <field.TextField
              id="name"
              label={t("common.name")}
              autoComplete="name"
              required
              fullWidth
              disabled={saving}
            />
          )}
        </form.AppField>

        <form.AppField name="email">
          {(field) => (
            <field.TextField
              id="email"
              type="email"
              label={t("common.email")}
              autoComplete="email"
              required
              fullWidth
              disabled={saving}
            />
          )}
        </form.AppField>

        <form.AppField name="street_address">
          {(field) => (
            <field.TextField
              id="street_address"
              label={t("user.streetAddress")}
              autoComplete="street-address"
              required
              fullWidth
              disabled={saving}
            />
          )}
        </form.AppField>

        <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
          <form.AppField name="postal_code">
            {(field) => (
              <field.TextField
                id="postal_code"
                label={t("user.postalCode")}
                autoComplete="postal-code"
                required
                fullWidth
                disabled={saving}
              />
            )}
          </form.AppField>
          <form.AppField name="phone_number">
            {(field) => (
              <field.TextField
                id="phone_number"
                type="tel"
                label={t("user.phoneNumber")}
                autoComplete="tel"
                required
                fullWidth
                disabled={saving}
              />
            )}
          </form.AppField>
        </Stack>

        {fields.length > 0 && (
          <form.Subscribe selector={(state) => state.values.custom}>
            {(customEntries) => {
              const customMap = customArrayToMap(customEntries);
              return fields.map((fieldDef, index) => {
                if (!isFieldVisible(fieldDef, fields, customMap)) {
                  return null;
                }
                const fieldDisabled = saving || (fieldDef.restricted && !isAdmin);

                return fieldDef.type === 1 ? (
                  <form.AppField
                    key={fieldDef.name}
                    name={`custom[${index}].value`}
                    listeners={{
                      onChange: () => clearCustomServerError(index),
                    }}
                  >
                    {(field) => (
                      <field.Select
                        label={fieldDef.name}
                        labelId={`custom-label-${fieldDef.name}`}
                        required
                        disabled={fieldDisabled}
                        normalizeDisplayValue={(value) =>
                          fieldDef.options.includes(value) ? value : ""
                        }
                      >
                        {fieldDef.options.map((option) => (
                          <MenuItem key={option} value={option}>
                            {option}
                          </MenuItem>
                        ))}
                      </field.Select>
                    )}
                  </form.AppField>
                ) : (
                  <form.AppField
                    key={fieldDef.name}
                    name={`custom[${index}].value`}
                    listeners={{
                      onChange: () => clearCustomServerError(index),
                    }}
                  >
                    {(field) => (
                      <field.TextField
                        label={fieldDef.name}
                        required
                        fullWidth
                        disabled={fieldDisabled}
                      />
                    )}
                  </form.AppField>
                );
              });
            }}
          </form.Subscribe>
        )}

        <Box sx={{ pt: 1 }}>
          <Button
            type="submit"
            variant="contained"
            startIcon={<SaveIcon aria-hidden="true" />}
            disabled={saving || closing}
          >
            {t("common.save")}
          </Button>
        </Box>
      </Stack>
    </Box>
  );
}
