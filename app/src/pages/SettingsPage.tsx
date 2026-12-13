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
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { Navigate, useNavigate, useParams } from "@tanstack/react-router";
import { useId, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode } from "../api/client";
import { useSettingsQuery } from "../api/queries/core";
import {
  useCloseAccountMutation,
  useUpdateUserDataMutation,
  useUserDetailsQuery,
} from "../api/queries/users";
import { RouterButton } from "../components/RouterLinks";
import { TwoFactorSection } from "../components/TwoFactorSection";
import { isOwnerLevel, useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import type { CustomField, CustomUserDetail } from "../types/api";

interface StandardFormState {
  name: string;
  email: string;
  street_address: string;
  postal_code: string;
  phone_number: string;
}

const EMPTY_FORM: StandardFormState = {
  name: "",
  email: "",
  street_address: "",
  postal_code: "",
  phone_number: "",
};

const EMPTY_FIELDS: CustomUserDetail[] = [];
const EMPTY_CUSTOM_VALUES: Record<string, string> = {};
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function buildInitialCustomValues(
  fields: CustomUserDetail[],
  userCustom: CustomField[],
): Record<string, string> {
  const result: Record<string, string> = {};
  for (const field of fields) {
    const existing = userCustom.find((entry) => entry.name === field.name);
    if (field.type === 1) {
      if (existing && field.options.includes(existing.value)) {
        result[field.name] = existing.value;
      } else {
        result[field.name] = field.options[0] ?? "";
      }
    } else {
      result[field.name] = existing?.value ?? "";
    }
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

export function SettingsPage() {
  const { user, isAdmin } = useApp();
  const params = useParams({ from: "/settings/$username", shouldThrow: false });

  if (user && !isAdmin && params?.username && params.username !== user.username) {
    return <Navigate to="/settings/$username" params={{ username: user.username }} replace />;
  }

  const targetUsername = params?.username ?? user?.username ?? "";
  return <SettingsForm key={targetUsername} targetUsername={targetUsername} />;
}

function SettingsForm({ targetUsername }: { targetUsername: string }) {
  const { user, isOwner, setUser } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const isOwnProfile = Boolean(user && targetUsername === user.username);
  const closeDialogTitleId = useId();
  const closeDialogDescId = useId();

  const settingsQuery = useSettingsQuery();
  const userDetailsQuery = useUserDetailsQuery(targetUsername, Boolean(targetUsername));
  const updateUserDataMutation = useUpdateUserDataMutation();
  const closeAccountMutation = useCloseAccountMutation();

  const [standardDraft, setStandardDraft] = useState<Partial<StandardFormState>>({});
  const [customOverrides, setCustomOverrides] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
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
  const targetLevel = userDetails?.level ?? "";
  const cannotEditOwner = !isOwnProfile && isOwnerLevel(targetLevel) && !isOwner;

  const baseStandardForm: StandardFormState = userDetails
    ? {
        name: userDetails.name ?? "",
        email: userDetails.email ?? "",
        street_address: userDetails.street_address ?? "",
        postal_code: userDetails.postal_code ?? "",
        phone_number: userDetails.phone_number ?? "",
      }
    : EMPTY_FORM;
  const formData: StandardFormState = {
    ...baseStandardForm,
    ...standardDraft,
  };

  const initialCustomValues = userDetails
    ? buildInitialCustomValues(fields, userDetails.custom)
    : EMPTY_CUSTOM_VALUES;
  const customValues: Record<string, string> = {
    ...initialCustomValues,
    ...customOverrides,
  };

  const visibleFields = fields.filter((field) => isFieldVisible(field, fields, customValues));

  function updateStandardField(key: keyof StandardFormState, value: string) {
    setStandardDraft((prev) => ({ ...prev, [key]: value }));
  }

  function updateCustomField(name: string, value: string) {
    setCustomOverrides((prev) => ({ ...prev, [name]: value }));
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSuccess("");
    setError("");

    const trimmed: StandardFormState = {
      name: formData.name.trim(),
      email: formData.email.trim(),
      street_address: formData.street_address.trim(),
      postal_code: formData.postal_code.trim(),
      phone_number: formData.phone_number.trim(),
    };

    if (
      !trimmed.name ||
      !trimmed.email ||
      !trimmed.street_address ||
      !trimmed.postal_code ||
      !trimmed.phone_number
    ) {
      setError("missing_parameter");
      return;
    }

    if (!EMAIL_PATTERN.test(trimmed.email)) {
      setError("invalid_email");
      return;
    }

    const customPayload: CustomField[] = [];
    for (const field of visibleFields) {
      const value = (customValues[field.name] ?? "").trim();
      if (!value) {
        setError("missing_parameter");
        return;
      }
      customPayload.push({ name: field.name, value });
    }

    try {
      await updateUserDataMutation.mutateAsync({
        username: targetUsername,
        ...trimmed,
        ...(fields.length > 0 ? { custom: customPayload } : {}),
      });
      setStandardDraft({});
      setCustomOverrides({});
      if (isOwnProfile && user) {
        setUser({
          ...user,
          ...trimmed,
        });
      }
      setSuccess("user.userDataUpdated");
    } catch (err) {
      setError(getErrorCode(err));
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
            {translateError(t, displayedError || "unauthorized")}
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
          <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
            <Stack spacing={2.5}>
              <TextField
                id="name"
                label={t("common.name")}
                value={formData.name}
                onChange={(e) => updateStandardField("name", e.target.value)}
                autoComplete="name"
                required
                fullWidth
                disabled={saving}
              />
              <TextField
                id="email"
                type="email"
                label={t("common.email")}
                value={formData.email}
                onChange={(e) => updateStandardField("email", e.target.value)}
                autoComplete="email"
                required
                fullWidth
                disabled={saving}
              />
              <TextField
                id="street_address"
                label={t("user.streetAddress")}
                value={formData.street_address}
                onChange={(e) => updateStandardField("street_address", e.target.value)}
                autoComplete="street-address"
                required
                fullWidth
                disabled={saving}
              />
              <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
                <TextField
                  id="postal_code"
                  label={t("user.postalCode")}
                  value={formData.postal_code}
                  onChange={(e) => updateStandardField("postal_code", e.target.value)}
                  autoComplete="postal-code"
                  required
                  fullWidth
                  disabled={saving}
                />
                <TextField
                  id="phone_number"
                  type="tel"
                  label={t("user.phoneNumber")}
                  value={formData.phone_number}
                  onChange={(e) => updateStandardField("phone_number", e.target.value)}
                  autoComplete="tel"
                  required
                  fullWidth
                  disabled={saving}
                />
              </Stack>

              {visibleFields.map((field) =>
                field.type === 1 ? (
                  <FormControl key={field.name} fullWidth required disabled={saving}>
                    <InputLabel id={`custom-label-${field.name}`}>{field.name}</InputLabel>
                    <Select
                      labelId={`custom-label-${field.name}`}
                      label={field.name}
                      value={customValues[field.name] ?? ""}
                      onChange={(e) => updateCustomField(field.name, e.target.value)}
                    >
                      {field.options.map((option) => (
                        <MenuItem key={option} value={option}>
                          {option}
                        </MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                ) : (
                  <TextField
                    key={field.name}
                    label={field.name}
                    value={customValues[field.name] ?? ""}
                    onChange={(e) => updateCustomField(field.name, e.target.value)}
                    required
                    fullWidth
                    disabled={saving}
                  />
                ),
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
