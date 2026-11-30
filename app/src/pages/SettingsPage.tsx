import LockResetIcon from "@mui/icons-material/LockReset";
import SaveIcon from "@mui/icons-material/Save";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, Navigate, useParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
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
  const { user, isAdmin, setUser } = useApp();
  const { t } = useTranslation();
  const params = useParams<{ username?: string }>();
  const targetUsername = params.username ?? user?.username ?? "";
  const isOwnProfile = Boolean(user && targetUsername === user.username);

  const [formData, setFormData] = useState<StandardFormState>(EMPTY_FORM);
  const [fields, setFields] = useState<CustomUserDetail[]>([]);
  const [customValues, setCustomValues] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  useEffect(() => {
    if (!targetUsername) {
      return undefined;
    }

    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      setSuccess("");
      try {
        const [details, settings] = await Promise.all([
          api.getUserDetails(targetUsername),
          api.getSettings(),
        ]);
        if (!active) {
          return;
        }
        setFormData({
          name: details.name ?? "",
          email: details.email ?? "",
          street_address: details.street_address ?? "",
          postal_code: details.postal_code ?? "",
          phone_number: details.phone_number ?? "",
        });
        setFields(settings.user_details);
        setCustomValues(buildInitialCustomValues(settings.user_details, details.custom));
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
  }, [targetUsername]);

  if (user && !isAdmin && params.username && params.username !== user.username) {
    return <Navigate to={`/settings/${user.username}`} replace />;
  }

  const visibleFields = fields.filter((field) => isFieldVisible(field, fields, customValues));

  function updateStandardField(key: keyof StandardFormState, value: string) {
    setFormData((prev) => ({ ...prev, [key]: value }));
  }

  function updateCustomField(name: string, value: string) {
    setCustomValues((prev) => ({ ...prev, [name]: value }));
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

    setSaving(true);
    try {
      await api.updateUserData({
        username: targetUsername,
        ...trimmed,
        ...(fields.length > 0 ? { custom: customPayload } : {}),
      });
      setFormData(trimmed);
      if (isOwnProfile && user) {
        setUser({
          ...user,
          ...trimmed,
        });
      }
      setSuccess("user.userDataUpdated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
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
            <Button
              component={RouterLink}
              to="/change-password"
              variant="outlined"
              size="small"
              startIcon={<LockResetIcon />}
            >
              {t("auth.changePassword")}
            </Button>
          )}
        </Stack>

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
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
                  startIcon={<SaveIcon />}
                  disabled={saving}
                >
                  {t("common.save")}
                </Button>
              </Box>
            </Stack>
          </Box>
        )}
      </CardContent>
    </Card>
  );
}
