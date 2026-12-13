import SaveIcon from "@mui/icons-material/Save";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Checkbox,
  Chip,
  CircularProgress,
  ListItemText,
  MenuItem,
  Stack,
  Typography,
} from "@mui/material";
import { revalidateLogic } from "@tanstack/react-form";
import { useNavigate, useParams } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { getErrorCode } from "../api/client";
import { useSaveCourtMutation, useSettingsQuery } from "../api/queries/core";
import { useCourtQuery } from "../api/queries/courts";
import { useApp } from "../context/AppContext";
import { syncCleanField, useAppForm, useSyncQueryForm } from "../forms";
import { translateError } from "../i18n";
import type { Court, SaveCourtPayload } from "../types/api";
import { intToTime, parseTimeStr } from "../utils/dateTime";

const EMPTY_GROUPS: string[] = [];

const nonNegativeIntStringSchema = z
  .string()
  .refine((value) => /^\d+$/.test(value.trim()), { message: "invalid_number" });

const timeStringSchema = z
  .string()
  .refine((value) => parseTimeStr(value) !== null, { message: "invalid_time_format" });

const courtFormSchema = z.object({
  name: z.string().refine((value) => value.trim().length > 0, { message: "missing_parameter" }),
  group: z.string(),
  targets: z.array(z.string()),
  hour_precision: z.boolean(),
  booking_text: z.string(),
  max_booking_length: nonNegativeIntStringSchema,
  max_bookings: nonNegativeIntStringSchema,
  cancellation_period: nonNegativeIntStringSchema,
  week_days_open: timeStringSchema,
  week_days_close: timeStringSchema,
  saturday_open: timeStringSchema,
  saturday_close: timeStringSchema,
  sunday_open: timeStringSchema,
  sunday_close: timeStringSchema,
});

type CourtFormValues = z.infer<typeof courtFormSchema>;

const DEFAULT_COURT_FORM: CourtFormValues = {
  name: "",
  group: "",
  targets: [],
  hour_precision: false,
  booking_text: "",
  max_booking_length: "2",
  max_bookings: "4",
  cancellation_period: "12",
  week_days_open: "07:00",
  week_days_close: "22:00",
  saturday_open: "08:00",
  saturday_close: "21:00",
  sunday_open: "09:00",
  sunday_close: "20:00",
};

function courtToFormValues(court: Court): CourtFormValues {
  return {
    name: court.name,
    group: court.group ?? "",
    targets: court.targets,
    hour_precision: court.hour_precision,
    booking_text: court.booking_text ?? "",
    max_booking_length: String(court.max_booking_length),
    max_bookings: String(court.max_bookings),
    cancellation_period: String(court.cancellation_period),
    week_days_open: intToTime(court.week_days_open),
    week_days_close: intToTime(court.week_days_close),
    saturday_open: intToTime(court.saturday_open),
    saturday_close: intToTime(court.saturday_close),
    sunday_open: intToTime(court.sunday_open),
    sunday_close: intToTime(court.sunday_close),
  };
}

function formValuesToPayload(courtId: string, values: CourtFormValues): SaveCourtPayload {
  return {
    _id: courtId,
    name: values.name.trim(),
    group: values.group,
    targets: values.targets,
    hour_precision: values.hour_precision,
    booking_text: values.booking_text,
    max_booking_length: Number(values.max_booking_length.trim()),
    max_bookings: Number(values.max_bookings.trim()),
    cancellation_period: Number(values.cancellation_period.trim()),
    week_days_open: parseTimeStr(values.week_days_open) ?? 0,
    week_days_close: parseTimeStr(values.week_days_close) ?? 0,
    saturday_open: parseTimeStr(values.saturday_open) ?? 0,
    saturday_close: parseTimeStr(values.saturday_close) ?? 0,
    sunday_open: parseTimeStr(values.sunday_open) ?? 0,
    sunday_close: parseTimeStr(values.sunday_close) ?? 0,
  };
}

export function CourtPage() {
  const { courtId } = useParams({ from: "/court/$courtId" });
  return <CourtPageContent key={courtId} courtId={courtId} />;
}

function CourtPageContent({ courtId }: { courtId: string }) {
  const { courts } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const isNew = courtId === "new";
  const settingsQuery = useSettingsQuery();
  const courtQuery = useCourtQuery(courtId, !isNew);
  const saveCourtMutation = useSaveCourtMutation();

  const [submitError, setSubmitError] = useState("");

  const groups = settingsQuery.data?.groups ?? EMPTY_GROUPS;
  const loading = (!isNew && courtQuery.isPending) || settingsQuery.isPending;
  const saving = saveCourtMutation.isPending;
  const displayedError =
    submitError ||
    (!isNew && courtQuery.error ? getErrorCode(courtQuery.error) : "") ||
    (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");

  const serverValues: CourtFormValues =
    !isNew && courtQuery.data ? courtToFormValues(courtQuery.data) : DEFAULT_COURT_FORM;

  async function handleSave(values: CourtFormValues) {
    setSubmitError("");
    try {
      await saveCourtMutation.mutateAsync(formValuesToPayload(courtId, values));
      void navigate({ to: "/courts" });
    } catch (err) {
      setSubmitError(getErrorCode(err));
    }
  }

  return (
    <Card sx={{ maxWidth: 680, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {isNew ? t("court.newCourt") : t("court.editCourt")}
        </Typography>

        {displayedError && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, displayedError)}
          </Alert>
        )}

        {loading ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : (
          <CourtEditorForm
            courtId={courtId}
            serverValues={serverValues}
            groups={groups}
            courts={courts}
            saving={saving}
            onSave={handleSave}
            onCancel={() => void navigate({ to: "/courts" })}
          />
        )}
      </CardContent>
    </Card>
  );
}

interface CourtEditorFormProps {
  courtId: string;
  serverValues: CourtFormValues;
  groups: string[];
  courts: Court[];
  saving: boolean;
  onSave: (values: CourtFormValues) => Promise<void>;
  onCancel: () => void;
}

function CourtEditorForm({
  courtId,
  serverValues,
  groups,
  courts,
  saving,
  onSave,
  onCancel,
}: CourtEditorFormProps) {
  const { t } = useTranslation();
  const otherCourts = courts.filter((c) => c._id !== courtId);

  const form = useAppForm({
    defaultValues: serverValues,
    validationLogic: revalidateLogic({ mode: "blur", modeAfterSubmission: "change" }),
    validators: {
      onDynamic: courtFormSchema,
    },
    onSubmit: async ({ value }) => {
      await onSave(value);
    },
  });

  useSyncQueryForm(form, serverValues, {
    onSyncDirty: (next) => {
      syncCleanField(form, "name", next.name);
      syncCleanField(form, "group", next.group);
      syncCleanField(form, "targets", next.targets);
      syncCleanField(form, "hour_precision", next.hour_precision);
      syncCleanField(form, "booking_text", next.booking_text);
      syncCleanField(form, "max_booking_length", next.max_booking_length);
      syncCleanField(form, "max_bookings", next.max_bookings);
      syncCleanField(form, "cancellation_period", next.cancellation_period);
      syncCleanField(form, "week_days_open", next.week_days_open);
      syncCleanField(form, "week_days_close", next.week_days_close);
      syncCleanField(form, "saturday_open", next.saturday_open);
      syncCleanField(form, "saturday_close", next.saturday_close);
      syncCleanField(form, "sunday_open", next.sunday_open);
      syncCleanField(form, "sunday_close", next.sunday_close);
    },
  });

  const scheduleRows = [
    {
      label: t("court.availableWeekDays"),
      openKey: "week_days_open" as const,
      closeKey: "week_days_close" as const,
      openPlaceholder: "07:00",
      closePlaceholder: "22:00",
    },
    {
      label: t("court.availableSaturday"),
      openKey: "saturday_open" as const,
      closeKey: "saturday_close" as const,
      openPlaceholder: "08:00",
      closePlaceholder: "21:00",
    },
    {
      label: t("court.availableSunday"),
      openKey: "sunday_open" as const,
      closeKey: "sunday_close" as const,
      openPlaceholder: "09:00",
      closePlaceholder: "20:00",
    },
  ];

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
              required
              fullWidth
              disabled={saving}
            />
          )}
        </form.AppField>

        <form.AppField name="group">
          {(field) => (
            <field.Select
              label={t("court.group")}
              labelId="court-group-label"
              disabled={saving}
              normalizeDisplayValue={(value) => (groups.includes(value) ? value : "")}
            >
              <MenuItem value="">
                <em>—</em>
              </MenuItem>
              {groups.map((group) => (
                <MenuItem key={group} value={group}>
                  {group}
                </MenuItem>
              ))}
            </field.Select>
          )}
        </form.AppField>

        <form.AppField name="targets">
          {(field) => (
            <field.MultiSelect
              label={t("court.targets")}
              labelId="court-targets-label"
              disabled={saving}
              renderValue={(selected) => (
                <Box sx={{ display: "flex", flexWrap: "wrap", gap: 0.5 }}>
                  {selected.map((id) => {
                    const targetCourt = courts.find((c) => c._id === id);
                    return <Chip key={id} label={targetCourt?.name ?? id} size="small" />;
                  })}
                </Box>
              )}
            >
              {otherCourts.map((other) => (
                <MenuItem key={other._id} value={other._id}>
                  <Checkbox checked={field.state.value.includes(other._id)} />
                  <ListItemText primary={other.name} />
                </MenuItem>
              ))}
            </field.MultiSelect>
          )}
        </form.AppField>

        <form.AppField name="hour_precision">
          {(field) => <field.Switch label={t("court.hourPrecision")} disabled={saving} />}
        </form.AppField>

        <form.AppField name="booking_text">
          {(field) => (
            <field.TextField
              id="booking_text"
              label={t("court.bookingText")}
              multiline
              minRows={2}
              fullWidth
              disabled={saving}
            />
          )}
        </form.AppField>

        <Box>
          <Typography
            component="label"
            htmlFor="max_booking_length"
            variant="subtitle2"
            sx={{ display: "block", mb: 0.75, fontWeight: 600 }}
          >
            {t("court.maxBookingLength")}
          </Typography>
          <form.AppField name="max_booking_length">
            {(field) => (
              <field.TextField
                id="max_booking_length"
                type="number"
                size="small"
                required
                disabled={saving}
                sx={{ width: { xs: "100%", sm: 160 } }}
                slotProps={{ htmlInput: { min: 0, step: 1, inputMode: "numeric" } }}
              />
            )}
          </form.AppField>
        </Box>

        <Box>
          <Typography
            component="label"
            htmlFor="max_bookings"
            variant="subtitle2"
            sx={{ display: "block", mb: 0.75, fontWeight: 600 }}
          >
            {t("court.maxBookings")}
          </Typography>
          <form.AppField name="max_bookings">
            {(field) => (
              <field.TextField
                id="max_bookings"
                type="number"
                size="small"
                required
                disabled={saving}
                sx={{ width: { xs: "100%", sm: 160 } }}
                slotProps={{ htmlInput: { min: 0, step: 1, inputMode: "numeric" } }}
              />
            )}
          </form.AppField>
        </Box>

        <Box>
          <Typography
            component="label"
            htmlFor="cancellation_period"
            variant="subtitle2"
            sx={{ display: "block", mb: 0.75, fontWeight: 600 }}
          >
            {t("court.cancellationPeriod")}
          </Typography>
          <form.AppField name="cancellation_period">
            {(field) => (
              <field.TextField
                id="cancellation_period"
                type="number"
                size="small"
                required
                disabled={saving}
                sx={{ width: { xs: "100%", sm: 160 } }}
                slotProps={{ htmlInput: { min: 0, step: 1, inputMode: "numeric" } }}
              />
            )}
          </form.AppField>
        </Box>

        {scheduleRows.map((row) => (
          <Box key={row.openKey} component="fieldset" sx={{ border: "none", p: 0, m: 0 }}>
            <Typography
              component="legend"
              variant="subtitle2"
              sx={{ mb: 1.25, fontWeight: 600, p: 0 }}
            >
              {row.label}
            </Typography>
            <Stack direction="row" spacing={1.5} sx={{ alignItems: "flex-start" }}>
              <form.AppField name={row.openKey}>
                {(field) => (
                  <field.TextField
                    id={row.openKey}
                    size="small"
                    label={t("court.opensAt")}
                    placeholder={row.openPlaceholder}
                    disabled={saving}
                    sx={{ flex: { xs: 1, sm: "0 0 130px" } }}
                    slotProps={{
                      htmlInput: {
                        maxLength: 5,
                        "aria-label": `${row.label} – ${t("court.opensAt")}`,
                      },
                    }}
                  />
                )}
              </form.AppField>
              <Typography aria-hidden="true" sx={{ pt: 1 }}>
                —
              </Typography>
              <form.AppField name={row.closeKey}>
                {(field) => (
                  <field.TextField
                    id={row.closeKey}
                    size="small"
                    label={t("court.closesAt")}
                    placeholder={row.closePlaceholder}
                    disabled={saving}
                    sx={{ flex: { xs: 1, sm: "0 0 130px" } }}
                    slotProps={{
                      htmlInput: {
                        maxLength: 5,
                        "aria-label": `${row.label} – ${t("court.closesAt")}`,
                      },
                    }}
                  />
                )}
              </form.AppField>
            </Stack>
          </Box>
        ))}

        <Stack direction="row" spacing={1.5} useFlexGap sx={{ pt: 1, flexWrap: "wrap" }}>
          <Button
            type="submit"
            variant="contained"
            startIcon={<SaveIcon aria-hidden="true" />}
            disabled={saving}
          >
            {t("common.save")}
          </Button>
          <Button type="button" variant="text" color="inherit" disabled={saving} onClick={onCancel}>
            {t("common.cancel")}
          </Button>
        </Stack>
      </Stack>
    </Box>
  );
}
