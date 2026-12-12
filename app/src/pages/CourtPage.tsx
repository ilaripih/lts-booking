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
  FormControl,
  FormControlLabel,
  InputLabel,
  ListItemText,
  MenuItem,
  Select,
  Stack,
  Switch,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useSaveCourtMutation, useSettingsQuery } from "../api/queries/core";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import { intToTime, parseTimeStr } from "../utils/dateTime";

const EMPTY_GROUPS: string[] = [];

interface CourtFormState {
  name: string;
  group: string;
  targets: string[];
  hour_precision: boolean;
  booking_text: string;
  max_booking_length: string;
  max_bookings: string;
  cancellation_period: string;
  week_days_open: string;
  week_days_close: string;
  saturday_open: string;
  saturday_close: string;
  sunday_open: string;
  sunday_close: string;
}

const DEFAULT_COURT_FORM: CourtFormState = {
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

function parseNonNegativeInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  return Number(trimmed);
}

export function CourtPage() {
  const params = useParams<{ courtId: string }>();
  const courtId = params.courtId ?? "new";
  return <CourtForm key={courtId} courtId={courtId} />;
}

function CourtForm({ courtId }: { courtId: string }) {
  const { courts } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const isNew = courtId === "new";
  const settingsQuery = useSettingsQuery();
  const saveCourtMutation = useSaveCourtMutation();

  const [form, setForm] = useState<CourtFormState>(DEFAULT_COURT_FORM);
  const [loadingCourt, setLoadingCourt] = useState(!isNew);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (isNew) {
      return undefined;
    }

    let active = true;
    async function load() {
      try {
        const court = await api.getCourt(courtId);
        if (!active) {
          return;
        }
        setForm({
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
        });
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
        }
      } finally {
        if (active) {
          setLoadingCourt(false);
        }
      }
    }

    void load();
    return () => {
      active = false;
    };
  }, [courtId, isNew]);

  const groups = settingsQuery.data?.groups ?? EMPTY_GROUPS;
  const loading = loadingCourt || settingsQuery.isPending;
  const displayedError = error || (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");
  const otherCourts = courts.filter((c) => c._id !== courtId);

  function setField<K extends keyof CourtFormState>(key: K, value: CourtFormState[K]) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");

    const name = form.name.trim();
    if (!name) {
      setError("missing_parameter");
      return;
    }

    const maxBookingLength = parseNonNegativeInt(form.max_booking_length);
    const maxBookings = parseNonNegativeInt(form.max_bookings);
    const cancellationPeriod = parseNonNegativeInt(form.cancellation_period);
    if (maxBookingLength === null || maxBookings === null || cancellationPeriod === null) {
      setError("invalid_number");
      return;
    }

    const weekDaysOpen = parseTimeStr(form.week_days_open);
    const weekDaysClose = parseTimeStr(form.week_days_close);
    const saturdayOpen = parseTimeStr(form.saturday_open);
    const saturdayClose = parseTimeStr(form.saturday_close);
    const sundayOpen = parseTimeStr(form.sunday_open);
    const sundayClose = parseTimeStr(form.sunday_close);

    if (
      weekDaysOpen === null ||
      weekDaysClose === null ||
      saturdayOpen === null ||
      saturdayClose === null ||
      sundayOpen === null ||
      sundayClose === null
    ) {
      setError("invalid_time_format");
      return;
    }

    setSaving(true);
    try {
      await saveCourtMutation.mutateAsync({
        _id: courtId,
        name,
        group: form.group,
        targets: form.targets,
        hour_precision: form.hour_precision,
        booking_text: form.booking_text,
        max_booking_length: maxBookingLength,
        max_bookings: maxBookings,
        cancellation_period: cancellationPeriod,
        week_days_open: weekDaysOpen,
        week_days_close: weekDaysClose,
        saturday_open: saturdayOpen,
        saturday_close: saturdayClose,
        sunday_open: sundayOpen,
        sunday_close: sundayClose,
      });
      void navigate("/courts");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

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
          <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
            <Stack spacing={2.5}>
              <TextField
                id="name"
                label={t("common.name")}
                value={form.name}
                onChange={(e) => setField("name", e.target.value)}
                required
                fullWidth
                disabled={saving}
              />

              <FormControl fullWidth disabled={saving}>
                <InputLabel id="court-group-label">{t("court.group")}</InputLabel>
                <Select
                  labelId="court-group-label"
                  label={t("court.group")}
                  value={groups.includes(form.group) ? form.group : ""}
                  onChange={(e) => setField("group", e.target.value)}
                >
                  <MenuItem value="">
                    <em>—</em>
                  </MenuItem>
                  {groups.map((group) => (
                    <MenuItem key={group} value={group}>
                      {group}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>

              <FormControl fullWidth disabled={saving}>
                <InputLabel id="court-targets-label">{t("court.targets")}</InputLabel>
                <Select
                  multiple
                  labelId="court-targets-label"
                  label={t("court.targets")}
                  value={form.targets}
                  onChange={(e) => {
                    const value = e.target.value;
                    setField("targets", typeof value === "string" ? value.split(",") : value);
                  }}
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
                      <Checkbox checked={form.targets.includes(other._id)} />
                      <ListItemText primary={other.name} />
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>

              <FormControlLabel
                control={
                  <Switch
                    checked={form.hour_precision}
                    onChange={(e) => setField("hour_precision", e.target.checked)}
                    disabled={saving}
                  />
                }
                label={t("court.hourPrecision")}
              />

              <TextField
                id="booking_text"
                label={t("court.bookingText")}
                value={form.booking_text}
                onChange={(e) => setField("booking_text", e.target.value)}
                multiline
                minRows={2}
                fullWidth
                disabled={saving}
              />

              <Box>
                <Typography
                  component="label"
                  htmlFor="max_booking_length"
                  variant="subtitle2"
                  sx={{ display: "block", mb: 0.75, fontWeight: 600 }}
                >
                  {t("court.maxBookingLength")}
                </Typography>
                <TextField
                  id="max_booking_length"
                  type="number"
                  size="small"
                  value={form.max_booking_length}
                  onChange={(e) => setField("max_booking_length", e.target.value)}
                  required
                  disabled={saving}
                  sx={{ width: { xs: "100%", sm: 160 } }}
                  slotProps={{ htmlInput: { min: 0, step: 1, inputMode: "numeric" } }}
                />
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
                <TextField
                  id="max_bookings"
                  type="number"
                  size="small"
                  value={form.max_bookings}
                  onChange={(e) => setField("max_bookings", e.target.value)}
                  required
                  disabled={saving}
                  sx={{ width: { xs: "100%", sm: 160 } }}
                  slotProps={{ htmlInput: { min: 0, step: 1, inputMode: "numeric" } }}
                />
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
                <TextField
                  id="cancellation_period"
                  type="number"
                  size="small"
                  value={form.cancellation_period}
                  onChange={(e) => setField("cancellation_period", e.target.value)}
                  required
                  disabled={saving}
                  sx={{ width: { xs: "100%", sm: 160 } }}
                  slotProps={{ htmlInput: { min: 0, step: 1, inputMode: "numeric" } }}
                />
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
                  <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }}>
                    <TextField
                      id={row.openKey}
                      size="small"
                      label={t("court.opensAt")}
                      placeholder={row.openPlaceholder}
                      value={form[row.openKey]}
                      onChange={(e) => setField(row.openKey, e.target.value)}
                      disabled={saving}
                      sx={{ flex: { xs: 1, sm: "0 0 130px" } }}
                      slotProps={{
                        htmlInput: {
                          maxLength: 5,
                          "aria-label": `${row.label} – ${t("court.opensAt")}`,
                        },
                      }}
                    />
                    <Typography aria-hidden="true">—</Typography>
                    <TextField
                      id={row.closeKey}
                      size="small"
                      label={t("court.closesAt")}
                      placeholder={row.closePlaceholder}
                      value={form[row.closeKey]}
                      onChange={(e) => setField(row.closeKey, e.target.value)}
                      disabled={saving}
                      sx={{ flex: { xs: 1, sm: "0 0 130px" } }}
                      slotProps={{
                        htmlInput: {
                          maxLength: 5,
                          "aria-label": `${row.label} – ${t("court.closesAt")}`,
                        },
                      }}
                    />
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
                <Button
                  type="button"
                  variant="text"
                  color="inherit"
                  disabled={saving}
                  onClick={() => void navigate("/courts")}
                >
                  {t("common.cancel")}
                </Button>
              </Stack>
            </Stack>
          </Box>
        )}
      </CardContent>
    </Card>
  );
}
