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
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import { intToTime, parseTimeStr } from "../utils/dateTime";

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
  const { courts, refreshCourts } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const params = useParams<{ courtId: string }>();
  const courtId = params.courtId ?? "new";
  const isNew = courtId === "new";

  const [form, setForm] = useState<CourtFormState>(DEFAULT_COURT_FORM);
  const [groups, setGroups] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const settingsPromise = api.getSettings();
        const courtPromise = isNew ? Promise.resolve(null) : api.getCourt(courtId);
        const [settings, court] = await Promise.all([settingsPromise, courtPromise]);
        if (!active) {
          return;
        }
        setGroups(settings.groups);
        if (court) {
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
        } else {
          setForm(DEFAULT_COURT_FORM);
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
  }, [courtId, isNew]);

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
      await api.saveCourt({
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
      await refreshCourts();
      void navigate("/courts");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 680, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {isNew ? t("court.newCourt") : t("court.editCourt")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}

        {loading ? (
          <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress />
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
                  sx={{ width: 160 }}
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
                  sx={{ width: 160 }}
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
                  sx={{ width: 160 }}
                  slotProps={{ htmlInput: { min: 0, step: 1, inputMode: "numeric" } }}
                />
              </Box>

              <Box>
                <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 600 }}>
                  {t("court.availableWeekDays")}
                </Typography>
                <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }}>
                  <TextField
                    size="small"
                    placeholder="07:00"
                    value={form.week_days_open}
                    onChange={(e) => setField("week_days_open", e.target.value)}
                    disabled={saving}
                    sx={{ width: 110 }}
                    slotProps={{ htmlInput: { maxLength: 5 } }}
                  />
                  <Typography>—</Typography>
                  <TextField
                    size="small"
                    placeholder="22:00"
                    value={form.week_days_close}
                    onChange={(e) => setField("week_days_close", e.target.value)}
                    disabled={saving}
                    sx={{ width: 110 }}
                    slotProps={{ htmlInput: { maxLength: 5 } }}
                  />
                </Stack>
              </Box>

              <Box>
                <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 600 }}>
                  {t("court.availableSaturday")}
                </Typography>
                <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }}>
                  <TextField
                    size="small"
                    placeholder="08:00"
                    value={form.saturday_open}
                    onChange={(e) => setField("saturday_open", e.target.value)}
                    disabled={saving}
                    sx={{ width: 110 }}
                    slotProps={{ htmlInput: { maxLength: 5 } }}
                  />
                  <Typography>—</Typography>
                  <TextField
                    size="small"
                    placeholder="21:00"
                    value={form.saturday_close}
                    onChange={(e) => setField("saturday_close", e.target.value)}
                    disabled={saving}
                    sx={{ width: 110 }}
                    slotProps={{ htmlInput: { maxLength: 5 } }}
                  />
                </Stack>
              </Box>

              <Box>
                <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 600 }}>
                  {t("court.availableSunday")}
                </Typography>
                <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }}>
                  <TextField
                    size="small"
                    placeholder="09:00"
                    value={form.sunday_open}
                    onChange={(e) => setField("sunday_open", e.target.value)}
                    disabled={saving}
                    sx={{ width: 110 }}
                    slotProps={{ htmlInput: { maxLength: 5 } }}
                  />
                  <Typography>—</Typography>
                  <TextField
                    size="small"
                    placeholder="20:00"
                    value={form.sunday_close}
                    onChange={(e) => setField("sunday_close", e.target.value)}
                    disabled={saving}
                    sx={{ width: 110 }}
                    slotProps={{ htmlInput: { maxLength: 5 } }}
                  />
                </Stack>
              </Box>

              <Stack direction="row" spacing={1.5} sx={{ pt: 1 }}>
                <Button
                  type="submit"
                  variant="contained"
                  startIcon={<SaveIcon />}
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
