import CheckIcon from "@mui/icons-material/Check";
import CloseIcon from "@mui/icons-material/Close";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Switch,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useLocation, useNavigate, useParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import type { Booking, Court, CourtClosure } from "../types/api";
import { buildCalendarUrl, getReturnTo } from "../utils/calendarNavigation";
import { getClosedCourtIdsForDate } from "../utils/courtClosures";
import {
  formatDateFi,
  getDayScheduleKey,
  getHelsinkiMinutes,
  intToDuration,
  intToTime,
} from "../utils/dateTime";

interface DurationOption {
  value: number;
  label: string;
}

function getSchedule(
  court: Court,
  dayKey: "week_days" | "saturday" | "sunday",
): { open: number; close: number } {
  if (dayKey === "saturday") {
    return { open: court.saturday_open, close: court.saturday_close };
  }
  if (dayKey === "sunday") {
    return { open: court.sunday_open, close: court.sunday_close };
  }
  return { open: court.week_days_open, close: court.week_days_close };
}

function computeDurationOptions(
  court: Court,
  dateStr: string,
  timeBegin: number,
  bookings: Booking[],
  isAdmin: boolean,
): DurationOption[] {
  const relevantBookings = bookings.filter(
    (b) => b.court_id === court._id || court.targets.includes(b.court_id),
  );
  const ranges = relevantBookings.map((b) => ({
    start: getHelsinkiMinutes(b.begin),
    end: getHelsinkiMinutes(b.end),
  }));

  const dayKey = getDayScheduleKey(dateStr);
  const { open, close } = getSchedule(court, dayKey);
  const begin = Math.max(open, timeBegin);
  const step = court.hour_precision ? 60 : 30;

  const options: DurationOption[] = [];
  for (let end = begin + step; end <= close; end += step) {
    const overlaps = ranges.some((r) => r.start < end && r.end > begin);
    if (overlaps) {
      break;
    }
    if (!isAdmin && end - begin > court.max_booking_length * 60) {
      break;
    }
    options.push({
      value: end - begin,
      label: intToDuration(end - begin),
    });
  }

  return options;
}

export function BookPage() {
  const { courts, courtsLoading, isAdmin } = useApp();
  const { t } = useTranslation();
  const location = useLocation();
  const navigate = useNavigate();
  const params = useParams<{ courtId: string; date: string; timeBegin: string }>();

  const courtId = params.courtId ?? "";
  const dateStr = params.date ?? "";
  const timeBegin = Number(params.timeBegin ?? 0);

  function handleClose() {
    const returnTo = getReturnTo(location.state);
    void navigate(returnTo ?? buildCalendarUrl({ date: dateStr }));
  }

  const [bookings, setBookings] = useState<Booking[]>([]);
  const [closures, setClosures] = useState<CourtClosure[]>([]);
  const [loadingBookings, setLoadingBookings] = useState(true);
  const [selectedDuration, setSelectedDuration] = useState<number | null>(null);
  const [title, setTitle] = useState("");
  const [recurring, setRecurring] = useState(false);
  const [extraInfo, setExtraInfo] = useState("");
  const [saving, setSaving] = useState(false);
  const [booked, setBooked] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  useEffect(() => {
    if (!dateStr) {
      return undefined;
    }

    let active = true;
    async function load() {
      setLoadingBookings(true);
      setError("");
      setSuccess("");
      setBooked(false);
      setSelectedDuration(null);
      try {
        const [bookingsData, closuresData] = await Promise.all([
          api.getBookings({
            date_begin: dateStr,
            date_end: dateStr,
            recurring: true,
          }),
          api.getCourtClosures({
            date_begin: dateStr,
            date_end: dateStr,
          }),
        ]);
        if (active) {
          setBookings(bookingsData);
          setClosures(closuresData);
        }
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
        }
      } finally {
        if (active) {
          setLoadingBookings(false);
        }
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [dateStr]);

  const court = courts.find((c) => c._id === courtId) ?? null;
  const closedCourtIds = dateStr
    ? getClosedCourtIdsForDate(courts, closures, dateStr)
    : new Set<string>();
  const isCourtClosed = court !== null && closedCourtIds.has(court._id);

  const durationOptions =
    court && dateStr && Number.isFinite(timeBegin) && !isCourtClosed
      ? computeDurationOptions(court, dateStr, timeBegin, bookings, isAdmin)
      : [];

  const defaultDuration =
    durationOptions.length > 1 && court && !court.hour_precision
      ? durationOptions[1].value
      : (durationOptions[0]?.value ?? 0);

  const effectiveDuration =
    selectedDuration !== null && durationOptions.some((o) => o.value === selectedDuration)
      ? selectedDuration
      : defaultDuration;

  const timeEnd = timeBegin + effectiveDuration;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!court || isCourtClosed) {
      setError(isCourtClosed ? "court_closed" : "court_unavailable");
      return;
    }
    if (effectiveDuration <= 0) {
      setError("court_unavailable");
      return;
    }

    setSaving(true);
    setError("");
    setSuccess("");
    try {
      await api.bookCourt({
        court_id: court._id,
        date: dateStr,
        time_begin: timeBegin,
        time_end: timeEnd,
        recurring: isAdmin ? recurring : false,
        extra_info: extraInfo.trim(),
        ...(isAdmin && title.trim().length > 0 ? { title: title.trim() } : {}),
      });
      setBooked(true);
      setSuccess("booking.bookingSuccess");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 640, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("booking.bookCourt")}
        </Typography>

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

        {courtsLoading || loadingBookings ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : !court ? (
          <Stack spacing={2}>
            <Alert severity="error">{t("errors.not_found")}</Alert>
            <Box>
              <Button
                variant="outlined"
                startIcon={<CloseIcon aria-hidden="true" />}
                onClick={handleClose}
              >
                {t("common.close")}
              </Button>
            </Box>
          </Stack>
        ) : (
          <Box component="form" onSubmit={(e) => void handleSubmit(e)}>
            <Stack spacing={2.5}>
              <Box
                component="dl"
                sx={{
                  m: 0,
                  display: "grid",
                  gridTemplateColumns: { xs: "110px minmax(0, 1fr)", sm: "130px minmax(0, 1fr)" },
                  rowGap: 1,
                  columnGap: 2,
                  maxWidth: 440,
                }}
              >
                <Typography
                  component="dt"
                  variant="body2"
                  sx={{ fontWeight: 700, color: "text.secondary" }}
                >
                  {t("common.court")}
                </Typography>
                <Typography component="dd" variant="body2" sx={{ m: 0 }}>
                  {court.name}
                </Typography>

                <Typography
                  component="dt"
                  variant="body2"
                  sx={{ fontWeight: 700, color: "text.secondary" }}
                >
                  {t("common.date")}
                </Typography>
                <Typography component="dd" variant="body2" sx={{ m: 0 }}>
                  {formatDateFi(dateStr)}
                </Typography>

                <Typography
                  component="dt"
                  variant="body2"
                  sx={{ fontWeight: 700, color: "text.secondary" }}
                >
                  {t("common.time")}
                </Typography>
                <Typography
                  component="dd"
                  variant="body2"
                  sx={{
                    m: 0,
                    fontWeight: 600,
                    color: effectiveDuration > 0 ? "success.main" : "error.main",
                  }}
                >
                  {intToTime(timeBegin)} - {intToTime(timeEnd)}
                </Typography>
              </Box>

              {durationOptions.length === 0 ? (
                <Alert severity="warning">
                  {isCourtClosed ? t("errors.court_closed") : t("errors.court_unavailable")}
                </Alert>
              ) : (
                <FormControl fullWidth disabled={saving || booked}>
                  <InputLabel id="booking-duration-label">{t("common.duration")}</InputLabel>
                  <Select
                    labelId="booking-duration-label"
                    label={t("common.duration")}
                    value={String(effectiveDuration)}
                    onChange={(e) => setSelectedDuration(Number(e.target.value))}
                  >
                    {durationOptions.map((opt) => (
                      <MenuItem key={opt.value} value={String(opt.value)}>
                        {opt.label}
                      </MenuItem>
                    ))}
                  </Select>
                </FormControl>
              )}

              {isAdmin && (
                <>
                  <TextField
                    id="title"
                    label={t("common.customer")}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    fullWidth
                    disabled={saving || booked}
                  />
                  <FormControlLabel
                    control={
                      <Switch
                        checked={recurring}
                        onChange={(e) => setRecurring(e.target.checked)}
                        disabled={saving || booked}
                      />
                    }
                    label={t("booking.weeklyRecurringBooking")}
                  />
                </>
              )}

              {!isAdmin && court.booking_text && (
                <Alert severity="info" sx={{ whiteSpace: "pre-wrap" }}>
                  {court.booking_text}
                </Alert>
              )}

              <TextField
                id="extra_info"
                label={t("common.extraInfo")}
                value={extraInfo}
                onChange={(e) => setExtraInfo(e.target.value)}
                multiline
                minRows={2}
                fullWidth
                disabled={saving || booked}
              />

              <Stack direction="row" spacing={1.5} useFlexGap sx={{ pt: 0.5, flexWrap: "wrap" }}>
                <Button
                  type="submit"
                  variant="contained"
                  startIcon={<CheckIcon aria-hidden="true" />}
                  disabled={saving || booked || durationOptions.length === 0}
                >
                  {t("common.save")}
                </Button>
                <Button
                  type="button"
                  variant="outlined"
                  startIcon={<CloseIcon aria-hidden="true" />}
                  onClick={handleClose}
                >
                  {t("common.close")}
                </Button>
              </Stack>
            </Stack>
          </Box>
        )}
      </CardContent>
    </Card>
  );
}
