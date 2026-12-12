import CheckIcon from "@mui/icons-material/Check";
import CloseIcon from "@mui/icons-material/Close";
import LoginIcon from "@mui/icons-material/Login";
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  IconButton,
  Stack,
  Switch,
  TextField,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { alpha, useTheme } from "@mui/material/styles";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";
import { getErrorCode } from "../../api/client";
import { useBookCourtMutation } from "../../api/queries/calendar";
import { useApp } from "../../context/AppContext";
import { translateError } from "../../i18n";
import type { Booking, Court } from "../../types/api";
import { computeDurationOptions } from "../../utils/calendarSchedule";
import { formatDateFi, intToDuration, intToTime } from "../../utils/dateTime";
import { DurationSetter } from "./DurationSetter";

export interface BookDialogProps {
  open: boolean;
  court: Court | null;
  dateStr: string;
  timeBegin: number;
  preferredDuration?: number;
  bookings: Booking[];
  isCourtClosed: boolean;
  returnTo: string;
  onClose: () => void;
  onBooked: () => void;
}

function buildLoginReturnUrl(returnTo: string, courtId: string, timeBegin: number): string {
  const [pathname, existingQuery = ""] = returnTo.split("?");
  const params = new URLSearchParams(existingQuery);
  params.set("bookCourt", courtId);
  params.set("bookTime", String(timeBegin));
  return `${pathname}?${params.toString()}`;
}

export function BookDialog({
  open,
  court,
  dateStr,
  timeBegin,
  preferredDuration,
  bookings,
  isCourtClosed,
  returnTo,
  onClose,
  onBooked,
}: BookDialogProps) {
  const { user, isAdmin } = useApp();
  const { t } = useTranslation();
  const theme = useTheme();
  const isSmallPhone = useMediaQuery(theme.breakpoints.down("sm"));

  const [selectedDuration, setSelectedDuration] = useState<number | null>(null);
  const [title, setTitle] = useState("");
  const [recurring, setRecurring] = useState(false);
  const [extraInfo, setExtraInfo] = useState("");
  const [validationError, setValidationError] = useState("");
  const bookCourtMutation = useBookCourtMutation();

  const saving = bookCourtMutation.isPending;
  const error =
    validationError || (bookCourtMutation.error ? getErrorCode(bookCourtMutation.error) : "");

  const durationOptions =
    court && dateStr && !isCourtClosed
      ? computeDurationOptions(court, dateStr, timeBegin, bookings, isAdmin)
      : [];

  const allowedDurations = durationOptions.map((opt) => opt.value);

  const preferredMatch =
    preferredDuration !== undefined
      ? durationOptions.find((opt) => opt.value === preferredDuration)?.value
      : undefined;

  const fallbackDefault =
    durationOptions.length > 1 && court && !court.hour_precision
      ? durationOptions[1].value
      : (durationOptions[0]?.value ?? 0);

  const effectiveDuration =
    selectedDuration !== null && durationOptions.some((opt) => opt.value === selectedDuration)
      ? selectedDuration
      : (preferredMatch ?? fallbackDefault);

  const timeEnd = timeBegin + effectiveDuration;
  const loginRedirectTo = court ? buildLoginReturnUrl(returnTo, court._id, timeBegin) : returnTo;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!court || isCourtClosed) {
      bookCourtMutation.reset();
      setValidationError(isCourtClosed ? "court_closed" : "court_unavailable");
      return;
    }
    if (effectiveDuration <= 0) {
      bookCourtMutation.reset();
      setValidationError("court_unavailable");
      return;
    }

    setValidationError("");
    try {
      await bookCourtMutation.mutateAsync({
        court_id: court._id,
        date: dateStr,
        time_begin: timeBegin,
        time_end: timeEnd,
        recurring: isAdmin ? recurring : false,
        extra_info: extraInfo.trim(),
        ...(isAdmin && title.trim().length > 0 ? { title: title.trim() } : {}),
      });
      onBooked();
    } catch {
      // Mutation error is surfaced via bookCourtMutation.error.
    }
  }

  return (
    <Dialog
      open={open && court !== null}
      onClose={saving ? undefined : onClose}
      fullWidth
      maxWidth="xs"
      aria-labelledby="book-dialog-title"
      slotProps={{
        paper: {
          sx: isSmallPhone
            ? {
                m: 0,
                position: "fixed",
                bottom: 0,
                left: 0,
                right: 0,
                width: "100%",
                maxWidth: "100%",
                borderBottomLeftRadius: 0,
                borderBottomRightRadius: 0,
                borderTopLeftRadius: 16,
                borderTopRightRadius: 16,
                maxHeight: "90dvh",
              }
            : { borderRadius: 2.5 },
        },
      }}
    >
      {court && (
        <Box component="form" onSubmit={(e) => void handleSubmit(e)}>
          <DialogTitle
            id="book-dialog-title"
            sx={{
              display: "flex",
              alignItems: "flex-start",
              justifyContent: "space-between",
              gap: 1.5,
              pb: 1,
            }}
          >
            <Box sx={{ minWidth: 0 }}>
              <Typography
                variant="overline"
                sx={(th) => ({
                  display: "block",
                  lineHeight: 1.2,
                  fontWeight: 700,
                  color:
                    th.palette.mode === "dark"
                      ? th.palette.secondary.light
                      : th.palette.secondary.dark,
                })}
              >
                {t("calendar.bookTitle")}
              </Typography>
              <Typography variant="h6" component="span" sx={{ fontWeight: 700, display: "block" }}>
                {court.name}
              </Typography>
              <Stack
                direction="row"
                spacing={0.75}
                useFlexGap
                sx={{ mt: 0.25, alignItems: "center", flexWrap: "wrap" }}
              >
                {court.group && (
                  <Chip
                    label={court.group}
                    size="small"
                    variant="outlined"
                    sx={{ height: 22, fontSize: "0.75rem", fontWeight: 600 }}
                  />
                )}
                <Typography variant="body2" color="text.secondary">
                  {formatDateFi(dateStr)}
                </Typography>
                {court.hour_precision && (
                  <Chip
                    label={t("calendar.fullHoursOnly")}
                    size="small"
                    sx={{ height: 22, fontSize: "0.7rem", fontWeight: 600 }}
                  />
                )}
              </Stack>
            </Box>
            <IconButton
              aria-label={t("common.close")}
              onClick={onClose}
              disabled={saving}
              size="small"
              sx={{ mt: -0.5, mr: -0.5 }}
            >
              <CloseIcon />
            </IconButton>
          </DialogTitle>

          <DialogContent dividers sx={{ pt: 2 }}>
            <Stack spacing={2}>
              {error && <Alert severity="error">{translateError(t, error)}</Alert>}

              <Box
                sx={(th) => ({
                  px: 1.5,
                  py: 1.25,
                  borderRadius: 1.5,
                  bgcolor: alpha(th.palette.primary.main, th.palette.mode === "dark" ? 0.14 : 0.06),
                  border: "1px solid",
                  borderColor: "divider",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 1,
                })}
              >
                <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 600 }}>
                  {t("common.time")}
                </Typography>
                <Typography
                  variant="body1"
                  sx={(th) => ({
                    fontWeight: 700,
                    fontVariantNumeric: "tabular-nums",
                    color:
                      effectiveDuration > 0
                        ? th.palette.mode === "dark"
                          ? th.palette.primary.light
                          : th.palette.primary.dark
                        : "error.main",
                  })}
                >
                  {intToTime(timeBegin)} – {intToTime(timeEnd)}
                </Typography>
              </Box>

              {!isAdmin && court.booking_text && (
                <Alert severity="info" sx={{ whiteSpace: "pre-wrap", py: 0.75 }}>
                  {court.booking_text}
                </Alert>
              )}

              {!user ? (
                <Alert severity="info">{t("calendar.loginRequiredHint")}</Alert>
              ) : durationOptions.length === 0 ? (
                <Alert severity="warning">
                  {isCourtClosed ? t("errors.court_closed") : t("errors.court_unavailable")}
                </Alert>
              ) : (
                <>
                  <Box>
                    <Stack
                      direction="row"
                      sx={{ alignItems: "center", justifyContent: "space-between", mb: 1 }}
                    >
                      <Typography variant="body2" sx={{ fontWeight: 600, color: "text.secondary" }}>
                        {t("common.duration")}
                      </Typography>
                      <Typography
                        variant="body2"
                        sx={(th) => ({
                          fontWeight: 700,
                          fontVariantNumeric: "tabular-nums",
                          color:
                            th.palette.mode === "dark"
                              ? th.palette.primary.light
                              : th.palette.primary.dark,
                        })}
                      >
                        {intToDuration(effectiveDuration)}
                      </Typography>
                    </Stack>
                    <DurationSetter
                      value={effectiveDuration}
                      allowedDurations={allowedDurations}
                      hourOnly={court.hour_precision}
                      accentColor="primary"
                      disabled={saving}
                      onChange={setSelectedDuration}
                    />
                  </Box>

                  {isAdmin && (
                    <>
                      <TextField
                        id="booking-title"
                        label={t("common.customer")}
                        value={title}
                        onChange={(e) => setTitle(e.target.value)}
                        size="small"
                        fullWidth
                        disabled={saving}
                      />
                      <FormControlLabel
                        control={
                          <Switch
                            size="small"
                            checked={recurring}
                            onChange={(e) => setRecurring(e.target.checked)}
                            disabled={saving}
                            sx={{ "& .MuiSwitch-input": { left: 0, width: "100%" } }}
                          />
                        }
                        label={t("booking.weeklyRecurringBooking")}
                        sx={{
                          mx: 0,
                          justifyContent: "space-between",
                          flexDirection: "row-reverse",
                        }}
                      />
                    </>
                  )}

                  <TextField
                    id="booking-extra-info"
                    label={t("common.extraInfo")}
                    value={extraInfo}
                    onChange={(e) => setExtraInfo(e.target.value)}
                    size="small"
                    multiline
                    minRows={2}
                    fullWidth
                    disabled={saving}
                  />
                </>
              )}
            </Stack>
          </DialogContent>

          <DialogActions sx={{ px: 2.5, py: 1.5, gap: 1 }}>
            {user ? (
              <>
                <Button type="button" variant="outlined" onClick={onClose} disabled={saving}>
                  {t("common.cancel")}
                </Button>
                <Button
                  type="submit"
                  variant="contained"
                  color="secondary"
                  startIcon={<CheckIcon aria-hidden="true" />}
                  disabled={saving || durationOptions.length === 0}
                >
                  {t("booking.bookCourt")}
                </Button>
              </>
            ) : (
              <>
                <Button type="button" variant="outlined" onClick={onClose}>
                  {t("common.close")}
                </Button>
                <Button
                  component={RouterLink}
                  to="/login"
                  state={{ from: loginRedirectTo }}
                  variant="contained"
                  startIcon={<LoginIcon aria-hidden="true" />}
                >
                  {t("calendar.loginToBook")}
                </Button>
              </>
            )}
          </DialogActions>
        </Box>
      )}
    </Dialog>
  );
}
