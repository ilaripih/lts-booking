import CheckIcon from "@mui/icons-material/Check";
import CloseIcon from "@mui/icons-material/Close";
import LoginIcon from "@mui/icons-material/Login";
import OpenInNewIcon from "@mui/icons-material/OpenInNew";
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  Stack,
  TextField,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { alpha, useTheme } from "@mui/material/styles";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";
import { api, getErrorCode } from "../../api/client";
import { useApp } from "../../context/AppContext";
import { translateError } from "../../i18n";
import type { Booking, Court } from "../../types/api";
import { computeDurationOptions } from "../../utils/calendarSchedule";
import { formatDateFi, intToTime } from "../../utils/dateTime";

export interface QuickBookDialogProps {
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

export function QuickBookDialog({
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
}: QuickBookDialogProps) {
  const { user, isAdmin } = useApp();
  const { t } = useTranslation();
  const theme = useTheme();
  const isSmallPhone = useMediaQuery(theme.breakpoints.down("sm"));

  const [selectedDuration, setSelectedDuration] = useState<number | null>(null);
  const [extraInfo, setExtraInfo] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const durationOptions =
    court && dateStr && !isCourtClosed
      ? computeDurationOptions(court, dateStr, timeBegin, bookings, isAdmin)
      : [];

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
  const fullBookPath = court ? `/book/${court._id}/${dateStr}/${timeBegin}` : "/calendar";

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
    try {
      await api.bookCourt({
        court_id: court._id,
        date: dateStr,
        time_begin: timeBegin,
        time_end: timeEnd,
        recurring: false,
        extra_info: extraInfo.trim(),
      });
      onBooked();
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog
      open={open && court !== null}
      onClose={saving ? undefined : onClose}
      fullWidth
      maxWidth="xs"
      aria-labelledby="quick-book-dialog-title"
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
            id="quick-book-dialog-title"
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
                {t("calendar.quickBookTitle")}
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

              {court.booking_text && (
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
                    <Typography
                      variant="body2"
                      sx={{ fontWeight: 600, mb: 1, color: "text.secondary" }}
                    >
                      {t("common.duration")}
                    </Typography>
                    <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: "wrap" }}>
                      {durationOptions.map((opt) => {
                        const selected = opt.value === effectiveDuration;
                        return (
                          <Button
                            key={opt.value}
                            type="button"
                            size="small"
                            variant={selected ? "contained" : "outlined"}
                            color={selected ? "primary" : "inherit"}
                            aria-pressed={selected}
                            disabled={saving}
                            onClick={() => setSelectedDuration(opt.value)}
                            sx={{
                              minWidth: 64,
                              minHeight: 38,
                              borderColor: selected ? undefined : "divider",
                            }}
                          >
                            {opt.label}
                          </Button>
                        );
                      })}
                    </Stack>
                  </Box>

                  <TextField
                    id="quick-book-extra-info"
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

          <DialogActions
            sx={{
              px: 2.5,
              py: 1.5,
              flexWrap: "wrap",
              justifyContent: "space-between",
              gap: 1,
            }}
          >
            {user ? (
              <>
                <Button
                  component={RouterLink}
                  to={fullBookPath}
                  state={{ returnTo }}
                  size="small"
                  variant="text"
                  endIcon={<OpenInNewIcon fontSize="small" aria-hidden="true" />}
                  disabled={saving}
                  sx={{ mr: "auto" }}
                >
                  {isAdmin ? t("calendar.adminOptions") : t("calendar.moreOptions")}
                </Button>
                <Stack direction="row" spacing={1}>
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
                </Stack>
              </>
            ) : (
              <>
                <Button type="button" variant="outlined" onClick={onClose}>
                  {t("common.close")}
                </Button>
                <Button
                  component={RouterLink}
                  to={fullBookPath}
                  state={{ returnTo }}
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
