import AddIcon from "@mui/icons-material/Add";
import ExpandLessIcon from "@mui/icons-material/ExpandLess";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import RepeatIcon from "@mui/icons-material/Repeat";
import { Alert, Box, Button, Chip, Collapse, Paper, Stack, Typography } from "@mui/material";
import { alpha } from "@mui/material/styles";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useApp } from "../../context/AppContext";
import type { Court } from "../../types/api";
import type { CalendarSchedule } from "../../utils/calendarSchedule";
import {
  getHelsinkiMinutes,
  intToDuration,
  intToTime,
  isRecurringBooking,
} from "../../utils/dateTime";
import { RouterMuiLink } from "../RouterLinks";

export interface CalendarSlotFinderViewProps {
  schedule: CalendarSchedule;
  selectedHour: number | null;
  minDuration: number;
  isAllGroups: boolean;
  returnTo: string;
  onClearHourFilter: () => void;
  onSelectSlot: (court: Court, timeBegin: number) => void;
}

export function CalendarSlotFinderView({
  schedule,
  selectedHour,
  minDuration,
  isAllGroups,
  returnTo,
  onClearHourFilter,
  onSelectSlot,
}: CalendarSlotFinderViewProps) {
  const { user } = useApp();
  const { t } = useTranslation();
  const [expandedBooked, setExpandedBooked] = useState<Record<number, boolean>>({});

  const visibleSlots = schedule.slots.filter((slot) => {
    if (selectedHour !== null) {
      return slot >= selectedHour && slot < selectedHour + 60;
    }
    if (schedule.isToday) {
      return slot >= schedule.nowMinutes;
    }
    return true;
  });

  // For past dates or late evening with no upcoming slots, fall back to slots that have bookings.
  const displaySlots =
    visibleSlots.length > 0
      ? visibleSlots
      : schedule.slots.filter((slot) => schedule.getBookedAtSlot(slot).length > 0);

  function toggleBookedSlot(slot: number) {
    setExpandedBooked((prev) => ({ ...prev, [slot]: !prev[slot] }));
  }

  return (
    <Box
      sx={{
        flex: 1,
        minHeight: 0,
        overflowY: "auto",
        p: { xs: 1.25, sm: 2 },
      }}
    >
      <Stack spacing={1.5}>
        {selectedHour !== null && (
          <Box
            sx={(theme) => ({
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 1,
              px: 1.5,
              py: 0.75,
              borderRadius: 1.5,
              bgcolor: alpha(
                theme.palette.primary.main,
                theme.palette.mode === "dark" ? 0.16 : 0.08,
              ),
            })}
          >
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              {t("calendar.filteringHour", { time: intToTime(selectedHour) })}
            </Typography>
            <Button type="button" size="small" variant="text" onClick={onClearHourFilter}>
              {t("calendar.showFullDay")}
            </Button>
          </Box>
        )}

        {displaySlots.length === 0 ? (
          <Alert severity="info">{t("calendar.noRemainingSlots")}</Alert>
        ) : (
          displaySlots.map((slot) => {
            const freeCourts = schedule.getFreeCourtsAtSlot(slot, minDuration);
            const bookedEntries = schedule.getBookedAtSlot(slot);
            const isPastSlot =
              schedule.isPastDate || (schedule.isToday && slot < schedule.nowMinutes);
            const isExpanded =
              (expandedBooked[slot] ?? false) || (isPastSlot && bookedEntries.length > 0);
            const myBookingEntry = user
              ? bookedEntries.find((entry) => entry.booking.username === user.username)
              : undefined;

            return (
              <Paper
                key={slot}
                variant="outlined"
                sx={{
                  p: { xs: 1.25, sm: 1.5 },
                  borderRadius: 2,
                  bgcolor: "background.paper",
                }}
              >
                <Stack spacing={1.25}>
                  <Stack
                    direction="row"
                    spacing={1}
                    useFlexGap
                    sx={{
                      alignItems: "center",
                      justifyContent: "space-between",
                      flexWrap: "wrap",
                    }}
                  >
                    <Stack
                      direction="row"
                      spacing={1}
                      useFlexGap
                      sx={{ alignItems: "center", flexWrap: "wrap" }}
                    >
                      <Typography
                        variant="subtitle1"
                        component="span"
                        sx={{ fontWeight: 700, fontVariantNumeric: "tabular-nums" }}
                      >
                        {intToTime(slot)}
                      </Typography>
                      <Chip
                        size="small"
                        label={
                          isPastSlot
                            ? t("calendar.unavailable")
                            : freeCourts.length > 0
                              ? t("calendar.courtsAvailable", { count: freeCourts.length })
                              : t("calendar.full")
                        }
                        sx={(theme) => {
                          const isDark = theme.palette.mode === "dark";
                          const hasFree = !isPastSlot && freeCourts.length > 0;
                          return {
                            height: 24,
                            fontSize: "0.75rem",
                            fontWeight: 600,
                            bgcolor: hasFree
                              ? alpha(theme.palette.secondary.main, isDark ? 0.2 : 0.12)
                              : isDark
                                ? alpha(theme.palette.common.white, 0.08)
                                : theme.palette.grey[200],
                            color: hasFree
                              ? isDark
                                ? theme.palette.secondary.light
                                : theme.palette.secondary.dark
                              : "text.secondary",
                          };
                        }}
                      />
                      {myBookingEntry && (
                        <Chip
                          size="small"
                          label={`${t("calendar.yours")}: ${myBookingEntry.court.name}`}
                          sx={(theme) => ({
                            height: 24,
                            fontSize: "0.75rem",
                            fontWeight: 700,
                            bgcolor: alpha(
                              theme.palette.secondary.main,
                              theme.palette.mode === "dark" ? 0.24 : 0.15,
                            ),
                            color:
                              theme.palette.mode === "dark"
                                ? theme.palette.secondary.light
                                : theme.palette.secondary.dark,
                          })}
                        />
                      )}
                    </Stack>

                    {bookedEntries.length > 0 && !isPastSlot && (
                      <Button
                        type="button"
                        size="small"
                        variant="text"
                        aria-expanded={isExpanded}
                        endIcon={
                          isExpanded ? (
                            <ExpandLessIcon fontSize="small" aria-hidden="true" />
                          ) : (
                            <ExpandMoreIcon fontSize="small" aria-hidden="true" />
                          )
                        }
                        onClick={() => toggleBookedSlot(slot)}
                        sx={{ minHeight: 32, px: 1, fontSize: "0.78rem" }}
                      >
                        {isExpanded
                          ? t("calendar.hideBooked")
                          : t("calendar.bookedCount", { count: bookedEntries.length })}
                      </Button>
                    )}
                  </Stack>

                  {!isPastSlot &&
                    (freeCourts.length > 0 ? (
                      <Stack direction="row" spacing={0.85} useFlexGap sx={{ flexWrap: "wrap" }}>
                        {freeCourts.map((court) => (
                          <Button
                            key={court._id}
                            type="button"
                            size="small"
                            variant="outlined"
                            color="secondary"
                            startIcon={<AddIcon fontSize="small" aria-hidden="true" />}
                            aria-label={t("calendar.bookSlotAria", {
                              court: court.name,
                              time: intToTime(slot),
                            })}
                            onClick={() => onSelectSlot(court, slot)}
                            sx={(theme) => {
                              const isDark = theme.palette.mode === "dark";
                              return {
                                minHeight: 38,
                                px: 1.25,
                                borderRadius: 1.5,
                                fontWeight: 600,
                                bgcolor: alpha(theme.palette.secondary.main, isDark ? 0.14 : 0.08),
                                borderColor: alpha(
                                  theme.palette.secondary.main,
                                  isDark ? 0.55 : 0.45,
                                ),
                                color: isDark
                                  ? theme.palette.secondary.light
                                  : theme.palette.secondary.dark,
                                "&:hover": {
                                  bgcolor: alpha(
                                    theme.palette.secondary.main,
                                    isDark ? 0.24 : 0.16,
                                  ),
                                  borderColor: isDark
                                    ? theme.palette.secondary.light
                                    : theme.palette.secondary.main,
                                },
                              };
                            }}
                          >
                            <span>{court.name}</span>
                            {isAllGroups && court.group && (
                              <Typography
                                component="span"
                                sx={{ ml: 0.6, fontSize: "0.72rem", fontWeight: 500 }}
                              >
                                ({court.group})
                              </Typography>
                            )}
                          </Button>
                        ))}
                      </Stack>
                    ) : (
                      <Typography variant="body2" color="text.secondary">
                        {t("calendar.noSlotsForDuration", {
                          duration: intToDuration(minDuration),
                          time: intToTime(slot),
                        })}
                      </Typography>
                    ))}

                  {bookedEntries.length > 0 && (
                    <Collapse in={isExpanded} unmountOnExit>
                      <Box
                        sx={{
                          pt: 1,
                          borderTop: "1px dashed",
                          borderColor: "divider",
                          display: "flex",
                          flexWrap: "wrap",
                          gap: 0.85,
                        }}
                      >
                        {bookedEntries.map(({ court, booking }) => {
                          const bookingText = booking.title || t("calendar.booked");
                          const startStr = intToTime(getHelsinkiMinutes(booking.begin));
                          const endMin = getHelsinkiMinutes(booking.end);
                          const endStr = intToTime(endMin === 0 ? 1440 : endMin);
                          const recurring = isRecurringBooking(booking);
                          const isOwn = Boolean(user && booking.username === user.username);

                          return (
                            <Box
                              key={`${court._id}-${booking._id}`}
                              sx={(theme) => {
                                const isDark = theme.palette.mode === "dark";
                                const paletteColor = isOwn
                                  ? theme.palette.secondary
                                  : recurring
                                    ? theme.palette.warning
                                    : theme.palette.primary;
                                return {
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 0.6,
                                  px: 1,
                                  py: 0.5,
                                  borderRadius: 1.25,
                                  fontSize: "0.78rem",
                                  bgcolor: alpha(paletteColor.main, isDark ? 0.2 : 0.1),
                                  borderLeft: "3px solid",
                                  borderLeftColor: isDark ? paletteColor.light : paletteColor.main,
                                  color: "text.primary",
                                };
                              }}
                            >
                              {recurring && (
                                <RepeatIcon
                                  sx={{ fontSize: "0.9rem", flexShrink: 0 }}
                                  aria-hidden="true"
                                />
                              )}
                              <Typography
                                component="span"
                                variant="caption"
                                sx={{ fontWeight: 700, fontSize: "0.78rem" }}
                              >
                                {court.name}:
                              </Typography>
                              {booking.username ? (
                                <RouterMuiLink
                                  to="/edit-booking/$bookingId"
                                  params={{ bookingId: booking._id }}
                                  search={returnTo !== "/calendar" ? { returnTo } : {}}
                                  underline="hover"
                                  sx={{ fontWeight: 600, fontSize: "0.78rem" }}
                                >
                                  {bookingText}
                                </RouterMuiLink>
                              ) : (
                                <Typography
                                  component="span"
                                  sx={{ fontSize: "0.78rem", color: "text.secondary" }}
                                >
                                  {bookingText}
                                </Typography>
                              )}
                              <Typography
                                component="span"
                                sx={{
                                  fontSize: "0.72rem",
                                  color: "text.secondary",
                                  fontVariantNumeric: "tabular-nums",
                                }}
                              >
                                ({startStr}–{endStr})
                              </Typography>
                            </Box>
                          );
                        })}
                      </Box>
                    </Collapse>
                  )}
                </Stack>
              </Paper>
            );
          })
        )}
      </Stack>
    </Box>
  );
}
