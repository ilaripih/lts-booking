import ChevronLeftIcon from "@mui/icons-material/ChevronLeft";
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
import {
  Box,
  Button,
  ButtonBase,
  Divider,
  FormControlLabel,
  IconButton,
  Link as MuiLink,
  Stack,
  Switch,
  Typography,
} from "@mui/material";
import { alpha } from "@mui/material/styles";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";
import { useApp } from "../../context/AppContext";
import { normalizeLanguage } from "../../i18n";
import type { Booking, Court } from "../../types/api";
import { ALL_GROUPS_VALUE } from "../../utils/calendarSchedule";
import {
  formatDateStr,
  getHelsinkiMinutes,
  intToDuration,
  intToTime,
  parseDateStr,
} from "../../utils/dateTime";
import { DURATION_PRESETS } from "./CalendarAvailabilityStrip";

export interface CategorySummary {
  value: string;
  label: string;
  count: number;
}

export interface CalendarDesktopRailProps {
  dateStr: string;
  todayStr: string;
  categories: CategorySummary[];
  effectiveGroup: string;
  minDuration: number;
  showClosedCourts: boolean;
  bookings: Booking[];
  courtsById: Map<string, Court>;
  returnTo: string;
  onSelectDate: (nextDate: string) => void;
  onSelectGroup: (nextGroup: string) => void;
  onChangeDuration: (nextDuration: number) => void;
  onToggleShowClosed: (checked: boolean) => void;
}

export function CalendarDesktopRail({
  dateStr,
  todayStr,
  categories,
  effectiveGroup,
  minDuration,
  showClosedCourts,
  bookings,
  courtsById,
  returnTo,
  onSelectDate,
  onSelectGroup,
  onChangeDuration,
  onToggleShowClosed,
}: CalendarDesktopRailProps) {
  const { user } = useApp();
  const { t, i18n } = useTranslation();
  const lang = normalizeLanguage(i18n.language);

  const selectedMonthStr = parseDateStr(dateStr).startOf("month").format("YYYY-MM-DD");
  const [monthOverride, setMonthOverride] = useState<{
    forDateStr: string;
    monthStr: string;
  } | null>(null);

  const viewMonthStr =
    monthOverride && monthOverride.forDateStr === dateStr
      ? monthOverride.monthStr
      : selectedMonthStr;

  const monthStart = parseDateStr(viewMonthStr).startOf("month");
  const monthLabel = new Intl.DateTimeFormat(lang === "en" ? "en-GB" : "fi-FI", {
    month: "long",
    year: "numeric",
  }).format(monthStart.toDate());

  function shiftMonth(delta: number) {
    setMonthOverride({
      forDateStr: dateStr,
      monthStr: monthStart.add(delta, "month").format("YYYY-MM-DD"),
    });
  }

  // Monday-first 6-row calendar matrix (42 cells, or 35 if month fits cleanly).
  const firstWeekdayMon0 = (monthStart.day() + 6) % 7;
  const daysInMonth = monthStart.daysInMonth();
  const totalCells = firstWeekdayMon0 + daysInMonth > 35 ? 42 : 35;
  const gridStart = monthStart.subtract(firstWeekdayMon0, "day");
  const calendarDays = Array.from({ length: totalCells }, (_, i) => {
    const d = gridStart.add(i, "day");
    return {
      dateStr: formatDateStr(d),
      dayNum: d.date(),
      inMonth: d.month() === monthStart.month(),
    };
  });

  const weekdayHeaders = [
    t("calendar.weekdaysShort.mon"),
    t("calendar.weekdaysShort.tue"),
    t("calendar.weekdaysShort.wed"),
    t("calendar.weekdaysShort.thu"),
    t("calendar.weekdaysShort.fri"),
    t("calendar.weekdaysShort.sat"),
    t("calendar.weekdaysShort.sun"),
  ];

  const myBookings = user
    ? bookings
        .filter((b) => b.username === user.username && !b.parent)
        .toSorted((a, b) => getHelsinkiMinutes(a.begin) - getHelsinkiMinutes(b.begin))
    : [];

  return (
    <Box
      component="aside"
      aria-label={t("common.filters")}
      sx={{
        width: 262,
        flexShrink: 0,
        borderRight: "1px solid",
        borderColor: "divider",
        bgcolor: "background.paper",
        overflowY: "auto",
        p: 2,
        display: "flex",
        flexDirection: "column",
        gap: 2.25,
      }}
    >
      {/* Compact Mini Month Calendar */}
      <Box>
        <Stack
          direction="row"
          sx={{ alignItems: "center", justifyContent: "space-between", mb: 1 }}
        >
          <Typography
            variant="subtitle2"
            sx={{ fontWeight: 700, textTransform: "capitalize", fontSize: "0.84rem" }}
          >
            {monthLabel}
          </Typography>
          <Stack direction="row" spacing={0.25}>
            <IconButton
              size="small"
              aria-label={t("calendar.previousMonth")}
              onClick={() => shiftMonth(-1)}
            >
              <ChevronLeftIcon fontSize="small" />
            </IconButton>
            <IconButton
              size="small"
              aria-label={t("calendar.nextMonth")}
              onClick={() => shiftMonth(1)}
            >
              <ChevronRightIcon fontSize="small" />
            </IconButton>
          </Stack>
        </Stack>

        <Box
          sx={{
            display: "grid",
            gridTemplateColumns: "repeat(7, minmax(0, 1fr))",
            gap: 0.35,
            textAlign: "center",
          }}
        >
          {weekdayHeaders.map((wd) => (
            <Typography
              key={wd}
              variant="caption"
              sx={{
                fontWeight: 700,
                fontSize: "0.68rem",
                color: "text.secondary",
                pb: 0.25,
              }}
            >
              {wd}
            </Typography>
          ))}
          {calendarDays.map((cell) => {
            const isSelected = cell.dateStr === dateStr;
            const isToday = cell.dateStr === todayStr;
            return (
              <ButtonBase
                key={cell.dateStr}
                type="button"
                aria-label={cell.dateStr}
                aria-pressed={isSelected}
                onClick={() => onSelectDate(cell.dateStr)}
                sx={(theme) => {
                  const isDark = theme.palette.mode === "dark";
                  return {
                    height: 30,
                    borderRadius: 1,
                    fontSize: "0.76rem",
                    fontVariantNumeric: "tabular-nums",
                    fontWeight: isSelected || isToday ? 700 : 500,
                    bgcolor: isSelected
                      ? "primary.main"
                      : isToday
                        ? alpha(theme.palette.primary.main, isDark ? 0.22 : 0.12)
                        : "transparent",
                    color: isSelected
                      ? "primary.contrastText"
                      : !cell.inMonth
                        ? "text.disabled"
                        : isToday
                          ? isDark
                            ? theme.palette.primary.light
                            : theme.palette.primary.dark
                          : "text.primary",
                    border: isToday && !isSelected ? "1px solid" : "1px solid transparent",
                    borderColor:
                      isToday && !isSelected
                        ? isDark
                          ? "primary.light"
                          : "primary.main"
                        : "transparent",
                    "&:hover": {
                      bgcolor: isSelected
                        ? "primary.dark"
                        : alpha(theme.palette.primary.main, isDark ? 0.16 : 0.08),
                    },
                  };
                }}
              >
                {cell.dayNum}
              </ButtonBase>
            );
          })}
        </Box>
      </Box>

      {/* Categories List */}
      {categories.length > 1 && (
        <>
          <Divider />
          <Box>
            <Typography
              variant="overline"
              sx={{
                display: "block",
                fontWeight: 700,
                color: "text.secondary",
                lineHeight: 1.4,
                mb: 0.75,
              }}
            >
              {t("court.groups")}
            </Typography>
            <Stack spacing={0.5}>
              {categories.map((cat) => {
                const selected = effectiveGroup === cat.value;
                const displayLabel =
                  cat.value === ALL_GROUPS_VALUE ? t("calendar.allGroups") : cat.label;
                return (
                  <ButtonBase
                    key={cat.value}
                    type="button"
                    aria-label={`${displayLabel} (${cat.count})`}
                    aria-pressed={selected}
                    onClick={() => onSelectGroup(cat.value)}
                    sx={(theme) => {
                      const isDark = theme.palette.mode === "dark";
                      return {
                        width: "100%",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 1,
                        px: 1.25,
                        py: 0.85,
                        borderRadius: 1.5,
                        textAlign: "left",
                        bgcolor: selected
                          ? alpha(theme.palette.primary.main, isDark ? 0.24 : 0.1)
                          : "transparent",
                        color: selected
                          ? isDark
                            ? theme.palette.primary.light
                            : theme.palette.primary.dark
                          : "text.primary",
                        "&:hover": {
                          bgcolor: selected
                            ? alpha(theme.palette.primary.main, isDark ? 0.3 : 0.14)
                            : alpha(theme.palette.action.hover, 0.7),
                        },
                      };
                    }}
                  >
                    <Typography
                      component="span"
                      sx={{
                        fontSize: "0.84rem",
                        fontWeight: selected ? 700 : 500,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {cat.value === ALL_GROUPS_VALUE ? t("calendar.allGroups") : cat.label}
                    </Typography>
                    <Typography
                      component="span"
                      sx={{
                        fontSize: "0.75rem",
                        fontWeight: 600,
                        fontVariantNumeric: "tabular-nums",
                        color: selected ? "inherit" : "text.secondary",
                        flexShrink: 0,
                      }}
                    >
                      {cat.count}
                    </Typography>
                  </ButtonBase>
                );
              })}
            </Stack>
          </Box>
        </>
      )}

      <Divider />

      {/* Desired Duration Filter */}
      <Box>
        <Typography
          variant="overline"
          sx={{
            display: "block",
            fontWeight: 700,
            color: "text.secondary",
            lineHeight: 1.4,
            mb: 0.75,
          }}
        >
          {t("calendar.desiredDuration")}
        </Typography>
        <Box sx={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 0.75 }}>
          {DURATION_PRESETS.map((dur) => {
            const active = minDuration === dur;
            return (
              <Button
                key={dur}
                type="button"
                size="small"
                variant={active ? "contained" : "outlined"}
                color={active ? "secondary" : "inherit"}
                aria-pressed={active}
                onClick={() => onChangeDuration(dur)}
                sx={{
                  minWidth: 0,
                  px: 0.75,
                  minHeight: 34,
                  fontSize: "0.76rem",
                  borderColor: active ? undefined : "divider",
                }}
              >
                {intToDuration(dur)}
              </Button>
            );
          })}
        </Box>
      </Box>

      {/* Show Closed Courts Toggle */}
      <FormControlLabel
        control={
          <Switch
            size="small"
            checked={showClosedCourts}
            onChange={(e) => onToggleShowClosed(e.target.checked)}
            sx={{ "& .MuiSwitch-input": { left: 0, width: "100%" } }}
          />
        }
        label={
          <Typography variant="body2" sx={{ fontWeight: 500 }}>
            {t("calendar.showClosedCourts")}
          </Typography>
        }
        sx={{ mx: 0, justifyContent: "space-between", flexDirection: "row-reverse" }}
      />

      {/* User's Bookings on Selected Date */}
      {myBookings.length > 0 && (
        <Box
          sx={(theme) => {
            const isDark = theme.palette.mode === "dark";
            return {
              p: 1.5,
              borderRadius: 2,
              bgcolor: alpha(theme.palette.secondary.main, isDark ? 0.16 : 0.09),
              border: "1px solid",
              borderColor: alpha(theme.palette.secondary.main, isDark ? 0.45 : 0.35),
            };
          }}
        >
          <Typography
            variant="caption"
            sx={(theme) => ({
              display: "block",
              fontWeight: 700,
              mb: 0.75,
              color:
                theme.palette.mode === "dark"
                  ? theme.palette.secondary.light
                  : theme.palette.secondary.dark,
            })}
          >
            {t("calendar.yourBookingsToday")} ({myBookings.length})
          </Typography>
          <Stack spacing={0.65}>
            {myBookings.map((booking) => {
              const court = courtsById.get(booking.court_id);
              const startStr = intToTime(getHelsinkiMinutes(booking.begin));
              const endMin = getHelsinkiMinutes(booking.end);
              const endStr = intToTime(endMin === 0 ? 1440 : endMin);
              return (
                <MuiLink
                  key={booking._id}
                  component={RouterLink}
                  to={`/edit-booking/${booking._id}`}
                  state={{ returnTo }}
                  underline="hover"
                  sx={(theme) => ({
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 1,
                    fontSize: "0.78rem",
                    fontWeight: 600,
                    color:
                      theme.palette.mode === "dark"
                        ? theme.palette.secondary.light
                        : theme.palette.secondary.dark,
                  })}
                >
                  <Box
                    component="span"
                    sx={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                  >
                    {court?.name ?? booking.court_id}
                  </Box>
                  <Box component="span" sx={{ flexShrink: 0, fontVariantNumeric: "tabular-nums" }}>
                    {startStr}–{endStr}
                  </Box>
                </MuiLink>
              );
            })}
          </Stack>
        </Box>
      )}
    </Box>
  );
}
