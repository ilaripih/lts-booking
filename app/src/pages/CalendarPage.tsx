import ChevronLeftIcon from "@mui/icons-material/ChevronLeft";
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
import TodayIcon from "@mui/icons-material/Today";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  FormControl,
  IconButton,
  InputLabel,
  Link as MuiLink,
  MenuItem,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Tooltip,
  Typography,
} from "@mui/material";
import { alpha } from "@mui/material/styles";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, useSearchParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import type { Booking, Court } from "../types/api";
import { buildCalendarUrl, parseValidDateParam } from "../utils/calendarNavigation";
import {
  formatDateStr,
  getDayScheduleKey,
  getHelsinkiMinutes,
  getHelsinkiTodayStr,
  intToTime,
  parseDateStr,
} from "../utils/dateTime";

const ALL_GROUPS_VALUE = "__all__";
const REFRESH_INTERVAL_MS = 20_000;

interface BookedRange {
  start: number;
  end: number;
  booking: Booking;
}

type CellState =
  | { kind: "unavailable" }
  | { kind: "booked"; booking: Booking }
  | { kind: "bookable_passive" }
  | { kind: "bookable"; courtId: string };

interface GridRow {
  time: number;
  cells: CellState[];
}

function getCourtSchedule(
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

function buildGrid(dateStr: string, courts: Court[], bookings: Booking[]): GridRow[] {
  if (courts.length === 0) {
    return [];
  }

  const dayKey = getDayScheduleKey(dateStr);

  let minOpen = 9999;
  let maxClose = 0;
  for (const court of courts) {
    const { open, close } = getCourtSchedule(court, dayKey);
    if (close > open) {
      if (open < minOpen) {
        minOpen = open;
      }
      if (close > maxClose) {
        maxClose = close;
      }
    }
  }

  if (minOpen >= maxClose) {
    return [];
  }

  const bookedByCourt = new Map<string, BookedRange[]>();
  for (const booking of bookings) {
    const start = getHelsinkiMinutes(booking.begin);
    const end = getHelsinkiMinutes(booking.end);
    const list = bookedByCourt.get(booking.court_id) ?? [];
    list.push({ start, end, booking });
    bookedByCourt.set(booking.court_id, list);
  }

  const todayStr = getHelsinkiTodayStr();
  const isPastDate = dateStr < todayStr;
  const nowMinutes = dateStr === todayStr ? getHelsinkiMinutes() : 0;

  const rows: GridRow[] = [];
  for (let slot = minOpen; slot <= maxClose - 30; slot += 30) {
    const cells: CellState[] = courts.map((court) => {
      const { open, close } = getCourtSchedule(court, dayKey);
      if (slot < open || slot >= close) {
        return { kind: "unavailable" };
      }

      const courtBookings = bookedByCourt.get(court._id) ?? [];
      const directMatch = courtBookings.find((b) => b.start < slot + 30 && slot < b.end);
      if (directMatch) {
        return { kind: "booked", booking: directMatch.booking };
      }

      if (court.targets.length > 0) {
        const linkedBooked = court.targets.some((targetId) => {
          const targetBookings = bookedByCourt.get(targetId) ?? [];
          return targetBookings.some((b) => b.start < slot + 30 && slot < b.end);
        });
        if (linkedBooked) {
          return { kind: "unavailable" };
        }
      }

      if (court.max_booking_length <= 0) {
        return { kind: "unavailable" };
      }

      if (isPastDate || (dateStr === todayStr && slot < nowMinutes)) {
        return { kind: "unavailable" };
      }

      if (court.hour_precision && slot % 60 !== 0) {
        return { kind: "bookable_passive" };
      }

      return { kind: "bookable", courtId: court._id };
    });

    rows.push({ time: slot, cells });
  }

  return rows;
}

export function CalendarPage() {
  const { courts, courtsLoading } = useApp();
  const { t } = useTranslation();
  const [searchParams, setSearchParams] = useSearchParams();
  const todayStr = getHelsinkiTodayStr();
  const dateStr = parseValidDateParam(searchParams.get("date")) ?? todayStr;
  const selectedGroup = searchParams.get("group") || ALL_GROUPS_VALUE;
  const [bookings, setBookings] = useState<Booking[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function fetchBookings(initial: boolean) {
      if (initial) {
        setLoading(true);
      }
      try {
        const data = await api.getBookings({
          date_begin: dateStr,
          date_end: dateStr,
          recurring: true,
        });
        if (active) {
          setBookings(data);
          setError("");
        }
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
        }
      } finally {
        if (active && initial) {
          setLoading(false);
        }
      }
    }

    void fetchBookings(true);

    const intervalId = window.setInterval(() => {
      void fetchBookings(false);
    }, REFRESH_INTERVAL_MS);

    return () => {
      active = false;
      window.clearInterval(intervalId);
    };
  }, [dateStr]);

  const groups = Array.from(
    new Set(courts.map((c) => c.group).filter((g) => g.trim().length > 0)),
  ).toSorted();

  const effectiveGroup =
    selectedGroup !== ALL_GROUPS_VALUE && groups.includes(selectedGroup)
      ? selectedGroup
      : ALL_GROUPS_VALUE;

  const filteredCourts =
    effectiveGroup === ALL_GROUPS_VALUE
      ? courts
      : courts.filter((court) => court.group === effectiveGroup);

  const grid = buildGrid(dateStr, filteredCourts, bookings);
  const currentDayjs = parseDateStr(dateStr);
  const returnTo = buildCalendarUrl({
    date: dateStr,
    group: effectiveGroup === ALL_GROUPS_VALUE ? undefined : effectiveGroup,
    todayStr,
  });

  function setDateParam(nextDate: string) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (nextDate !== getHelsinkiTodayStr()) {
          next.set("date", nextDate);
        } else {
          next.delete("date");
        }
        return next;
      },
      { replace: true },
    );
  }

  function setGroupParam(nextGroup: string) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (nextGroup && nextGroup !== ALL_GROUPS_VALUE) {
          next.set("group", nextGroup);
        } else {
          next.delete("group");
        }
        return next;
      },
      { replace: true },
    );
  }

  function shiftDays(delta: number) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        const today = getHelsinkiTodayStr();
        const baseDate = parseValidDateParam(prev.get("date")) ?? today;
        const nextDate = formatDateStr(parseDateStr(baseDate).add(delta, "day"));
        if (nextDate !== today) {
          next.set("date", nextDate);
        } else {
          next.delete("date");
        }
        return next;
      },
      { replace: true },
    );
  }

  function handleDateChange(value: Dayjs | null) {
    if (value?.isValid()) {
      setDateParam(formatDateStr(value));
    }
  }

  return (
    <Card>
      <CardContent sx={{ p: { xs: 2, sm: 3 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("nav.calendar")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {translateError(t, error)}
          </Alert>
        )}

        <Stack
          direction={{ xs: "column", md: "row" }}
          spacing={2}
          sx={{ mb: 3, alignItems: { xs: "stretch", md: "center" } }}
        >
          {groups.length > 0 && (
            <FormControl size="small" sx={{ minWidth: 210 }}>
              <InputLabel id="calendar-group-label">{t("court.group")}</InputLabel>
              <Select
                labelId="calendar-group-label"
                label={t("court.group")}
                value={effectiveGroup}
                onChange={(e) => setGroupParam(e.target.value)}
              >
                <MenuItem value={ALL_GROUPS_VALUE}>{t("calendar.allGroups")}</MenuItem>
                {groups.map((group) => (
                  <MenuItem key={group} value={group}>
                    {group}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
          )}

          <Stack direction="row" spacing={1} sx={{ alignItems: "center", flexWrap: "wrap" }}>
            <Tooltip title={t("calendar.previousDay")}>
              <IconButton
                aria-label={t("calendar.previousDay")}
                onClick={() => shiftDays(-1)}
                size="small"
              >
                <ChevronLeftIcon />
              </IconButton>
            </Tooltip>
            <DatePicker
              label={t("common.date")}
              value={currentDayjs}
              onChange={handleDateChange}
              format="DD.MM.YYYY"
              slotProps={{
                textField: {
                  size: "small",
                  sx: { width: 185 },
                },
              }}
            />
            <Tooltip title={t("calendar.nextDay")}>
              <IconButton
                aria-label={t("calendar.nextDay")}
                onClick={() => shiftDays(1)}
                size="small"
              >
                <ChevronRightIcon />
              </IconButton>
            </Tooltip>
            <Button
              variant="outlined"
              size="small"
              startIcon={<TodayIcon />}
              onClick={() => setDateParam(getHelsinkiTodayStr())}
            >
              {t("common.today")}
            </Button>
          </Stack>
        </Stack>

        {courtsLoading || loading ? (
          <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress />
          </Box>
        ) : filteredCourts.length === 0 ? (
          <Alert severity="info">{t("court.noCourts")}</Alert>
        ) : grid.length === 0 ? (
          <Alert severity="info">{t("errors.court_unavailable")}</Alert>
        ) : (
          <TableContainer
            sx={{
              border: "1px solid",
              borderColor: "divider",
              borderRadius: 1.5,
              overflowX: "auto",
            }}
          >
            <Table size="small" sx={{ minWidth: 520, tableLayout: "fixed" }}>
              <TableHead>
                <TableRow sx={{ bgcolor: "action.hover" }}>
                  <TableCell
                    sx={{
                      width: 78,
                      fontWeight: 700,
                      textAlign: "center",
                      borderRight: "1px solid",
                      borderColor: "divider",
                    }}
                  >
                    {t("common.time")}
                  </TableCell>
                  {filteredCourts.map((court) => (
                    <TableCell
                      key={court._id}
                      sx={{
                        fontWeight: 700,
                        textAlign: "center",
                        borderRight: "1px solid",
                        borderColor: "divider",
                        "&:last-of-type": { borderRight: "none" },
                      }}
                    >
                      {court.name}
                    </TableCell>
                  ))}
                </TableRow>
              </TableHead>
              <TableBody>
                {grid.map((row) => {
                  const isFullHour = row.time % 60 === 0;
                  const isHalfHour = !isFullHour;
                  return (
                    <TableRow
                      key={row.time}
                      sx={(theme) => ({
                        borderBottom: isHalfHour ? "1px solid" : "1px dashed",
                        borderColor: isHalfHour
                          ? theme.palette.mode === "dark"
                            ? alpha(theme.palette.common.white, 0.24)
                            : theme.palette.grey[400]
                          : theme.palette.divider,
                      })}
                    >
                      <TableCell
                        sx={(theme) => ({
                          py: 0.4,
                          px: 1,
                          textAlign: "center",
                          fontWeight: 600,
                          fontSize: "0.82rem",
                          color: isFullHour ? "text.primary" : "transparent",
                          userSelect: isFullHour ? "auto" : "none",
                          bgcolor:
                            theme.palette.mode === "dark"
                              ? alpha(theme.palette.common.white, 0.03)
                              : theme.palette.grey[50],
                          borderRight: "1px solid",
                          borderColor: "divider",
                          borderBottom: "none",
                        })}
                      >
                        {intToTime(row.time)}
                      </TableCell>
                      {row.cells.map((cell, idx) => {
                        const court = filteredCourts[idx];

                        return (
                          <TableCell
                            key={court._id}
                            sx={(theme) => {
                              let bgcolor = theme.palette.background.paper;
                              if (cell.kind === "unavailable") {
                                bgcolor =
                                  theme.palette.mode === "dark"
                                    ? alpha(theme.palette.common.white, 0.07)
                                    : theme.palette.grey[200];
                              } else if (cell.kind === "booked") {
                                bgcolor = alpha(
                                  theme.palette.primary.main,
                                  theme.palette.mode === "dark" ? 0.24 : 0.1,
                                );
                              }

                              return {
                                py: 0.4,
                                px: 0.75,
                                textAlign: "center",
                                fontSize: "0.85rem",
                                bgcolor,
                                borderRight: "1px solid",
                                borderColor: "divider",
                                borderBottom: "none",
                                "&:last-of-type": { borderRight: "none" },
                                ...(cell.kind === "bookable"
                                  ? {
                                      transition: "background-color 120ms ease",
                                      "&:hover": {
                                        bgcolor: alpha(
                                          theme.palette.secondary.main,
                                          theme.palette.mode === "dark" ? 0.24 : 0.09,
                                        ),
                                      },
                                    }
                                  : {}),
                              };
                            }}
                          >
                            {cell.kind === "bookable" && (
                              <MuiLink
                                component={RouterLink}
                                to={`/book/${cell.courtId}/${dateStr}/${row.time}`}
                                state={{ returnTo }}
                                underline="hover"
                                sx={(theme) => ({
                                  display: "block",
                                  color:
                                    theme.palette.mode === "dark"
                                      ? theme.palette.primary.light
                                      : theme.palette.primary.main,
                                  fontWeight: 500,
                                })}
                              >
                                {t("calendar.book")}
                              </MuiLink>
                            )}
                            {cell.kind === "booked" &&
                              (cell.booking.username ? (
                                <MuiLink
                                  component={RouterLink}
                                  to={`/edit-booking/${cell.booking._id}`}
                                  state={{ returnTo }}
                                  underline="hover"
                                  sx={(theme) => ({
                                    display: "block",
                                    fontWeight: 600,
                                    color:
                                      theme.palette.mode === "dark"
                                        ? theme.palette.primary.light
                                        : theme.palette.primary.dark,
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  })}
                                >
                                  {cell.booking.title || t("calendar.booked")}
                                </MuiLink>
                              ) : (
                                <Typography
                                  component="span"
                                  sx={{
                                    fontStyle: "italic",
                                    fontSize: "0.8rem",
                                    color: "text.secondary",
                                    display: "block",
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {cell.booking.title || t("calendar.booked")}
                                </Typography>
                              ))}
                          </TableCell>
                        );
                      })}
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>
        )}
      </CardContent>
    </Card>
  );
}
