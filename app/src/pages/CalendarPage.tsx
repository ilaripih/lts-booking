import ChevronLeftIcon from "@mui/icons-material/ChevronLeft";
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
import TodayIcon from "@mui/icons-material/Today";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  FormControl,
  FormControlLabel,
  IconButton,
  InputLabel,
  Link as MuiLink,
  MenuItem,
  Select,
  Stack,
  Switch,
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
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, useSearchParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import type { Booking, Court, CourtClosure } from "../types/api";
import { buildCalendarUrl, parseValidDateParam } from "../utils/calendarNavigation";
import { getClosedCourtIdsForDate } from "../utils/courtClosures";
import {
  formatDateFi,
  formatDateStr,
  getDayScheduleKey,
  getHelsinkiMinutes,
  getHelsinkiTodayStr,
  intToTime,
  parseDateStr,
} from "../utils/dateTime";

const ALL_GROUPS_VALUE = "__all__";
const REFRESH_INTERVAL_MS = 20_000;
const TIME_COL_WIDTH = 74;
const MIN_COURT_COL_WIDTH = 132;

const VISUALLY_HIDDEN_SX = {
  border: 0,
  clip: "rect(0 0 0 0)",
  height: "1px",
  margin: "-1px",
  overflow: "hidden",
  padding: 0,
  position: "absolute",
  whiteSpace: "nowrap",
  width: "1px",
} as const;

type WeekdayKey = "0" | "1" | "2" | "3" | "4" | "5" | "6";

function toWeekdayKey(day: number): WeekdayKey {
  switch (day) {
    case 1:
      return "1";
    case 2:
      return "2";
    case 3:
      return "3";
    case 4:
      return "4";
    case 5:
      return "5";
    case 6:
      return "6";
    default:
      return "0";
  }
}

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

function buildGrid(
  dateStr: string,
  courts: Court[],
  bookings: Booking[],
  closedCourtIds: Set<string>,
): GridRow[] {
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

      if (closedCourtIds.has(court._id)) {
        return { kind: "unavailable" };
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
  const [showClosedCourts, setShowClosedCourts] = useState(false);
  const [bookings, setBookings] = useState<Booking[]>([]);
  const [closures, setClosures] = useState<CourtClosure[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function fetchSchedule(initial: boolean) {
      if (initial) {
        setLoading(true);
      }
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

    void fetchSchedule(true);

    const intervalId = window.setInterval(() => {
      void fetchSchedule(false);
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

  const groupCourts =
    effectiveGroup === ALL_GROUPS_VALUE
      ? courts
      : courts.filter((court) => court.group === effectiveGroup);

  const closedCourtIds = getClosedCourtIdsForDate(courts, closures, dateStr);
  const filteredCourts = showClosedCourts
    ? groupCourts
    : groupCourts.filter((court) => !closedCourtIds.has(court._id));

  const grid = buildGrid(dateStr, filteredCourts, bookings, closedCourtIds);
  const currentDayjs = parseDateStr(dateStr);
  const weekdayLabel = t(`statistics.weekdays.${toWeekdayKey(currentDayjs.day())}`);
  const formattedDate = formatDateFi(dateStr);
  const tableMinWidth = TIME_COL_WIDTH + filteredCourts.length * MIN_COURT_COL_WIDTH;

  const returnTo = buildCalendarUrl({
    date: dateStr,
    group: effectiveGroup === ALL_GROUPS_VALUE ? undefined : effectiveGroup,
    todayStr,
  });

  const latestParamsRef = useRef<URLSearchParams>(new URLSearchParams(searchParams));

  useEffect(() => {
    latestParamsRef.current = new URLSearchParams(searchParams);
  }, [searchParams]);

  function updateSearchParams(mutate: (params: URLSearchParams) => void) {
    const next = new URLSearchParams(latestParamsRef.current);
    mutate(next);
    latestParamsRef.current = next;
    setSearchParams(next, { replace: true });
  }

  function setDateParam(nextDate: string) {
    updateSearchParams((next) => {
      if (nextDate !== getHelsinkiTodayStr()) {
        next.set("date", nextDate);
      } else {
        next.delete("date");
      }
    });
  }

  function setGroupParam(nextGroup: string) {
    updateSearchParams((next) => {
      if (nextGroup && nextGroup !== ALL_GROUPS_VALUE) {
        next.set("group", nextGroup);
      } else {
        next.delete("group");
      }
    });
  }

  function shiftDays(delta: number) {
    updateSearchParams((next) => {
      const today = getHelsinkiTodayStr();
      const baseDate = parseValidDateParam(next.get("date")) ?? today;
      const nextDate = formatDateStr(parseDateStr(baseDate).add(delta, "day"));
      if (nextDate !== today) {
        next.set("date", nextDate);
      } else {
        next.delete("date");
      }
    });
  }

  function handleDateChange(value: Dayjs | null) {
    if (value?.isValid()) {
      setDateParam(formatDateStr(value));
    }
  }

  return (
    <Card>
      <CardContent sx={{ p: { xs: 1.5, sm: 2.5, md: 3 } }}>
        <Typography variant="h1" sx={{ mb: { xs: 1.5, sm: 2 } }}>
          {t("nav.calendar")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {translateError(t, error)}
          </Alert>
        )}

        <Stack
          direction={{ xs: "column", md: "row" }}
          spacing={{ xs: 1.25, sm: 1.5 }}
          useFlexGap
          sx={{
            mb: { xs: 1.5, sm: 2.5 },
            alignItems: { xs: "stretch", md: "center" },
            flexWrap: "wrap",
            minWidth: 0,
          }}
        >
          {groups.length > 0 && (
            <FormControl
              size="small"
              sx={{ width: { xs: "100%", md: "auto" }, minWidth: { xs: 0, md: 200 } }}
            >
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

          <Stack
            direction={{ xs: "column", sm: "row" }}
            spacing={1.25}
            useFlexGap
            sx={{ alignItems: { xs: "stretch", sm: "center" }, flexWrap: "wrap", minWidth: 0 }}
          >
            <Stack
              direction="row"
              spacing={0.75}
              sx={{ alignItems: "center", width: { xs: "100%", sm: "auto" }, minWidth: 0 }}
            >
              <Tooltip title={t("calendar.previousDay")}>
                <IconButton
                  aria-label={t("calendar.previousDay")}
                  onClick={() => shiftDays(-1)}
                  sx={{
                    width: 40,
                    height: 40,
                    border: "1px solid",
                    borderColor: "divider",
                    borderRadius: 1.5,
                    flexShrink: 0,
                  }}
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
                    fullWidth: true,
                    sx: {
                      flex: { xs: "1 1 0%", sm: "0 0 auto" },
                      minWidth: 0,
                      width: { sm: 175 },
                      "& .MuiPickersInputBase-root": { minWidth: 0 },
                      "& .MuiPickersInputBase-sectionsContainer": { width: "auto", minWidth: 0 },
                    },
                  },
                }}
              />
              <Tooltip title={t("calendar.nextDay")}>
                <IconButton
                  aria-label={t("calendar.nextDay")}
                  onClick={() => shiftDays(1)}
                  sx={{
                    width: 40,
                    height: 40,
                    border: "1px solid",
                    borderColor: "divider",
                    borderRadius: 1.5,
                    flexShrink: 0,
                  }}
                >
                  <ChevronRightIcon />
                </IconButton>
              </Tooltip>
            </Stack>

            <Stack
              direction="row"
              spacing={1.25}
              useFlexGap
              sx={{
                alignItems: "center",
                justifyContent: { xs: "space-between", sm: "flex-start" },
                minWidth: 0,
              }}
            >
              <Button
                variant="outlined"
                size="small"
                startIcon={<TodayIcon aria-hidden="true" />}
                onClick={() => setDateParam(getHelsinkiTodayStr())}
                sx={{ minHeight: 40 }}
              >
                {t("common.today")}
              </Button>
              <Chip label={weekdayLabel} size="small" variant="outlined" sx={{ fontWeight: 600 }} />
            </Stack>
          </Stack>

          <FormControlLabel
            control={
              <Switch
                size="small"
                checked={showClosedCourts}
                onChange={(e) => setShowClosedCourts(e.target.checked)}
                sx={{ "& .MuiSwitch-input": { left: 0, width: "100%" } }}
              />
            }
            label={t("calendar.showClosedCourts")}
            sx={{ ml: { xs: 0, md: "auto" }, mr: 0 }}
          />
        </Stack>

        {courtsLoading || loading ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : groupCourts.length === 0 ? (
          <Alert severity="info">{t("court.noCourts")}</Alert>
        ) : filteredCourts.length === 0 ? (
          <Alert severity="info">{t("calendar.allCourtsClosed")}</Alert>
        ) : grid.length === 0 ? (
          <Alert severity="info">{t("errors.court_unavailable")}</Alert>
        ) : (
          <TableContainer
            sx={{
              border: "1px solid",
              borderColor: "divider",
              borderRadius: 1.5,
              overflow: "auto",
              maxHeight: { xs: "calc(100dvh - 104px)", md: "calc(100dvh - 220px)" },
              minHeight: 340,
            }}
          >
            <Table
              stickyHeader
              size="small"
              aria-label={t("calendar.scheduleForDate", {
                date: `${weekdayLabel} ${formattedDate}`,
              })}
              sx={{ minWidth: tableMinWidth, width: "100%", tableLayout: "fixed" }}
            >
              <TableHead>
                <TableRow>
                  <TableCell
                    component="th"
                    scope="col"
                    sx={(theme) => ({
                      width: TIME_COL_WIDTH,
                      fontWeight: 700,
                      textAlign: "center",
                      position: "sticky",
                      left: 0,
                      top: 0,
                      zIndex: 4,
                      bgcolor: theme.palette.mode === "dark" ? "#242a32" : theme.palette.grey[100],
                      borderRight: "1px solid",
                      borderColor: "divider",
                      py: 1.25,
                      px: 1,
                    })}
                  >
                    {t("common.time")}
                  </TableCell>
                  {filteredCourts.map((court) => {
                    const isClosed = closedCourtIds.has(court._id);
                    return (
                      <TableCell
                        key={court._id}
                        component="th"
                        scope="col"
                        sx={(theme) => ({
                          minWidth: MIN_COURT_COL_WIDTH,
                          fontWeight: 700,
                          textAlign: "center",
                          bgcolor:
                            theme.palette.mode === "dark" ? "#242a32" : theme.palette.grey[100],
                          borderRight: "1px solid",
                          borderColor: "divider",
                          "&:last-of-type": { borderRight: "none" },
                          py: 1.25,
                          px: 1,
                          lineHeight: 1.25,
                          overflowWrap: "break-word",
                        })}
                      >
                        <Stack
                          direction="row"
                          spacing={0.5}
                          useFlexGap
                          sx={{
                            justifyContent: "center",
                            alignItems: "center",
                            flexWrap: "wrap",
                          }}
                        >
                          <span>{court.name}</span>
                          {isClosed && (
                            <Chip
                              label={t("calendar.closed")}
                              size="small"
                              color="warning"
                              sx={{ height: 20, fontSize: "0.7rem" }}
                            />
                          )}
                        </Stack>
                      </TableCell>
                    );
                  })}
                </TableRow>
              </TableHead>
              <TableBody>
                {grid.map((row) => {
                  const isFullHour = row.time % 60 === 0;
                  const isHalfHour = !isFullHour;
                  const timeLabel = intToTime(row.time);
                  return (
                    <TableRow key={row.time}>
                      <TableCell
                        component="th"
                        scope="row"
                        sx={(theme) => ({
                          py: 0.4,
                          px: 1,
                          textAlign: "center",
                          fontWeight: 600,
                          fontSize: "0.82rem",
                          color: "text.primary",
                          position: "sticky",
                          left: 0,
                          zIndex: 2,
                          bgcolor:
                            theme.palette.mode === "dark" ? "#20252c" : theme.palette.grey[50],
                          borderRight: "1px solid",
                          borderRightColor: "divider",
                          borderBottom: isHalfHour ? "1px solid" : "1px dashed",
                          borderBottomColor: isHalfHour
                            ? theme.palette.mode === "dark"
                              ? alpha(theme.palette.common.white, 0.24)
                              : theme.palette.grey[400]
                            : theme.palette.divider,
                        })}
                      >
                        {isFullHour ? (
                          timeLabel
                        ) : (
                          <Box component="span" sx={VISUALLY_HIDDEN_SX}>
                            {timeLabel}
                          </Box>
                        )}
                      </TableCell>
                      {row.cells.map((cell, idx) => {
                        const court = filteredCourts[idx];
                        const bookingText =
                          cell.kind === "booked" ? cell.booking.title || t("calendar.booked") : "";

                        return (
                          <TableCell
                            key={court._id}
                            sx={(theme) => {
                              let bgcolor = theme.palette.background.paper;
                              if (cell.kind === "unavailable") {
                                bgcolor =
                                  theme.palette.mode === "dark"
                                    ? alpha(theme.palette.common.white, 0.06)
                                    : theme.palette.grey[200];
                              } else if (cell.kind === "booked") {
                                bgcolor = alpha(
                                  theme.palette.primary.main,
                                  theme.palette.mode === "dark" ? 0.24 : 0.1,
                                );
                              }

                              return {
                                p: 0,
                                height: { xs: 38, md: 30 },
                                textAlign: "center",
                                fontSize: "0.85rem",
                                bgcolor,
                                borderRight: "1px solid",
                                borderRightColor: "divider",
                                borderBottom: isHalfHour ? "1px solid" : "1px dashed",
                                borderBottomColor: isHalfHour
                                  ? theme.palette.mode === "dark"
                                    ? alpha(theme.palette.common.white, 0.24)
                                    : theme.palette.grey[400]
                                  : theme.palette.divider,
                                "&:last-of-type": { borderRight: "none" },
                                ...(cell.kind === "bookable"
                                  ? {
                                      transition: "background-color 120ms ease",
                                      "&:hover": {
                                        bgcolor: alpha(
                                          theme.palette.secondary.main,
                                          theme.palette.mode === "dark" ? 0.22 : 0.09,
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
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "center",
                                  width: "100%",
                                  minWidth: 0,
                                  minHeight: { xs: 38, md: 30 },
                                  px: 0.75,
                                  color:
                                    theme.palette.mode === "dark"
                                      ? theme.palette.primary.light
                                      : theme.palette.primary.dark,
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
                                  title={bookingText}
                                  sx={(theme) => ({
                                    display: "flex",
                                    alignItems: "center",
                                    justifyContent: "center",
                                    width: "100%",
                                    minWidth: 0,
                                    minHeight: { xs: 38, md: 30 },
                                    px: 0.75,
                                    fontWeight: 600,
                                    color:
                                      theme.palette.mode === "dark"
                                        ? theme.palette.primary.light
                                        : theme.palette.primary.dark,
                                  })}
                                >
                                  <Box
                                    component="span"
                                    sx={{
                                      minWidth: 0,
                                      maxWidth: "100%",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {bookingText}
                                  </Box>
                                </MuiLink>
                              ) : (
                                <Typography
                                  component="span"
                                  title={bookingText}
                                  sx={{
                                    fontStyle: "italic",
                                    fontSize: "0.8rem",
                                    color: "text.secondary",
                                    display: "flex",
                                    alignItems: "center",
                                    justifyContent: "center",
                                    width: "100%",
                                    minWidth: 0,
                                    minHeight: { xs: 38, md: 30 },
                                    px: 0.75,
                                  }}
                                >
                                  <Box
                                    component="span"
                                    sx={{
                                      minWidth: 0,
                                      maxWidth: "100%",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {bookingText}
                                  </Box>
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
