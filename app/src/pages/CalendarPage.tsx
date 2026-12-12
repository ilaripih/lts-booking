import ChevronLeftIcon from "@mui/icons-material/ChevronLeft";
import ChevronRightIcon from "@mui/icons-material/ChevronRight";
import CloseIcon from "@mui/icons-material/Close";
import GridViewIcon from "@mui/icons-material/GridView";
import TodayIcon from "@mui/icons-material/Today";
import TuneIcon from "@mui/icons-material/Tune";
import ViewAgendaOutlinedIcon from "@mui/icons-material/ViewAgendaOutlined";
import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Chip,
  CircularProgress,
  Divider,
  FormControl,
  FormControlLabel,
  IconButton,
  LinearProgress,
  MenuItem,
  Popover,
  Select,
  Snackbar,
  Stack,
  Switch,
  ToggleButton,
  ToggleButtonGroup,
  Tooltip,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { alpha, useTheme } from "@mui/material/styles";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import { useQueryClient } from "@tanstack/react-query";
import type { Dayjs } from "dayjs";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router";
import { getErrorCode } from "../api/client";
import {
  prefetchCalendarDay,
  useCalendarBookingsQuery,
  useCalendarCourtClosuresQuery,
} from "../api/queries/calendar";
import { FULL_HEIGHT_PAGE_CARD_HEIGHT } from "../components/AppShell";
import { BookDialog } from "../components/calendar/BookDialog";
import { CalendarAvailabilityStrip } from "../components/calendar/CalendarAvailabilityStrip";
import {
  CalendarDesktopRail,
  type CategorySummary,
} from "../components/calendar/CalendarDesktopRail";
import { CalendarGridView } from "../components/calendar/CalendarGridView";
import { CalendarSlotFinderView } from "../components/calendar/CalendarSlotFinderView";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import type { Booking, Court, CourtClosure } from "../types/api";
import { buildCalendarUrl, parseValidDateParam } from "../utils/calendarNavigation";
import {
  ALL_GROUPS_VALUE,
  buildCalendarSchedule,
  getStoredCalendarGroup,
  getStoredCalendarView,
  resolveCalendarGroup,
  setStoredCalendarGroup,
  setStoredCalendarView,
  type CalendarViewMode,
} from "../utils/calendarSchedule";
import { getClosedCourtIdsForDate } from "../utils/courtClosures";
import { formatDateFi, formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";

const EMPTY_BOOKINGS: Booking[] = [];
const EMPTY_CLOSURES: CourtClosure[] = [];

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

interface BookTarget {
  court: Court;
  timeBegin: number;
}

export function CalendarPage() {
  const { user, courts, courtsLoading, isAdmin } = useApp();
  const { t } = useTranslation();
  const theme = useTheme();
  const queryClient = useQueryClient();
  const isDesktopSplit = useMediaQuery(theme.breakpoints.up("lg"));
  const isPhonePortrait = useMediaQuery("(max-width: 599.95px)");
  const isPhoneLandscape = useMediaQuery("(max-height: 500px) and (orientation: landscape)");

  const [searchParams, setSearchParams] = useSearchParams();
  const todayStr = getHelsinkiTodayStr();
  const dateStr = parseValidDateParam(searchParams.get("date")) ?? todayStr;
  const urlGroup = searchParams.get("group");

  const [storedGroup, setStoredGroupState] = useState<string | null>(() =>
    getStoredCalendarGroup(),
  );
  const [storedView, setStoredViewState] = useState<CalendarViewMode | null>(() =>
    getStoredCalendarView(),
  );
  const [showClosedCourts, setShowClosedCourts] = useState(false);
  const [minDuration, setMinDuration] = useState<number>(60);
  const [selectedHour, setSelectedHour] = useState<number | null>(null);
  const [optionsAnchorEl, setOptionsAnchorEl] = useState<HTMLElement | null>(null);
  const [bookTarget, setBookTarget] = useState<BookTarget | null>(null);
  const [bookingSuccessOpen, setBookingSuccessOpen] = useState(false);

  const viewMode: CalendarViewMode = storedView ?? (isPhonePortrait ? "slots" : "grid");

  const bookingsQuery = useCalendarBookingsQuery(dateStr);
  const closuresQuery = useCalendarCourtClosuresQuery(dateStr);

  const bookings = bookingsQuery.data ?? EMPTY_BOOKINGS;
  const closures = closuresQuery.data ?? EMPTY_CLOSURES;
  const scheduleLoading = bookingsQuery.isPending || closuresQuery.isPending;
  const isRefreshing =
    !courtsLoading && !scheduleLoading && (bookingsQuery.isFetching || closuresQuery.isFetching);
  const scheduleError = bookingsQuery.error ?? closuresQuery.error;
  const error = scheduleError ? getErrorCode(scheduleError) : "";

  const groups = useMemo(
    () =>
      Array.from(new Set(courts.map((c) => c.group).filter((g) => g.trim().length > 0))).toSorted(),
    [courts],
  );

  const effectiveGroup = resolveCalendarGroup({
    urlGroup,
    storedGroup,
    groups,
    totalCourts: courts.length,
  });

  const isAllGroups = effectiveGroup === ALL_GROUPS_VALUE;

  const closedCourtIds = useMemo(
    () => getClosedCourtIdsForDate(courts, closures, dateStr),
    [courts, closures, dateStr],
  );

  const groupCourts = useMemo(
    () => (isAllGroups ? courts : courts.filter((court) => court.group === effectiveGroup)),
    [courts, isAllGroups, effectiveGroup],
  );

  const filteredCourts = useMemo(() => {
    const visible = showClosedCourts
      ? groupCourts
      : groupCourts.filter((court) => !closedCourtIds.has(court._id));
    if (!isAllGroups) {
      return visible;
    }
    // Keep courts clustered by category when viewing "All categories" so group boundaries align.
    return visible.toSorted((a, b) => a.group.localeCompare(b.group));
  }, [groupCourts, showClosedCourts, closedCourtIds, isAllGroups]);

  const courtsById = useMemo(() => new Map(courts.map((court) => [court._id, court])), [courts]);

  const categories: CategorySummary[] = useMemo(() => {
    if (groups.length === 0) {
      return [];
    }
    const visibleTotal = courts.filter(
      (c) => showClosedCourts || !closedCourtIds.has(c._id),
    ).length;
    return [
      { value: ALL_GROUPS_VALUE, label: t("calendar.allGroups"), count: visibleTotal },
      ...groups.map((group) => ({
        value: group,
        label: group,
        count: courts.filter(
          (c) => c.group === group && (showClosedCourts || !closedCourtIds.has(c._id)),
        ).length,
      })),
    ];
  }, [groups, courts, showClosedCourts, closedCourtIds, t]);

  const schedule = useMemo(
    () =>
      buildCalendarSchedule({
        dateStr,
        courts: filteredCourts,
        bookings,
        closedCourtIds,
        minDuration,
        isAdmin,
        todayStr,
      }),
    [dateStr, filteredCourts, bookings, closedCourtIds, minDuration, isAdmin, todayStr],
  );

  const currentDayjs = parseDateStr(dateStr);
  const weekdayLabel = t(`statistics.weekdays.${toWeekdayKey(currentDayjs.day())}`);
  const formattedDate = formatDateFi(dateStr);
  const shortDate = `${currentDayjs.date()}.${currentDayjs.month() + 1}.`;

  const returnTo = buildCalendarUrl({
    date: dateStr,
    group: isAllGroups ? undefined : effectiveGroup,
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
    setSelectedHour(null);
    updateSearchParams((next) => {
      if (nextDate !== getHelsinkiTodayStr()) {
        next.set("date", nextDate);
      } else {
        next.delete("date");
      }
    });
  }

  function setGroupParam(nextGroup: string) {
    const resolved = nextGroup || ALL_GROUPS_VALUE;
    setStoredCalendarGroup(resolved);
    setStoredGroupState(resolved);
    setSelectedHour(null);
    updateSearchParams((next) => {
      if (resolved !== ALL_GROUPS_VALUE) {
        next.set("group", resolved);
      } else {
        next.delete("group");
      }
    });
  }

  function shiftDays(delta: number) {
    setSelectedHour(null);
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

  function prefetchAdjacentDay(delta: -1 | 1) {
    const targetDate = formatDateStr(parseDateStr(dateStr).add(delta, "day"));
    prefetchCalendarDay(queryClient, targetDate);
  }

  function handleDateChange(value: Dayjs | null) {
    if (value?.isValid()) {
      setDateParam(formatDateStr(value));
    }
  }

  function handleViewModeChange(_: unknown, next: CalendarViewMode | null) {
    if (next) {
      setStoredCalendarView(next);
      setStoredViewState(next);
    }
  }

  const urlBookCourtId = searchParams.get("bookCourt");
  const urlBookTimeRaw = searchParams.get("bookTime");
  const urlBookTime = urlBookTimeRaw !== null ? Number(urlBookTimeRaw) : Number.NaN;
  const urlBookCourt =
    user && urlBookCourtId && Number.isFinite(urlBookTime) && urlBookTime >= 0 && urlBookTime < 1440
      ? (courtsById.get(urlBookCourtId) ?? null)
      : null;

  const activeBookTarget: BookTarget | null =
    bookTarget ?? (urlBookCourt ? { court: urlBookCourt, timeBegin: urlBookTime } : null);

  function clearPendingBookParams() {
    if (latestParamsRef.current.has("bookCourt") || latestParamsRef.current.has("bookTime")) {
      updateSearchParams((next) => {
        next.delete("bookCourt");
        next.delete("bookTime");
      });
    }
  }

  function handleSelectSlot(court: Court, timeBegin: number) {
    setBookTarget({ court, timeBegin });
  }

  function handleCloseBookDialog() {
    setBookTarget(null);
    clearPendingBookParams();
  }

  function handleBooked() {
    setBookTarget(null);
    clearPendingBookParams();
    setBookingSuccessOpen(true);
  }

  const viewToggle = (
    <ToggleButtonGroup
      size="small"
      exclusive
      value={viewMode}
      onChange={handleViewModeChange}
      aria-label={t("calendar.viewMode")}
      sx={{
        flexShrink: 0,
        "& .MuiToggleButton-root": {
          textTransform: "none",
          fontWeight: 600,
          px: { xs: 0.9, sm: 1.25 },
          py: isPhoneLandscape ? 0.35 : 0.5,
          minHeight: isPhoneLandscape ? 32 : 36,
          fontSize: { xs: "0.74rem", sm: "0.78rem" },
          gap: 0.5,
          whiteSpace: "nowrap",
        },
      }}
    >
      <ToggleButton value="slots" aria-label={t("calendar.slotsView")}>
        <ViewAgendaOutlinedIcon
          sx={{ fontSize: "1rem", display: { xs: "none", sm: "inline-flex" } }}
          aria-hidden="true"
        />
        <span>{t("calendar.slotsView")}</span>
      </ToggleButton>
      <ToggleButton value="grid" aria-label={t("calendar.gridView")}>
        <GridViewIcon
          sx={{ fontSize: "1rem", display: { xs: "none", sm: "inline-flex" } }}
          aria-hidden="true"
        />
        <span>{t("calendar.gridView")}</span>
      </ToggleButton>
    </ToggleButtonGroup>
  );

  const legendStrip = (
    <Stack
      direction="row"
      spacing={1.5}
      useFlexGap
      sx={{ alignItems: "center", flexWrap: "wrap", color: "text.secondary" }}
    >
      <Stack direction="row" spacing={0.5} sx={{ alignItems: "center" }}>
        <Box
          component="span"
          sx={{
            width: 10,
            height: 10,
            borderRadius: 0.5,
            bgcolor: "secondary.main",
            display: "inline-block",
          }}
        />
        <Typography variant="caption" sx={{ fontWeight: 500 }}>
          {t("calendar.yours")}
        </Typography>
      </Stack>
      <Stack direction="row" spacing={0.5} sx={{ alignItems: "center" }}>
        <Box
          component="span"
          sx={{
            width: 10,
            height: 10,
            borderRadius: 0.5,
            bgcolor: "primary.main",
            display: "inline-block",
          }}
        />
        <Typography variant="caption" sx={{ fontWeight: 500 }}>
          {t("calendar.booked")}
        </Typography>
      </Stack>
      <Stack direction="row" spacing={0.5} sx={{ alignItems: "center" }}>
        <Box
          component="span"
          sx={{
            width: 10,
            height: 10,
            borderRadius: 0.5,
            bgcolor: "warning.main",
            display: "inline-block",
          }}
        />
        <Typography variant="caption" sx={{ fontWeight: 500 }}>
          {t("calendar.recurring")}
        </Typography>
      </Stack>
    </Stack>
  );

  const categoryPillsStrip =
    categories.length > 1 ? (
      <Box
        component="section"
        data-horizontal-scroll="true"
        aria-label={t("court.groups")}
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 0.75,
          overflowX: "auto",
          pb: 0.25,
          scrollbarWidth: "thin",
        }}
      >
        {categories.map((cat) => {
          const selected = effectiveGroup === cat.value;
          return (
            <Chip
              key={cat.value}
              label={`${cat.label} (${cat.count})`}
              size="small"
              clickable
              color={selected ? "primary" : "default"}
              variant={selected ? "filled" : "outlined"}
              aria-pressed={selected}
              onClick={() => setGroupParam(cat.value)}
              sx={{
                flexShrink: 0,
                fontWeight: 600,
                height: 30,
              }}
            />
          );
        })}
      </Box>
    ) : null;

  const scheduleAriaLabel = t("calendar.scheduleForDate", {
    date: `${weekdayLabel} ${formattedDate}`,
  });

  const mainScheduleContent =
    courtsLoading || scheduleLoading ? (
      <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
        <CircularProgress aria-label={t("common.loading")} />
      </Box>
    ) : groupCourts.length === 0 ? (
      <Box sx={{ p: 2 }}>
        <Alert severity="info">{t("court.noCourts")}</Alert>
      </Box>
    ) : filteredCourts.length === 0 ? (
      <Box sx={{ p: 2 }}>
        <Alert severity="info">{t("calendar.allCourtsClosed")}</Alert>
      </Box>
    ) : schedule.slots.length === 0 ? (
      <Box sx={{ p: 2 }}>
        <Alert severity="info">{t("errors.court_unavailable")}</Alert>
      </Box>
    ) : (
      <>
        <CalendarAvailabilityStrip
          hourlyAvailability={schedule.hourlyAvailability}
          selectedHour={selectedHour}
          minDuration={minDuration}
          compact={isPhoneLandscape}
          showDurationButton={!isDesktopSplit}
          onSelectHour={setSelectedHour}
          onChangeDuration={setMinDuration}
        />

        {viewMode === "slots" ? (
          <CalendarSlotFinderView
            schedule={schedule}
            selectedHour={selectedHour}
            minDuration={minDuration}
            isAllGroups={isAllGroups}
            returnTo={returnTo}
            onClearHourFilter={() => setSelectedHour(null)}
            onSelectSlot={handleSelectSlot}
          />
        ) : (
          <CalendarGridView
            courts={filteredCourts}
            groups={groups}
            isAllGroups={isAllGroups}
            schedule={schedule}
            closedCourtIds={closedCourtIds}
            selectedHour={selectedHour}
            minDuration={minDuration}
            compactLandscape={isPhoneLandscape}
            scheduleAriaLabel={scheduleAriaLabel}
            returnTo={returnTo}
            onSelectSlot={handleSelectSlot}
          />
        )}
      </>
    );

  const optionsPopoverOpen = Boolean(optionsAnchorEl);

  return (
    <>
      <Card
        sx={{
          display: "flex",
          flexDirection: "column",
          overflow: "hidden",
          height: isPhoneLandscape
            ? "calc(100dvh - 54px)"
            : isDesktopSplit
              ? FULL_HEIGHT_PAGE_CARD_HEIGHT.sm
              : {
                  xs: "calc(100dvh - 80px)",
                  sm: FULL_HEIGHT_PAGE_CARD_HEIGHT.sm,
                },
          minHeight: isPhoneLandscape ? 280 : 460,
        }}
      >
        {error && (
          <Alert severity="error" sx={{ borderRadius: 0 }}>
            {translateError(t, error)}
          </Alert>
        )}

        <Box sx={{ flex: 1, minHeight: 0, display: "flex", overflow: "hidden" }}>
          {/* Left Discovery & Filter Rail on Laptop / Desktop (lg+) */}
          {isDesktopSplit && (
            <CalendarDesktopRail
              dateStr={dateStr}
              todayStr={todayStr}
              categories={categories}
              effectiveGroup={effectiveGroup}
              minDuration={minDuration}
              showClosedCourts={showClosedCourts}
              bookings={bookings}
              courtsById={courtsById}
              returnTo={returnTo}
              onSelectDate={setDateParam}
              onSelectGroup={setGroupParam}
              onChangeDuration={setMinDuration}
              onToggleShowClosed={setShowClosedCourts}
            />
          )}

          {/* Main Calendar Pane */}
          <Box
            sx={{
              flex: 1,
              minWidth: 0,
              minHeight: 0,
              display: "flex",
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            {/* Adaptive Header Chrome */}
            {isDesktopSplit ? (
              /* Desktop / Laptop Compact Top Bar */
              <Box
                sx={{
                  px: 2.5,
                  py: 1.5,
                  borderBottom: "1px solid",
                  borderColor: "divider",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 2,
                  flexWrap: "wrap",
                  flexShrink: 0,
                }}
              >
                <Stack direction="row" spacing={1.25} sx={{ alignItems: "center", minWidth: 0 }}>
                  <Typography variant="h1" sx={{ fontSize: "1.3rem" }}>
                    {t("nav.calendar")}
                  </Typography>
                  {groups.length > 0 && (
                    <Chip
                      label={isAllGroups ? t("calendar.allGroups") : effectiveGroup}
                      size="small"
                      color="primary"
                      variant="outlined"
                      sx={{ fontWeight: 700 }}
                    />
                  )}
                </Stack>

                <Stack
                  direction="row"
                  spacing={1}
                  useFlexGap
                  sx={{ alignItems: "center", flexWrap: "wrap" }}
                >
                  <Tooltip title={t("calendar.previousDay")}>
                    <IconButton
                      size="small"
                      aria-label={t("calendar.previousDay")}
                      onClick={() => shiftDays(-1)}
                      onMouseEnter={() => prefetchAdjacentDay(-1)}
                      onFocus={() => prefetchAdjacentDay(-1)}
                      sx={{
                        width: 36,
                        height: 36,
                        border: "1px solid",
                        borderColor: "divider",
                        borderRadius: 1.5,
                      }}
                    >
                      <ChevronLeftIcon />
                    </IconButton>
                  </Tooltip>
                  <Typography
                    variant="subtitle1"
                    component="span"
                    sx={{ fontWeight: 700, px: 0.75, whiteSpace: "nowrap" }}
                  >
                    {weekdayLabel} {formattedDate}
                  </Typography>
                  <Tooltip title={t("calendar.nextDay")}>
                    <IconButton
                      size="small"
                      aria-label={t("calendar.nextDay")}
                      onClick={() => shiftDays(1)}
                      onMouseEnter={() => prefetchAdjacentDay(1)}
                      onFocus={() => prefetchAdjacentDay(1)}
                      sx={{
                        width: 36,
                        height: 36,
                        border: "1px solid",
                        borderColor: "divider",
                        borderRadius: 1.5,
                      }}
                    >
                      <ChevronRightIcon />
                    </IconButton>
                  </Tooltip>
                  <Button
                    type="button"
                    variant="outlined"
                    size="small"
                    startIcon={<TodayIcon aria-hidden="true" />}
                    onClick={() => setDateParam(getHelsinkiTodayStr())}
                    sx={{ minHeight: 36 }}
                  >
                    {t("common.today")}
                  </Button>
                </Stack>

                <Stack direction="row" spacing={2} sx={{ alignItems: "center", flexShrink: 0 }}>
                  {legendStrip}
                  {viewToggle}
                </Stack>
              </Box>
            ) : isPhoneLandscape ? (
              /* Smartphone Landscape: Ultra-Slim Single-Row Toolbar */
              <Box
                sx={{
                  px: 1.25,
                  py: 0.65,
                  borderBottom: "1px solid",
                  borderColor: "divider",
                  display: "flex",
                  alignItems: "center",
                  gap: 1,
                  flexShrink: 0,
                  minWidth: 0,
                }}
              >
                <Typography
                  variant="h1"
                  sx={{ fontSize: "0.98rem", fontWeight: 700, flexShrink: 0 }}
                >
                  {t("nav.calendar")}
                </Typography>

                {groups.length > 0 && (
                  <FormControl size="small" sx={{ minWidth: 120, maxWidth: 170 }}>
                    <Select
                      aria-label={t("court.group")}
                      value={effectiveGroup}
                      onChange={(e) => setGroupParam(e.target.value)}
                      sx={{
                        height: 32,
                        fontSize: "0.8rem",
                        fontWeight: 600,
                        "& .MuiSelect-select": { py: 0.5 },
                      }}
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

                <Stack direction="row" spacing={0.5} sx={{ alignItems: "center", flexShrink: 0 }}>
                  <IconButton
                    size="small"
                    aria-label={t("calendar.previousDay")}
                    onClick={() => shiftDays(-1)}
                    onMouseEnter={() => prefetchAdjacentDay(-1)}
                    onFocus={() => prefetchAdjacentDay(-1)}
                    sx={{
                      width: 32,
                      height: 32,
                      border: "1px solid",
                      borderColor: "divider",
                      borderRadius: 1,
                    }}
                  >
                    <ChevronLeftIcon fontSize="small" />
                  </IconButton>
                  <Typography
                    component="span"
                    sx={{ fontSize: "0.8rem", fontWeight: 700, px: 0.5, whiteSpace: "nowrap" }}
                  >
                    {weekdayLabel.slice(0, 2)} {shortDate}
                  </Typography>
                  <IconButton
                    size="small"
                    aria-label={t("calendar.nextDay")}
                    onClick={() => shiftDays(1)}
                    onMouseEnter={() => prefetchAdjacentDay(1)}
                    onFocus={() => prefetchAdjacentDay(1)}
                    sx={{
                      width: 32,
                      height: 32,
                      border: "1px solid",
                      borderColor: "divider",
                      borderRadius: 1,
                    }}
                  >
                    <ChevronRightIcon fontSize="small" />
                  </IconButton>
                </Stack>

                <Box sx={{ ml: "auto", display: "flex", alignItems: "center", gap: 0.75 }}>
                  {viewToggle}
                  <IconButton
                    size="small"
                    aria-label={t("common.options")}
                    aria-expanded={optionsPopoverOpen}
                    onClick={(e) => setOptionsAnchorEl(e.currentTarget)}
                    sx={{
                      width: 32,
                      height: 32,
                      border: "1px solid",
                      borderColor: "divider",
                      borderRadius: 1,
                    }}
                  >
                    <Badge
                      color="secondary"
                      variant="dot"
                      invisible={!showClosedCourts && dateStr === todayStr}
                    >
                      <TuneIcon fontSize="small" />
                    </Badge>
                  </IconButton>
                </Box>
              </Box>
            ) : isPhonePortrait ? (
              /* Smartphone Portrait: Clean Compact 2-Row + Category Pills Header */
              <Box
                sx={{
                  px: 1.25,
                  py: 1,
                  borderBottom: "1px solid",
                  borderColor: "divider",
                  display: "flex",
                  flexDirection: "column",
                  gap: 1,
                  flexShrink: 0,
                  minWidth: 0,
                }}
              >
                <Stack
                  direction="row"
                  spacing={1}
                  sx={{ alignItems: "center", justifyContent: "space-between", minWidth: 0 }}
                >
                  <Typography
                    variant="h1"
                    sx={{
                      fontSize: "1.15rem",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      minWidth: 0,
                    }}
                  >
                    {t("nav.calendar")}
                  </Typography>
                  <Stack
                    direction="row"
                    spacing={0.75}
                    sx={{ alignItems: "center", flexShrink: 0 }}
                  >
                    {viewToggle}
                    <IconButton
                      size="small"
                      aria-label={t("common.options")}
                      aria-expanded={optionsPopoverOpen}
                      onClick={(e) => setOptionsAnchorEl(e.currentTarget)}
                      sx={{
                        width: 36,
                        height: 36,
                        border: "1px solid",
                        borderColor: "divider",
                        borderRadius: 1.5,
                      }}
                    >
                      <Badge color="secondary" variant="dot" invisible={!showClosedCourts}>
                        <TuneIcon fontSize="small" />
                      </Badge>
                    </IconButton>
                  </Stack>
                </Stack>

                <Stack direction="row" spacing={0.75} sx={{ alignItems: "center", minWidth: 0 }}>
                  <Box
                    sx={(th) => ({
                      flex: 1,
                      minWidth: 0,
                      display: "flex",
                      alignItems: "center",
                      border: "1px solid",
                      borderColor: "divider",
                      borderRadius: 1.5,
                      bgcolor: th.palette.mode === "dark" ? "#20252c" : th.palette.grey[50],
                      height: 38,
                    })}
                  >
                    <IconButton
                      size="small"
                      aria-label={t("calendar.previousDay")}
                      onClick={() => shiftDays(-1)}
                      onMouseEnter={() => prefetchAdjacentDay(-1)}
                      onFocus={() => prefetchAdjacentDay(-1)}
                      sx={{ width: 38, height: 38, flexShrink: 0 }}
                    >
                      <ChevronLeftIcon />
                    </IconButton>
                    <Typography
                      component="span"
                      sx={{
                        flex: 1,
                        textAlign: "center",
                        fontSize: "0.84rem",
                        fontWeight: 700,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        minWidth: 0,
                      }}
                    >
                      {weekdayLabel.slice(0, 2)} {formattedDate}
                    </Typography>
                    <IconButton
                      size="small"
                      aria-label={t("calendar.nextDay")}
                      onClick={() => shiftDays(1)}
                      onMouseEnter={() => prefetchAdjacentDay(1)}
                      onFocus={() => prefetchAdjacentDay(1)}
                      sx={{ width: 38, height: 38, flexShrink: 0 }}
                    >
                      <ChevronRightIcon />
                    </IconButton>
                  </Box>
                  <Button
                    type="button"
                    variant="outlined"
                    size="small"
                    onClick={() => setDateParam(getHelsinkiTodayStr())}
                    sx={{ minHeight: 38, px: 1.25, flexShrink: 0 }}
                  >
                    {t("common.today")}
                  </Button>
                </Stack>

                {categoryPillsStrip}
              </Box>
            ) : (
              /* Tablet (sm–md): Spacious Adaptive Header */
              <Box
                sx={{
                  px: 2,
                  py: 1.5,
                  borderBottom: "1px solid",
                  borderColor: "divider",
                  display: "flex",
                  flexDirection: "column",
                  gap: 1.25,
                  flexShrink: 0,
                  minWidth: 0,
                }}
              >
                <Stack
                  direction="row"
                  spacing={1.5}
                  useFlexGap
                  sx={{
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                  }}
                >
                  <Typography variant="h1" sx={{ fontSize: "1.35rem" }}>
                    {t("nav.calendar")}
                  </Typography>

                  <Stack
                    direction="row"
                    spacing={1.25}
                    useFlexGap
                    sx={{ alignItems: "center", flexWrap: "wrap" }}
                  >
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
                      sx={{ m: 0 }}
                    />
                    {viewToggle}
                  </Stack>
                </Stack>

                <Stack
                  direction="row"
                  spacing={1}
                  useFlexGap
                  sx={{ alignItems: "center", flexWrap: "wrap" }}
                >
                  <Tooltip title={t("calendar.previousDay")}>
                    <IconButton
                      aria-label={t("calendar.previousDay")}
                      onClick={() => shiftDays(-1)}
                      onMouseEnter={() => prefetchAdjacentDay(-1)}
                      onFocus={() => prefetchAdjacentDay(-1)}
                      sx={{
                        width: 38,
                        height: 38,
                        border: "1px solid",
                        borderColor: "divider",
                        borderRadius: 1.5,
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
                        sx: { width: 170 },
                      },
                    }}
                  />
                  <Tooltip title={t("calendar.nextDay")}>
                    <IconButton
                      aria-label={t("calendar.nextDay")}
                      onClick={() => shiftDays(1)}
                      onMouseEnter={() => prefetchAdjacentDay(1)}
                      onFocus={() => prefetchAdjacentDay(1)}
                      sx={{
                        width: 38,
                        height: 38,
                        border: "1px solid",
                        borderColor: "divider",
                        borderRadius: 1.5,
                      }}
                    >
                      <ChevronRightIcon />
                    </IconButton>
                  </Tooltip>
                  <Button
                    type="button"
                    variant="outlined"
                    size="small"
                    startIcon={<TodayIcon aria-hidden="true" />}
                    onClick={() => setDateParam(getHelsinkiTodayStr())}
                    sx={{ minHeight: 38 }}
                  >
                    {t("common.today")}
                  </Button>
                  <Chip
                    label={weekdayLabel}
                    size="small"
                    variant="outlined"
                    sx={{ fontWeight: 600 }}
                  />
                  <Box sx={{ ml: "auto" }}>{legendStrip}</Box>
                </Stack>

                {categoryPillsStrip}
              </Box>
            )}

            {/* Availability Strip + Active View (Slot Finder or Court Grid) */}
            <Box
              sx={{
                position: "relative",
                flex: 1,
                minHeight: 0,
                display: "flex",
                flexDirection: "column",
                overflow: "hidden",
              }}
            >
              {isRefreshing && (
                <LinearProgress
                  aria-hidden="true"
                  data-testid="calendar-refresh-indicator"
                  sx={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    right: 0,
                    height: 2,
                    zIndex: 2,
                  }}
                />
              )}
              {mainScheduleContent}
            </Box>
          </Box>
        </Box>
      </Card>

      {/* Mobile Options Popover (DatePicker, Show Closed, Today, Legend) */}
      <Popover
        open={optionsPopoverOpen}
        anchorEl={optionsAnchorEl}
        onClose={() => setOptionsAnchorEl(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "right" }}
        slotProps={{
          paper: {
            sx: {
              width: 280,
              maxWidth: "calc(100vw - 24px)",
              p: 2,
              borderRadius: 2,
            },
          },
        }}
      >
        <Stack spacing={2}>
          <Stack direction="row" sx={{ alignItems: "center", justifyContent: "space-between" }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
              {t("common.options")}
            </Typography>
            <IconButton
              size="small"
              aria-label={t("common.close")}
              onClick={() => setOptionsAnchorEl(null)}
            >
              <CloseIcon fontSize="small" />
            </IconButton>
          </Stack>

          <DatePicker
            label={t("common.date")}
            value={currentDayjs}
            onChange={(val) => {
              handleDateChange(val);
              setOptionsAnchorEl(null);
            }}
            format="DD.MM.YYYY"
            slotProps={{
              textField: { size: "small", fullWidth: true },
            }}
          />

          <Button
            type="button"
            variant="outlined"
            size="small"
            fullWidth
            startIcon={<TodayIcon aria-hidden="true" />}
            onClick={() => {
              setDateParam(getHelsinkiTodayStr());
              setOptionsAnchorEl(null);
            }}
          >
            {t("common.today")}
          </Button>

          <Divider />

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
            sx={{ mx: 0, justifyContent: "space-between", flexDirection: "row-reverse" }}
          />

          <Divider />

          <Box
            sx={(th) => ({
              p: 1,
              borderRadius: 1.5,
              bgcolor: alpha(th.palette.text.primary, th.palette.mode === "dark" ? 0.05 : 0.03),
            })}
          >
            {legendStrip}
          </Box>
        </Stack>
      </Popover>

      {/* Unified Book Dialog */}
      <BookDialog
        key={
          activeBookTarget
            ? `${activeBookTarget.court._id}-${dateStr}-${activeBookTarget.timeBegin}`
            : "closed"
        }
        open={activeBookTarget !== null}
        court={activeBookTarget?.court ?? null}
        dateStr={dateStr}
        timeBegin={activeBookTarget?.timeBegin ?? 0}
        preferredDuration={minDuration}
        bookings={bookings}
        isCourtClosed={activeBookTarget !== null && closedCourtIds.has(activeBookTarget.court._id)}
        returnTo={returnTo}
        onClose={handleCloseBookDialog}
        onBooked={handleBooked}
      />

      {/* Booking Success Confirmation Toast */}
      <Snackbar
        open={bookingSuccessOpen}
        autoHideDuration={4000}
        onClose={() => setBookingSuccessOpen(false)}
        anchorOrigin={{ vertical: "bottom", horizontal: "center" }}
      >
        <Alert severity="success" variant="filled" onClose={() => setBookingSuccessOpen(false)}>
          {t("booking.bookingSuccess")}
        </Alert>
      </Snackbar>
    </>
  );
}
