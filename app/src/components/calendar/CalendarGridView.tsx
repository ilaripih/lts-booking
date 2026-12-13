import AddIcon from "@mui/icons-material/Add";
import LinkIcon from "@mui/icons-material/Link";
import RepeatIcon from "@mui/icons-material/Repeat";
import {
  Box,
  ButtonBase,
  Chip,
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
import { alpha, type Theme } from "@mui/material/styles";
import { useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useApp } from "../../context/AppContext";
import type { Booking, Court } from "../../types/api";
import type { CalendarSchedule } from "../../utils/calendarSchedule";
import { getHelsinkiMinutes, intToTime, isRecurringBooking } from "../../utils/dateTime";
import { RouterMuiLink } from "../RouterLinks";

const TIME_COL_WIDTH_MOBILE = 52;
const TIME_COL_WIDTH_DESKTOP = 62;
const MIN_COURT_COL_WIDTH = 114;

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

type MergedGridCell =
  | { kind: "skip" }
  | { kind: "booked"; booking: Booking; rowSpan: number; start: number; end: number }
  | { kind: "bookable"; courtId: string }
  | { kind: "bookable_passive" }
  | { kind: "unavailable"; reason: "closed_hours" | "court_closed" | "linked_busy" | "past" };

function buildMergedMatrix(courts: Court[], schedule: CalendarSchedule): MergedGridCell[][] {
  const numRows = schedule.slots.length;
  const matrix: MergedGridCell[][] = Array.from({ length: numRows }, () =>
    Array.from({ length: courts.length }, () => ({
      kind: "unavailable" as const,
      reason: "closed_hours" as const,
    })),
  );

  for (let colIdx = 0; colIdx < courts.length; colIdx += 1) {
    const court = courts[colIdx];
    const slotMap = schedule.slotStatesByCourt.get(court._id);

    let rowIdx = 0;
    while (rowIdx < numRows) {
      const slot = schedule.slots[rowIdx];
      const cellState = slotMap?.get(slot) ?? { kind: "closed_hours" };

      if (cellState.kind === "booked") {
        const booking = cellState.booking;
        let span = 1;
        while (rowIdx + span < numRows) {
          const nextSlot = schedule.slots[rowIdx + span];
          const nextState = slotMap?.get(nextSlot);
          if (nextState?.kind === "booked" && nextState.booking._id === booking._id) {
            span += 1;
          } else {
            break;
          }
        }
        const start = getHelsinkiMinutes(booking.begin);
        const rawEnd = getHelsinkiMinutes(booking.end);
        const end = rawEnd === 0 && start > 0 ? 1440 : rawEnd;

        matrix[rowIdx][colIdx] = {
          kind: "booked",
          booking,
          rowSpan: span,
          start,
          end,
        };
        for (let k = 1; k < span; k += 1) {
          matrix[rowIdx + k][colIdx] = { kind: "skip" };
        }
        rowIdx += span;
        continue;
      }

      if (cellState.kind === "bookable") {
        matrix[rowIdx][colIdx] = { kind: "bookable", courtId: cellState.courtId };
      } else if (cellState.kind === "bookable_passive") {
        matrix[rowIdx][colIdx] = { kind: "bookable_passive" };
      } else {
        matrix[rowIdx][colIdx] = { kind: "unavailable", reason: cellState.kind };
      }
      rowIdx += 1;
    }
  }

  return matrix;
}

export interface CalendarGridViewProps {
  courts: Court[];
  groups: string[];
  isAllGroups: boolean;
  schedule: CalendarSchedule;
  closedCourtIds: Set<string>;
  selectedHour: number | null;
  minDuration: number;
  compactLandscape?: boolean;
  scheduleAriaLabel: string;
  returnTo: string;
  onSelectSlot: (court: Court, timeBegin: number) => void;
}

export function CalendarGridView({
  courts,
  groups,
  isAllGroups,
  schedule,
  closedCourtIds,
  selectedHour,
  minDuration,
  compactLandscape = false,
  scheduleAriaLabel,
  returnTo,
  onSelectSlot,
}: CalendarGridViewProps) {
  const { user } = useApp();
  const { t } = useTranslation();
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const courtHeaderRefs = useRef<Map<string, HTMLTableCellElement>>(new Map());
  const autoScrolledKeyRef = useRef<string | null>(null);

  const rowHeight = compactLandscape ? 28 : 34;
  const mergedMatrix = buildMergedMatrix(courts, schedule);

  const nowRowIndex =
    schedule.isToday &&
    schedule.nowMinutes >= schedule.minOpen &&
    schedule.nowMinutes < schedule.maxClose
      ? Math.floor((schedule.nowMinutes - schedule.minOpen) / 30)
      : -1;

  // Scroll vertically to selected hour when user clicks an hour in the availability heatmap strip.
  useEffect(() => {
    const container = scrollContainerRef.current;
    if (!container || selectedHour === null || typeof container.scrollTo !== "function") {
      return;
    }
    const targetSlots = Math.max(0, (selectedHour - schedule.minOpen) / 30 - 1);
    container.scrollTo({ top: targetSlots * rowHeight, behavior: "smooth" });
  }, [selectedHour, schedule.minOpen, rowHeight]);

  // Gently scroll near current time once when viewing Today.
  useEffect(() => {
    const container = scrollContainerRef.current;
    if (!container || !schedule.isToday || selectedHour !== null) {
      return;
    }
    const key = `${schedule.minOpen}-${schedule.maxClose}`;
    if (autoScrolledKeyRef.current === key) {
      return;
    }
    autoScrolledKeyRef.current = key;
    if (schedule.nowMinutes > schedule.minOpen + 90) {
      const targetSlots = Math.max(0, (schedule.nowMinutes - 60 - schedule.minOpen) / 30);
      container.scrollTop = targetSlots * rowHeight;
    }
  }, [
    schedule.isToday,
    schedule.minOpen,
    schedule.maxClose,
    schedule.nowMinutes,
    rowHeight,
    selectedHour,
  ]);

  function scrollToCourt(courtId: string) {
    const container = scrollContainerRef.current;
    const headerEl = courtHeaderRefs.current.get(courtId);
    if (!container || !headerEl) {
      return;
    }
    const targetLeft = Math.max(0, headerEl.offsetLeft - TIME_COL_WIDTH_DESKTOP);
    if (typeof container.scrollTo === "function") {
      container.scrollTo({ left: targetLeft, behavior: "smooth" });
    } else {
      container.scrollLeft = targetLeft;
    }
  }

  const showCategoryJump = isAllGroups && groups.length > 1 && courts.length > 6;
  const showCourtJump = !isAllGroups && courts.length > 5;

  return (
    <Box
      sx={{
        flex: 1,
        minHeight: 0,
        display: "flex",
        flexDirection: "column",
        overflow: "hidden",
      }}
    >
      {(showCategoryJump || showCourtJump) && (
        <Box
          data-horizontal-scroll="true"
          sx={(theme) => ({
            display: "flex",
            alignItems: "center",
            gap: 0.75,
            px: { xs: 1, sm: 1.5 },
            py: 0.65,
            overflowX: "auto",
            flexShrink: 0,
            bgcolor: theme.palette.mode === "dark" ? "#1e232a" : theme.palette.grey[50],
            borderBottom: "1px solid",
            borderColor: "divider",
            scrollbarWidth: "thin",
          })}
        >
          <Typography
            variant="caption"
            sx={{ fontWeight: 700, color: "text.secondary", flexShrink: 0 }}
          >
            {showCategoryJump ? t("calendar.jumpToCategory") : t("calendar.jumpToCourt")}:
          </Typography>

          {showCategoryJump
            ? groups.map((group) => {
                const firstCourt = courts.find((c) => c.group === group);
                if (!firstCourt) {
                  return null;
                }
                const count = courts.filter((c) => c.group === group).length;
                return (
                  <Chip
                    key={group}
                    size="small"
                    variant="outlined"
                    label={`${group} (${count})`}
                    onClick={() => scrollToCourt(firstCourt._id)}
                    sx={{
                      flexShrink: 0,
                      height: 26,
                      fontSize: "0.75rem",
                      fontWeight: 600,
                      bgcolor: "background.paper",
                    }}
                  />
                );
              })
            : courts.map((court) => {
                const isClosed = closedCourtIds.has(court._id);
                const freeCount = schedule.freeSlotCountByCourt.get(court._id) ?? 0;
                return (
                  <Chip
                    key={court._id}
                    size="small"
                    variant="outlined"
                    label={court.name}
                    icon={
                      <Box
                        component="span"
                        sx={(theme) => ({
                          width: 7,
                          height: 7,
                          borderRadius: "50%",
                          ml: 0.75,
                          bgcolor: isClosed
                            ? theme.palette.warning.main
                            : freeCount > 0
                              ? theme.palette.secondary.main
                              : theme.palette.text.disabled,
                        })}
                      />
                    }
                    onClick={() => scrollToCourt(court._id)}
                    sx={{
                      flexShrink: 0,
                      height: 26,
                      fontSize: "0.75rem",
                      fontWeight: 600,
                      bgcolor: "background.paper",
                    }}
                  />
                );
              })}
        </Box>
      )}

      <TableContainer
        ref={scrollContainerRef}
        data-calendar-grid-scroll="true"
        sx={{
          flex: 1,
          minHeight: 0,
          overflow: "auto",
          bgcolor: "background.paper",
        }}
      >
        <Table
          stickyHeader
          size="small"
          aria-label={scheduleAriaLabel}
          sx={{
            minWidth: {
              xs: TIME_COL_WIDTH_MOBILE + courts.length * MIN_COURT_COL_WIDTH,
              sm: TIME_COL_WIDTH_DESKTOP + courts.length * MIN_COURT_COL_WIDTH,
            },
            width: "100%",
            tableLayout: "fixed",
            borderCollapse: "separate",
            borderSpacing: 0,
          }}
        >
          <TableHead>
            <TableRow>
              <TableCell
                component="th"
                scope="col"
                sx={(theme) => ({
                  width: { xs: TIME_COL_WIDTH_MOBILE, sm: TIME_COL_WIDTH_DESKTOP },
                  fontWeight: 700,
                  fontSize: "0.78rem",
                  textAlign: "center",
                  color: "text.secondary",
                  position: "sticky",
                  left: 0,
                  top: 0,
                  zIndex: 5,
                  bgcolor: theme.palette.mode === "dark" ? "#242a32" : theme.palette.grey[100],
                  borderRight: "1px solid",
                  borderBottom: "1px solid",
                  borderColor: "divider",
                  py: 1,
                  px: 0.5,
                })}
              >
                {t("common.time")}
              </TableCell>

              {courts.map((court, idx) => {
                const isClosed = closedCourtIds.has(court._id);
                const freeCount = schedule.freeSlotCountByCourt.get(court._id) ?? 0;
                const prevCourt = idx > 0 ? courts[idx - 1] : null;
                const isGroupBoundary =
                  isAllGroups && idx > 0 && prevCourt && prevCourt.group !== court.group;

                return (
                  <TableCell
                    key={court._id}
                    component="th"
                    scope="col"
                    aria-label={isClosed ? `${court.name} (${t("calendar.closed")})` : court.name}
                    ref={(el: HTMLTableCellElement | null) => {
                      if (el) {
                        courtHeaderRefs.current.set(court._id, el);
                      } else {
                        courtHeaderRefs.current.delete(court._id);
                      }
                    }}
                    sx={(theme) => ({
                      minWidth: MIN_COURT_COL_WIDTH,
                      textAlign: "center",
                      verticalAlign: "middle",
                      bgcolor: theme.palette.mode === "dark" ? "#242a32" : theme.palette.grey[100],
                      borderRight: idx < courts.length - 1 ? "1px solid" : "none",
                      borderBottom: "1px solid",
                      borderLeft: isGroupBoundary ? "2px solid" : "none",
                      borderColor: "divider",
                      borderLeftColor: isGroupBoundary ? "primary.main" : undefined,
                      py: compactLandscape ? 0.6 : 0.9,
                      px: 0.75,
                    })}
                  >
                    <Stack spacing={0.2} sx={{ alignItems: "center", justifyContent: "center" }}>
                      {isAllGroups && court.group && (
                        <Typography
                          component="span"
                          sx={(theme) => ({
                            fontSize: "0.66rem",
                            fontWeight: 700,
                            textTransform: "uppercase",
                            letterSpacing: "0.03em",
                            lineHeight: 1.1,
                            maxWidth: "100%",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            color:
                              theme.palette.mode === "dark"
                                ? theme.palette.primary.light
                                : theme.palette.primary.dark,
                          })}
                        >
                          {court.group}
                        </Typography>
                      )}

                      <Stack
                        direction="row"
                        spacing={0.5}
                        useFlexGap
                        sx={{
                          alignItems: "center",
                          justifyContent: "center",
                          maxWidth: "100%",
                          flexWrap: "wrap",
                        }}
                      >
                        <Typography
                          component="span"
                          sx={{
                            fontSize: "0.82rem",
                            fontWeight: 700,
                            lineHeight: 1.2,
                            overflowWrap: "break-word",
                          }}
                        >
                          {court.name}
                        </Typography>
                        {isClosed && (
                          <Chip
                            label={t("calendar.closed")}
                            size="small"
                            color="warning"
                            sx={{ height: 19, fontSize: "0.68rem", fontWeight: 700 }}
                          />
                        )}
                      </Stack>

                      <Stack
                        direction="row"
                        spacing={0.5}
                        sx={{ alignItems: "center", justifyContent: "center" }}
                      >
                        {!isClosed && (
                          <Typography
                            component="span"
                            sx={(theme) => ({
                              fontSize: "0.7rem",
                              fontWeight: 600,
                              color:
                                freeCount > 0
                                  ? theme.palette.mode === "dark"
                                    ? theme.palette.secondary.light
                                    : theme.palette.secondary.dark
                                  : "text.secondary",
                            })}
                          >
                            {t("calendar.freeCount", { count: freeCount })}
                          </Typography>
                        )}
                        {court.hour_precision && (
                          <Tooltip title={t("calendar.fullHoursOnly")}>
                            <Box
                              component="span"
                              sx={(theme) => ({
                                px: 0.5,
                                borderRadius: 0.75,
                                fontSize: "0.66rem",
                                fontWeight: 700,
                                bgcolor: alpha(
                                  theme.palette.text.primary,
                                  theme.palette.mode === "dark" ? 0.14 : 0.08,
                                ),
                                color: "text.secondary",
                              })}
                            >
                              :00
                            </Box>
                          </Tooltip>
                        )}
                        {court.targets.length > 0 && (
                          <Tooltip title={t("court.targets")}>
                            <LinkIcon
                              sx={{ fontSize: "0.82rem", color: "text.secondary" }}
                              aria-hidden="true"
                            />
                          </Tooltip>
                        )}
                      </Stack>
                    </Stack>
                  </TableCell>
                );
              })}
            </TableRow>
          </TableHead>

          <TableBody>
            {schedule.slots.map((slot, rowIdx) => {
              const isFullHour = slot % 60 === 0;
              const isHighlightedHour =
                selectedHour !== null && slot >= selectedHour && slot < selectedHour + 60;
              const isNowRow = rowIdx === nowRowIndex;
              const timeLabel = intToTime(slot);

              const rowBorderBottom = (theme: Theme) => ({
                borderBottom: isFullHour ? "1px dashed" : "1px solid",
                borderBottomColor: isFullHour
                  ? theme.palette.divider
                  : theme.palette.mode === "dark"
                    ? alpha(theme.palette.common.white, 0.2)
                    : theme.palette.grey[300],
              });

              return (
                <TableRow key={slot} sx={{ height: rowHeight }}>
                  <TableCell
                    component="th"
                    scope="row"
                    sx={(theme) => ({
                      py: 0.35,
                      px: 0.5,
                      textAlign: "center",
                      verticalAlign: "top",
                      position: "sticky",
                      left: 0,
                      zIndex: 3,
                      bgcolor: isHighlightedHour
                        ? alpha(
                            theme.palette.primary.main,
                            theme.palette.mode === "dark" ? 0.2 : 0.1,
                          )
                        : theme.palette.mode === "dark"
                          ? "#20252c"
                          : theme.palette.grey[50],
                      borderRight: "1px solid",
                      borderRightColor: "divider",
                      borderTop: isNowRow ? `2px solid ${theme.palette.error.main}` : undefined,
                      ...rowBorderBottom(theme),
                    })}
                  >
                    {isFullHour ? (
                      <Typography
                        component="span"
                        sx={{
                          fontSize: "0.75rem",
                          fontWeight: 600,
                          fontVariantNumeric: "tabular-nums",
                          color: isNowRow
                            ? "error.main"
                            : isHighlightedHour
                              ? "primary.main"
                              : "text.secondary",
                        }}
                      >
                        {timeLabel}
                      </Typography>
                    ) : (
                      <Box component="span" sx={VISUALLY_HIDDEN_SX}>
                        {timeLabel}
                      </Box>
                    )}
                  </TableCell>

                  {courts.map((court, colIdx) => {
                    const cell = mergedMatrix[rowIdx][colIdx];
                    if (cell.kind === "skip") {
                      return null;
                    }

                    const prevCourt = colIdx > 0 ? courts[colIdx - 1] : null;
                    const isGroupBoundary =
                      isAllGroups && colIdx > 0 && prevCourt && prevCourt.group !== court.group;

                    const sharedCellBorders = (theme: Theme) => ({
                      borderRight: colIdx < courts.length - 1 ? "1px solid" : "none",
                      borderRightColor: "divider",
                      borderLeft: isGroupBoundary ? "2px solid" : "none",
                      borderLeftColor: isGroupBoundary ? "primary.main" : undefined,
                      borderTop: isNowRow ? `2px solid ${theme.palette.error.main}` : undefined,
                    });

                    if (cell.kind === "booked") {
                      const { booking, rowSpan, start, end } = cell;
                      const isOwn = Boolean(user && booking.username === user.username);
                      const recurring = isRecurringBooking(booking);
                      const bookingText = booking.title || t("calendar.booked");
                      const timeRange = `${intToTime(start)}–${intToTime(end)}`;
                      const showSecondLine = rowSpan >= 2;
                      const endsOnFullHour = (slot + rowSpan * 30) % 60 === 0;

                      const blockCardSx = (theme: Theme) => {
                        const isDark = theme.palette.mode === "dark";
                        const palette = isOwn
                          ? theme.palette.secondary
                          : recurring
                            ? theme.palette.warning
                            : theme.palette.primary;
                        const textColor = isOwn
                          ? isDark
                            ? palette.light
                            : palette.dark
                          : recurring
                            ? isDark
                              ? "#fcd34d"
                              : "#92400e"
                            : booking.username
                              ? isDark
                                ? palette.light
                                : palette.dark
                              : theme.palette.text.secondary;

                        return {
                          display: "flex",
                          flexDirection: "column",
                          justifyContent: "center",
                          width: "100%",
                          height: "100%",
                          minHeight: rowSpan * rowHeight - 4,
                          px: 0.85,
                          py: 0.35,
                          borderRadius: 1.25,
                          textDecoration: "none",
                          bgcolor: alpha(palette.main, isDark ? 0.24 : 0.12),
                          borderLeft: "3px solid",
                          borderLeftColor: isDark ? palette.light : palette.main,
                          color: textColor,
                          overflow: "hidden",
                          transition: "background-color 110ms ease",
                          ...(booking.username
                            ? {
                                "&:hover": {
                                  bgcolor: alpha(palette.main, isDark ? 0.34 : 0.2),
                                },
                              }
                            : {}),
                        };
                      };

                      const innerContent = (
                        <>
                          <Stack
                            direction="row"
                            spacing={0.4}
                            sx={{ alignItems: "center", minWidth: 0 }}
                          >
                            {recurring && (
                              <RepeatIcon
                                sx={{ fontSize: "0.82rem", flexShrink: 0 }}
                                aria-hidden="true"
                              />
                            )}
                            <Box
                              component="span"
                              sx={{
                                fontSize: "0.78rem",
                                fontWeight: 700,
                                lineHeight: 1.2,
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                fontStyle: booking.username ? "normal" : "italic",
                              }}
                            >
                              {bookingText}
                            </Box>
                          </Stack>
                          {showSecondLine && (
                            <Box
                              component="span"
                              sx={{
                                fontSize: "0.68rem",
                                opacity: 0.85,
                                fontVariantNumeric: "tabular-nums",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                              }}
                            >
                              {timeRange}
                              {isOwn ? ` · ${t("calendar.yours")}` : ""}
                            </Box>
                          )}
                        </>
                      );

                      return (
                        <TableCell
                          key={court._id}
                          rowSpan={rowSpan}
                          sx={(theme) => ({
                            p: "2px 3px",
                            height: rowSpan * rowHeight,
                            verticalAlign: "stretch",
                            bgcolor: "background.paper",
                            ...sharedCellBorders(theme),
                            borderBottom: endsOnFullHour ? "1px solid" : "1px dashed",
                            borderBottomColor: endsOnFullHour
                              ? theme.palette.mode === "dark"
                                ? alpha(theme.palette.common.white, 0.2)
                                : theme.palette.grey[300]
                              : theme.palette.divider,
                          })}
                        >
                          {booking.username ? (
                            <RouterMuiLink
                              to="/edit-booking/$bookingId"
                              params={{ bookingId: booking._id }}
                              search={returnTo !== "/calendar" ? { returnTo } : {}}
                              underline="none"
                              title={`${bookingText} (${timeRange})`}
                              aria-label={bookingText}
                              sx={blockCardSx}
                            >
                              {innerContent}
                            </RouterMuiLink>
                          ) : (
                            <Box title={`${bookingText} (${timeRange})`} sx={blockCardSx}>
                              {innerContent}
                            </Box>
                          )}
                        </TableCell>
                      );
                    }

                    if (cell.kind === "bookable") {
                      const freeAtSlotForDuration =
                        isHighlightedHour &&
                        schedule
                          .getFreeCourtsAtSlot(slot, minDuration)
                          .some((c) => c._id === court._id);

                      return (
                        <TableCell
                          key={court._id}
                          sx={(theme) => ({
                            p: 0,
                            height: rowHeight,
                            bgcolor: freeAtSlotForDuration
                              ? alpha(
                                  theme.palette.secondary.main,
                                  theme.palette.mode === "dark" ? 0.2 : 0.1,
                                )
                              : "background.paper",
                            ...sharedCellBorders(theme),
                            ...rowBorderBottom(theme),
                          })}
                        >
                          <ButtonBase
                            type="button"
                            aria-label={t("calendar.bookSlotAria", {
                              court: court.name,
                              time: timeLabel,
                            })}
                            onClick={() => onSelectSlot(court, slot)}
                            sx={(theme) => {
                              const isDark = theme.palette.mode === "dark";
                              return {
                                width: "100%",
                                height: "100%",
                                minHeight: rowHeight,
                                display: "flex",
                                alignItems: "center",
                                justifyContent: "center",
                                transition: "background-color 110ms ease",
                                "& .slot-hover-hint": {
                                  opacity: freeAtSlotForDuration ? 1 : 0,
                                  transition: "opacity 110ms ease",
                                },
                                "&:hover, &:focus-visible": {
                                  bgcolor: alpha(
                                    theme.palette.secondary.main,
                                    isDark ? 0.24 : 0.12,
                                  ),
                                  "& .slot-hover-hint": {
                                    opacity: 1,
                                  },
                                },
                              };
                            }}
                          >
                            <Stack
                              direction="row"
                              spacing={0.35}
                              className="slot-hover-hint"
                              sx={(theme) => ({
                                alignItems: "center",
                                fontSize: "0.72rem",
                                fontWeight: 700,
                                fontVariantNumeric: "tabular-nums",
                                color:
                                  theme.palette.mode === "dark"
                                    ? theme.palette.secondary.light
                                    : theme.palette.secondary.dark,
                              })}
                            >
                              <AddIcon sx={{ fontSize: "0.85rem" }} aria-hidden="true" />
                              <span>{timeLabel}</span>
                            </Stack>
                          </ButtonBase>
                        </TableCell>
                      );
                    }

                    if (cell.kind === "bookable_passive") {
                      return (
                        <TableCell
                          key={court._id}
                          sx={(theme) => ({
                            p: 0,
                            height: rowHeight,
                            bgcolor: "background.paper",
                            ...sharedCellBorders(theme),
                            ...rowBorderBottom(theme),
                          })}
                        />
                      );
                    }

                    return (
                      <TableCell
                        key={court._id}
                        title={
                          cell.reason === "linked_busy"
                            ? t("calendar.linkedBusy")
                            : cell.reason === "court_closed"
                              ? t("calendar.closed")
                              : t("calendar.unavailable")
                        }
                        sx={(theme) => {
                          const isDark = theme.palette.mode === "dark";
                          const stripe = isDark
                            ? "rgba(255, 255, 255, 0.045)"
                            : "rgba(100, 116, 139, 0.09)";
                          return {
                            p: 0,
                            height: rowHeight,
                            bgcolor: isDark
                              ? alpha(theme.palette.common.white, 0.03)
                              : theme.palette.grey[100],
                            backgroundImage: `repeating-linear-gradient(-45deg, transparent, transparent 5px, ${stripe} 5px, ${stripe} 10px)`,
                            ...sharedCellBorders(theme),
                            ...rowBorderBottom(theme),
                          };
                        }}
                      />
                    );
                  })}
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  );
}
