import AccessTimeIcon from "@mui/icons-material/AccessTime";
import { Box, Button, ButtonBase, Typography } from "@mui/material";
import { alpha } from "@mui/material/styles";
import { useTranslation } from "react-i18next";
import type { HourlyAvailability } from "../../utils/calendarSchedule";
import { intToDuration, intToTime } from "../../utils/dateTime";

export const DURATION_PRESETS = [60, 90, 120] as const;

export interface CalendarAvailabilityStripProps {
  hourlyAvailability: HourlyAvailability[];
  selectedHour: number | null;
  minDuration: number;
  compact?: boolean;
  showDurationButton?: boolean;
  onSelectHour: (slotMin: number | null) => void;
  onChangeDuration: (nextDuration: number) => void;
}

export function CalendarAvailabilityStrip({
  hourlyAvailability,
  selectedHour,
  minDuration,
  compact = false,
  showDurationButton = true,
  onSelectHour,
  onChangeDuration,
}: CalendarAvailabilityStripProps) {
  const { t } = useTranslation();

  if (hourlyAvailability.length === 0) {
    return null;
  }

  const currentIdx = DURATION_PRESETS.findIndex((preset) => preset === minDuration);
  const nextDuration =
    DURATION_PRESETS[((currentIdx >= 0 ? currentIdx : 0) + 1) % DURATION_PRESETS.length];

  return (
    <Box
      component="section"
      aria-label={t("calendar.hourlyAvailability")}
      data-horizontal-scroll="true"
      sx={(theme) => ({
        display: "flex",
        alignItems: "center",
        gap: compact ? 0.5 : 0.75,
        px: { xs: 1, sm: 1.5 },
        py: compact ? 0.5 : 0.85,
        overflowX: "auto",
        bgcolor: theme.palette.mode === "dark" ? "#20252c" : theme.palette.grey[50],
        borderBottom: "1px solid",
        borderColor: "divider",
        flexShrink: 0,
        scrollbarWidth: "thin",
      })}
    >
      {showDurationButton && (
        <Button
          type="button"
          size="small"
          variant="outlined"
          color="secondary"
          startIcon={<AccessTimeIcon fontSize="small" aria-hidden="true" />}
          aria-label={t("calendar.changeDuration", { duration: intToDuration(minDuration) })}
          onClick={() => onChangeDuration(nextDuration)}
          sx={(theme) => ({
            flexShrink: 0,
            minHeight: compact ? 30 : 38,
            px: compact ? 1 : 1.25,
            fontSize: "0.75rem",
            fontWeight: 700,
            whiteSpace: "nowrap",
            bgcolor: alpha(
              theme.palette.secondary.main,
              theme.palette.mode === "dark" ? 0.16 : 0.08,
            ),
          })}
        >
          {intToDuration(minDuration)}
        </Button>
      )}

      {hourlyAvailability.map((item) => {
        const isSelected = selectedHour === item.slotMin;
        const hasFree = item.freeCount > 0 && !item.isPast;
        const hourLabel = intToTime(item.slotMin);

        return (
          <ButtonBase
            key={item.slotMin}
            type="button"
            disabled={item.isPast}
            aria-pressed={isSelected}
            onClick={() => onSelectHour(isSelected ? null : item.slotMin)}
            sx={(theme) => {
              const isDark = theme.palette.mode === "dark";
              return {
                flexShrink: 0,
                display: "flex",
                flexDirection: compact ? "row" : "column",
                alignItems: "center",
                justifyContent: "center",
                gap: compact ? 0.5 : 0.1,
                minWidth: compact ? "auto" : 54,
                minHeight: compact ? 30 : 40,
                px: compact ? 0.85 : 1,
                py: compact ? 0.35 : 0.4,
                borderRadius: 1.5,
                border: "1px solid",
                borderColor: isSelected ? "primary.main" : hasFree ? "divider" : "transparent",
                bgcolor: isSelected
                  ? "primary.main"
                  : item.isPast
                    ? "transparent"
                    : hasFree
                      ? "background.paper"
                      : isDark
                        ? alpha(theme.palette.common.white, 0.04)
                        : theme.palette.grey[200],
                color: isSelected
                  ? "primary.contrastText"
                  : item.isPast
                    ? "text.disabled"
                    : "text.primary",
                opacity: item.isPast ? 0.5 : 1,
                transition: "background-color 120ms ease, border-color 120ms ease",
                "&:hover": !item.isPast
                  ? {
                      borderColor: isSelected ? "primary.main" : "primary.light",
                      bgcolor: isSelected
                        ? "primary.dark"
                        : alpha(theme.palette.primary.main, isDark ? 0.16 : 0.06),
                    }
                  : {},
              };
            }}
          >
            <Typography
              component="span"
              sx={{
                fontSize: "0.75rem",
                fontWeight: 700,
                lineHeight: 1.15,
                fontVariantNumeric: "tabular-nums",
              }}
            >
              {hourLabel}
            </Typography>
            <Typography
              component="span"
              sx={(theme) => ({
                fontSize: "0.7rem",
                fontWeight: 600,
                lineHeight: 1.15,
                color: isSelected
                  ? "primary.contrastText"
                  : hasFree
                    ? theme.palette.mode === "dark"
                      ? theme.palette.secondary.light
                      : theme.palette.secondary.dark
                    : "text.secondary",
              })}
            >
              {item.isPast
                ? "—"
                : hasFree
                  ? compact
                    ? String(item.freeCount)
                    : t("calendar.freeShort", { count: item.freeCount })
                  : compact
                    ? "0"
                    : t("calendar.full")}
            </Typography>
          </ButtonBase>
        );
      })}
    </Box>
  );
}
