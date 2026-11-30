import { Box, Paper, Stack, Tooltip, Typography } from "@mui/material";
import { alpha, useTheme } from "@mui/material/styles";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { HourlyUtilization } from "../types/api";

export interface WeekdayUtilizationChartProps {
  title: string;
  subtitle: string;
  hours: HourlyUtilization[];
  minHour: number;
  maxHour: number;
  yAxisMax: number;
  userColor: string;
  orgColor: string;
  locale: string;
}

const CHART_WIDTH = 440;
const CHART_HEIGHT = 215;
const MARGIN = { top: 24, right: 14, bottom: 28, left: 46 };
const PLOT_WIDTH = CHART_WIDTH - MARGIN.left - MARGIN.right;
const PLOT_HEIGHT = CHART_HEIGHT - MARGIN.top - MARGIN.bottom;

function formatHourRange(hour: number): string {
  const start = String(hour).padStart(2, "0");
  const end = String(hour + 1).padStart(2, "0");
  return `${start}:00–${end}:00`;
}

function formatPercent(value: number, locale: string, fractionDigits: number): string {
  const formatted = new Intl.NumberFormat(locale, {
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(value);
  return locale.startsWith("fi") ? `${formatted} %` : `${formatted}%`;
}

function formatHours(value: number, locale: string): string {
  return new Intl.NumberFormat(locale, {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(value);
}

export function WeekdayUtilizationChart({
  title,
  subtitle,
  hours,
  minHour,
  maxHour,
  yAxisMax,
  userColor,
  orgColor,
  locale,
}: WeekdayUtilizationChartProps) {
  const theme = useTheme();
  const { t } = useTranslation();
  const [hoveredHour, setHoveredHour] = useState<number | null>(null);
  const [focusedHour, setFocusedHour] = useState<number | null>(null);

  const slotCount = Math.max(1, maxHour - minHour);
  const slotWidth = PLOT_WIDTH / slotCount;
  const barGap = Math.max(2, Math.min(6, slotWidth * 0.16));
  const barWidth = Math.max(2, slotWidth - barGap);

  const yStep = yAxisMax <= 40 ? 10 : 20;
  const yTicks: number[] = [];
  for (let v = 0; v <= yAxisMax; v += yStep) {
    yTicks.push(v);
  }
  if (yTicks[yTicks.length - 1] !== yAxisMax) {
    yTicks.push(yAxisMax);
  }

  const xTickStep = slotCount <= 8 ? 1 : slotCount <= 16 ? 2 : 3;
  const xTicks: number[] = [];
  for (let h = minHour; h <= maxHour; h += xTickStep) {
    xTicks.push(h);
  }
  if (xTicks[xTicks.length - 1] !== maxHour && maxHour - xTicks[xTicks.length - 1] >= xTickStep) {
    xTicks.push(maxHour);
  }

  let peakHour: HourlyUtilization | null = null;
  for (const item of hours) {
    if (
      item.utilization_rate > 0 &&
      (!peakHour || item.utilization_rate > peakHour.utilization_rate)
    ) {
      peakHour = item;
    }
  }

  const yForValue = (val: number): number => {
    const clamped = Math.max(0, Math.min(yAxisMax, val));
    return MARGIN.top + PLOT_HEIGHT - (clamped / yAxisMax) * PLOT_HEIGHT;
  };

  const focusStrokeColor =
    theme.palette.mode === "dark" ? theme.palette.primary.light : theme.palette.primary.main;

  return (
    <Paper
      variant="outlined"
      sx={{
        p: { xs: 1.5, sm: 2 },
        borderRadius: 2,
        bgcolor: "background.paper",
      }}
    >
      <Stack
        direction="row"
        sx={{
          justifyContent: "space-between",
          alignItems: "baseline",
          mb: 1,
          gap: 1,
          flexWrap: "wrap",
        }}
      >
        <Typography variant="h3" component="h3">
          {title}
        </Typography>
        <Typography variant="caption" color="text.secondary" sx={{ fontWeight: 500 }}>
          {subtitle}
        </Typography>
      </Stack>

      <Box sx={{ width: "100%" }}>
        <svg
          viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
          width="100%"
          role="img"
          aria-label={title}
          style={{ display: "block", overflow: "visible" }}
        >
          {/* Horizontal gridlines & Y-axis labels */}
          {yTicks.map((tick) => {
            const y = yForValue(tick);
            const isBaseline = tick === 0;
            return (
              <g key={tick}>
                <line
                  x1={MARGIN.left}
                  x2={MARGIN.left + PLOT_WIDTH}
                  y1={y}
                  y2={y}
                  stroke={isBaseline ? theme.palette.text.disabled : theme.palette.divider}
                  strokeWidth={isBaseline ? 1 : 0.8}
                />
                <text
                  x={MARGIN.left - 8}
                  y={y + 4}
                  textAnchor="end"
                  fill={theme.palette.text.secondary}
                  fontSize="11.5"
                >
                  {formatPercent(tick, locale, 0)}
                </text>
              </g>
            );
          })}

          {/* Stacked bars */}
          {hours.map((item) => {
            const slotIdx = item.hour - minHour;
            if (slotIdx < 0 || slotIdx >= slotCount) {
              return null;
            }
            const slotX = MARGIN.left + slotIdx * slotWidth;
            const barX = slotX + barGap / 2;

            const userRate = Math.max(0, Math.min(yAxisMax, item.user_utilization_rate));
            const totalRate = Math.max(
              userRate,
              Math.min(yAxisMax, item.user_utilization_rate + item.org_utilization_rate),
            );
            const baseY = MARGIN.top + PLOT_HEIGHT;
            const userTopY = yForValue(userRate);
            const userHeight = Math.max(0, baseY - userTopY);
            const orgTopY = yForValue(totalRate);
            const orgHeight = Math.max(0, userTopY - orgTopY);

            const isFocused = focusedHour === item.hour;
            const isHovered = hoveredHour === item.hour || isFocused;
            const isPeak = peakHour !== null && peakHour.hour === item.hour;

            const tooltipContent = (
              <Box sx={{ p: 0.25 }}>
                <Typography variant="caption" sx={{ fontWeight: 700, display: "block", mb: 0.5 }}>
                  {title} · {formatHourRange(item.hour)}
                </Typography>
                <Typography variant="caption" sx={{ display: "block" }}>
                  {t("statistics.totalLabel")}: {formatPercent(item.utilization_rate, locale, 1)} (
                  {formatHours(item.total_hours, locale)} /{" "}
                  {formatHours(item.available_hours, locale)} h)
                </Typography>
                <Typography variant="caption" sx={{ display: "block" }}>
                  {t("statistics.userBookings")}:{" "}
                  {formatPercent(item.user_utilization_rate, locale, 1)} (
                  {formatHours(item.user_hours, locale)} h)
                </Typography>
                <Typography variant="caption" sx={{ display: "block" }}>
                  {t("statistics.orgBookings")}:{" "}
                  {formatPercent(item.org_utilization_rate, locale, 1)} (
                  {formatHours(item.org_hours, locale)} h)
                </Typography>
              </Box>
            );

            return (
              <Tooltip
                key={item.hour}
                title={tooltipContent}
                arrow
                placement="top"
                enterTouchDelay={0}
                leaveTouchDelay={4000}
              >
                <g
                  data-testid={`hour-bar-${item.hour}`}
                  tabIndex={0}
                  role="graphics-symbol"
                  aria-label={`${title} ${formatHourRange(item.hour)}: ${formatPercent(item.utilization_rate, locale, 1)}`}
                  onMouseEnter={() => setHoveredHour(item.hour)}
                  onMouseLeave={() => setHoveredHour(null)}
                  onFocus={() => setFocusedHour(item.hour)}
                  onBlur={() => setFocusedHour(null)}
                  style={{ cursor: "default", outline: "none" }}
                >
                  {/* Hover & keyboard focus column highlight */}
                  <rect
                    x={slotX}
                    y={MARGIN.top}
                    width={slotWidth}
                    height={PLOT_HEIGHT}
                    rx={2}
                    fill={
                      isHovered
                        ? alpha(
                            theme.palette.primary.main,
                            theme.palette.mode === "dark" ? 0.16 : 0.07,
                          )
                        : "transparent"
                    }
                    stroke={isFocused ? focusStrokeColor : "none"}
                    strokeWidth={isFocused ? 1.5 : 0}
                  />

                  {/* User bookings bar (bottom segment) */}
                  {userHeight > 0 && (
                    <rect
                      x={barX}
                      y={userTopY}
                      width={barWidth}
                      height={userHeight}
                      fill={userColor}
                      rx={orgHeight > 0 ? 0 : 1.5}
                    />
                  )}

                  {/* Org bookings bar (stacked top segment) */}
                  {orgHeight > 0 && (
                    <rect
                      x={barX}
                      y={orgTopY}
                      width={barWidth}
                      height={orgHeight}
                      fill={orgColor}
                      rx={1.5}
                    />
                  )}

                  {/* Crisp separator hairline between user & org segments */}
                  {userHeight > 0 && orgHeight > 0 && (
                    <line
                      x1={barX}
                      x2={barX + barWidth}
                      y1={userTopY}
                      y2={userTopY}
                      stroke={theme.palette.background.paper}
                      strokeWidth={1}
                    />
                  )}

                  {/* Peak utilization annotation above tallest bar */}
                  {isPeak && (
                    <text
                      x={barX + barWidth / 2}
                      y={Math.max(12, orgTopY - 6)}
                      textAnchor="middle"
                      fill={theme.palette.text.primary}
                      fontSize="11.5"
                      fontWeight={600}
                    >
                      {formatPercent(Math.round(item.utilization_rate), locale, 0)}
                    </text>
                  )}
                </g>
              </Tooltip>
            );
          })}

          {/* X-axis hour boundary labels */}
          {xTicks.map((hour) => {
            const x = MARGIN.left + (hour - minHour) * slotWidth;
            return (
              <text
                key={hour}
                x={x}
                y={MARGIN.top + PLOT_HEIGHT + 18}
                textAnchor="middle"
                fill={theme.palette.text.secondary}
                fontSize="11.5"
              >
                {hour}
              </text>
            );
          })}
        </svg>
      </Box>
    </Paper>
  );
}
