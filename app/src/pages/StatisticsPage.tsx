import FilterListIcon from "@mui/icons-material/FilterList";
import {
  Alert,
  Box,
  Card,
  CardContent,
  Checkbox,
  CircularProgress,
  Divider,
  FormControl,
  InputLabel,
  LinearProgress,
  ListItemText,
  MenuItem,
  Paper,
  Select,
  Stack,
  Typography,
  type SelectChangeEvent,
} from "@mui/material";
import { useTheme } from "@mui/material/styles";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, getErrorCode } from "../api/client";
import { MobileCollapsiblePanel } from "../components/MobileCollapsiblePanel";
import { WeekdayUtilizationChart } from "../components/WeekdayUtilizationChart";
import { useApp } from "../context/AppContext";
import { normalizeLanguage, translateError } from "../i18n";
import type { StatisticsResponse } from "../types/api";
import { formatDateFi, formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";

const ALL_GROUPS_VALUE = "__all__";
const SELECT_ALL_COURTS_VALUE = "__select_all__";
const DEFAULT_LOOKBACK_DAYS = 29; // 30 calendar days inclusive ending today

type WeekdayKey = "0" | "1" | "2" | "3" | "4" | "5" | "6";

function getDefaultBeginDate(): string {
  const today = parseDateStr(getHelsinkiTodayStr());
  return formatDateStr(today.subtract(DEFAULT_LOOKBACK_DAYS, "day"));
}

function formatNumber(value: number, locale: string, fractionDigits: number): string {
  return new Intl.NumberFormat(locale, {
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(value);
}

function formatPercent(value: number, locale: string, fractionDigits = 1): string {
  const num = formatNumber(value, locale, fractionDigits);
  return locale.startsWith("fi") ? `${num} %` : `${num}%`;
}

function computeSharedYAxisMax(stats: StatisticsResponse): number {
  let maxRate = 0;
  for (const weekday of stats.weekdays) {
    for (const hour of weekday.hours) {
      if (hour.utilization_rate > maxRate) {
        maxRate = hour.utilization_rate;
      }
    }
  }
  if (maxRate <= 0) {
    return 100;
  }
  return Math.min(100, Math.max(20, Math.ceil((maxRate + 5) / 20) * 20));
}

function toWeekdayKey(weekday: number): WeekdayKey {
  switch (weekday) {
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

interface SummaryStatCardProps {
  label: string;
  value: string;
  subtitle?: string;
  progressPercent?: number;
}

function SummaryStatCard({ label, value, subtitle, progressPercent }: SummaryStatCardProps) {
  return (
    <Paper
      variant="outlined"
      sx={{
        p: 2,
        borderRadius: 2,
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        minWidth: 0,
      }}
    >
      <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 600, mb: 0.75 }}>
        {label}
      </Typography>
      <Typography
        variant="h2"
        component="p"
        sx={{ fontSize: "1.65rem", fontWeight: 700, lineHeight: 1.15 }}
      >
        {value}
      </Typography>
      {progressPercent !== undefined && (
        <LinearProgress
          variant="determinate"
          aria-label={label}
          value={Math.max(0, Math.min(100, progressPercent))}
          sx={{ mt: 1, height: 6, borderRadius: 3 }}
        />
      )}
      {subtitle && (
        <Typography variant="caption" color="text.secondary" sx={{ mt: 0.75, display: "block" }}>
          {subtitle}
        </Typography>
      )}
    </Paper>
  );
}

export function StatisticsPage() {
  const { courts, courtsLoading } = useApp();
  const { t, i18n } = useTranslation();
  const theme = useTheme();

  const [dateBegin, setDateBegin] = useState<string>(() => getDefaultBeginDate());
  const [dateEnd, setDateEnd] = useState<string>(() => getHelsinkiTodayStr());
  const [selectedGroup, setSelectedGroup] = useState<string>(ALL_GROUPS_VALUE);
  // null means "all courts belonging to currently selected category"
  const [courtSelectionOverride, setCourtSelectionOverride] = useState<string[] | null>(null);

  const [fetchState, setFetchState] = useState<{
    key: string;
    data: StatisticsResponse | null;
    error: string;
  } | null>(null);

  const locale = normalizeLanguage(i18n.language) === "en" ? "en-US" : "fi-FI";

  const groups = Array.from(
    new Set(courts.map((c) => c.group).filter((g) => g.trim().length > 0)),
  ).toSorted();

  const effectiveGroup =
    selectedGroup !== ALL_GROUPS_VALUE && groups.includes(selectedGroup)
      ? selectedGroup
      : ALL_GROUPS_VALUE;

  const categoryCourts =
    effectiveGroup === ALL_GROUPS_VALUE
      ? courts
      : courts.filter((court) => court.group === effectiveGroup);

  const categoryCourtIds = categoryCourts.map((court) => court._id);
  const categoryCourtIdSet = new Set(categoryCourtIds);
  const selectedCourtIds =
    courtSelectionOverride === null
      ? categoryCourtIds
      : courtSelectionOverride.filter((id) => categoryCourtIdSet.has(id));

  const selectedCourtIdsKey = selectedCourtIds.join(",");
  const isInvalidRange = dateBegin > dateEnd;
  const shouldFetch = !courtsLoading && !isInvalidRange && selectedCourtIdsKey.length > 0;
  const requestKey = `${dateBegin}|${dateEnd}|${selectedCourtIdsKey}`;

  useEffect(() => {
    if (!shouldFetch) {
      return undefined;
    }

    const courtIds = selectedCourtIdsKey.split(",");
    let active = true;

    async function load() {
      try {
        const data = await api.getStatistics({
          date_begin: dateBegin,
          date_end: dateEnd,
          court_ids: courtIds,
        });
        if (active) {
          setFetchState({ key: requestKey, data, error: "" });
        }
      } catch (err) {
        if (active) {
          setFetchState({ key: requestKey, data: null, error: getErrorCode(err) });
        }
      }
    }

    void load();
    return () => {
      active = false;
    };
  }, [shouldFetch, dateBegin, dateEnd, selectedCourtIdsKey, requestKey]);

  const loading = shouldFetch && fetchState?.key !== requestKey;
  const stats = shouldFetch && fetchState?.key === requestKey ? fetchState.data : null;
  const error = shouldFetch && fetchState?.key === requestKey ? fetchState.error : "";

  function handleBeginChange(val: Dayjs | null) {
    if (val?.isValid()) {
      setDateBegin(formatDateStr(val));
    }
  }

  function handleEndChange(val: Dayjs | null) {
    if (val?.isValid()) {
      setDateEnd(formatDateStr(val));
    }
  }

  function handleGroupChange(nextGroup: string) {
    setSelectedGroup(nextGroup);
    // Reset court filter to all courts belonging to the newly selected category.
    setCourtSelectionOverride(null);
  }

  function handleCourtsChange(event: SelectChangeEvent<string[]>) {
    const raw = event.target.value;
    const nextValues = typeof raw === "string" ? raw.split(",") : raw;

    if (nextValues.includes(SELECT_ALL_COURTS_VALUE)) {
      const allCurrentlySelected =
        categoryCourtIds.length > 0 && selectedCourtIds.length === categoryCourtIds.length;
      setCourtSelectionOverride(allCurrentlySelected ? [] : null);
      return;
    }

    const validNext = nextValues.filter((id) => categoryCourtIdSet.has(id));
    if (validNext.length === categoryCourtIds.length) {
      setCourtSelectionOverride(null);
    } else {
      setCourtSelectionOverride(validNext);
    }
  }

  const allCategoryCourtsSelected =
    categoryCourtIds.length > 0 && selectedCourtIds.length === categoryCourtIds.length;
  const someCategoryCourtsSelected =
    selectedCourtIds.length > 0 && selectedCourtIds.length < categoryCourtIds.length;

  const courtNameById = new Map(categoryCourts.map((c) => [c._id, c.name]));

  const userBarColor =
    theme.palette.mode === "dark" ? theme.palette.primary.light : theme.palette.primary.main;
  const orgBarColor = theme.palette.mode === "dark" ? "#f28b50" : "#e56b32";

  const orgSharePercent =
    stats && stats.summary.total_hours > 0
      ? (stats.summary.org_hours / stats.summary.total_hours) * 100
      : 0;

  const yAxisMax = stats ? computeSharedYAxisMax(stats) : 100;

  const activeFilterCount =
    (effectiveGroup !== ALL_GROUPS_VALUE ? 1 : 0) +
    (categoryCourts.length > 0 && !allCategoryCourtsSelected ? 1 : 0);
  const dateRangeSummary = `${formatDateFi(dateBegin)} – ${formatDateFi(dateEnd)}`;

  return (
    <Card>
      <CardContent sx={{ p: { xs: 1.5, sm: 3 } }}>
        <Typography variant="h1" sx={{ mb: { xs: 1.5, sm: 2.5 } }}>
          {t("statistics.title")}
        </Typography>

        <MobileCollapsiblePanel
          label={t("common.filters")}
          icon={<FilterListIcon aria-hidden="true" />}
          activeCount={activeFilterCount}
          summary={dateRangeSummary}
          forceExpanded={
            isInvalidRange || (!courtsLoading && courts.length > 0 && selectedCourtIds.length === 0)
          }
          mb={2}
        >
          <Stack
            direction={{ xs: "column", md: "row" }}
            spacing={{ xs: 1.5, sm: 2 }}
            useFlexGap
            sx={{
              mb: { xs: 0, sm: 3 },
              alignItems: { xs: "stretch", md: "center" },
              flexWrap: "wrap",
            }}
          >
            <DatePicker
              label={t("booking.beginDate")}
              value={parseDateStr(dateBegin)}
              onChange={handleBeginChange}
              format="DD.MM.YYYY"
              slotProps={{ textField: { size: "small", sx: { width: { xs: "100%", md: 175 } } } }}
            />
            <DatePicker
              label={t("booking.endDate")}
              value={parseDateStr(dateEnd)}
              onChange={handleEndChange}
              format="DD.MM.YYYY"
              slotProps={{ textField: { size: "small", sx: { width: { xs: "100%", md: 175 } } } }}
            />

            {groups.length > 0 && (
              <FormControl
                size="small"
                sx={{ width: { xs: "100%", md: "auto" }, minWidth: { xs: 0, md: 200 } }}
              >
                <InputLabel id="statistics-group-label">{t("court.group")}</InputLabel>
                <Select
                  labelId="statistics-group-label"
                  label={t("court.group")}
                  value={effectiveGroup}
                  onChange={(e) => handleGroupChange(e.target.value)}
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

            {categoryCourts.length > 0 && (
              <FormControl
                size="small"
                sx={{
                  width: { xs: "100%", md: "auto" },
                  minWidth: { xs: 0, md: 240 },
                  maxWidth: { xs: "100%", md: 340 },
                }}
              >
                <InputLabel id="statistics-courts-label">{t("statistics.courts")}</InputLabel>
                <Select<string[]>
                  labelId="statistics-courts-label"
                  label={t("statistics.courts")}
                  multiple
                  value={selectedCourtIds}
                  onChange={handleCourtsChange}
                  renderValue={(selected) => {
                    if (selected.length === 0) {
                      return "—";
                    }
                    if (selected.length === categoryCourts.length) {
                      return `${t("statistics.allCourts")} (${selected.length})`;
                    }
                    return selected.map((id) => courtNameById.get(id) ?? id).join(", ");
                  }}
                >
                  <MenuItem value={SELECT_ALL_COURTS_VALUE}>
                    <Checkbox
                      size="small"
                      checked={allCategoryCourtsSelected}
                      indeterminate={someCategoryCourtsSelected}
                    />
                    <ListItemText
                      primary={t("statistics.selectAllCourts")}
                      slotProps={{ primary: { sx: { fontWeight: 600 } } }}
                    />
                  </MenuItem>
                  <Divider />
                  {categoryCourts.map((court) => (
                    <MenuItem key={court._id} value={court._id}>
                      <Checkbox size="small" checked={selectedCourtIds.includes(court._id)} />
                      <ListItemText primary={court.name} />
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            )}
          </Stack>
        </MobileCollapsiblePanel>

        {isInvalidRange && (
          <Alert severity="warning" sx={{ mb: 2 }}>
            {t("errors.invalid_date_range")}
          </Alert>
        )}

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {translateError(t, error)}
          </Alert>
        )}

        {courtsLoading || loading ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : courts.length === 0 ? (
          <Alert severity="info">{t("court.noCourts")}</Alert>
        ) : selectedCourtIds.length === 0 ? (
          <Alert severity="info">{t("statistics.noCourtsSelected")}</Alert>
        ) : !isInvalidRange && stats ? (
          <>
            {/* Summary KPI cards */}
            <Box
              sx={{
                display: "grid",
                gridTemplateColumns: {
                  xs: "1fr",
                  sm: "repeat(2, minmax(0, 1fr))",
                  lg: "repeat(5, minmax(0, 1fr))",
                },
                gap: 2,
                mb: 4,
              }}
            >
              <SummaryStatCard
                label={t("statistics.totalBookings")}
                value={formatNumber(stats.summary.total_bookings, locale, 0)}
                subtitle={t("statistics.userAndOrgCount", {
                  user: formatNumber(stats.summary.user_bookings, locale, 0),
                  org: formatNumber(stats.summary.org_bookings, locale, 0),
                })}
              />
              <SummaryStatCard
                label={t("statistics.totalHours")}
                value={`${formatNumber(stats.summary.total_hours, locale, 1)} h`}
                subtitle={t("statistics.ofAvailableHours", {
                  available: formatNumber(stats.summary.available_hours, locale, 0),
                })}
              />
              <SummaryStatCard
                label={t("statistics.hoursPerDay")}
                value={`${formatNumber(stats.summary.hours_per_day, locale, 1)} h`}
                subtitle={t("statistics.daysCount", {
                  count: stats.summary.open_days || stats.summary.total_days,
                })}
              />
              <SummaryStatCard
                label={t("statistics.utilizationRate")}
                value={formatPercent(stats.summary.utilization_rate, locale, 1)}
                progressPercent={stats.summary.utilization_rate}
              />
              <SummaryStatCard
                label={t("statistics.orgHours")}
                value={`${formatNumber(stats.summary.org_hours, locale, 1)} h`}
                subtitle={t("statistics.orgShare", {
                  percent: formatPercent(orgSharePercent, locale, 1),
                  count: stats.summary.org_bookings,
                })}
              />
            </Box>

            {/* Weekday hourly utilization charts */}
            <Typography variant="h2" sx={{ mb: 0.75 }}>
              {t("statistics.hourlyUtilizationTitle")}
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              {t("statistics.hourlyUtilizationSubtitle")}
            </Typography>

            <Stack
              direction="row"
              spacing={2.5}
              useFlexGap
              sx={{ mb: 2.5, alignItems: "center", flexWrap: "wrap" }}
            >
              <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                <Box
                  aria-hidden="true"
                  sx={{
                    width: 16,
                    height: 12,
                    borderRadius: 0.5,
                    bgcolor: userBarColor,
                    flexShrink: 0,
                  }}
                />
                <Typography variant="body2" sx={{ fontWeight: 500 }}>
                  {t("statistics.userBookings")}
                </Typography>
              </Stack>
              <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                <Box
                  aria-hidden="true"
                  sx={{
                    width: 16,
                    height: 12,
                    borderRadius: 0.5,
                    bgcolor: orgBarColor,
                    flexShrink: 0,
                  }}
                />
                <Typography variant="body2" sx={{ fontWeight: 500 }}>
                  {t("statistics.orgBookings")}
                </Typography>
              </Stack>
            </Stack>

            {stats.min_hour >= stats.max_hour ? (
              <Alert severity="info">{t("statistics.noOpeningHours")}</Alert>
            ) : (
              <Box
                sx={{
                  display: "grid",
                  gridTemplateColumns: {
                    xs: "1fr",
                    md: "repeat(2, minmax(0, 1fr))",
                    xl: "repeat(3, minmax(0, 1fr))",
                  },
                  gap: 2.5,
                }}
              >
                {stats.weekdays.map((wd) => {
                  const weekdayName = t(`statistics.weekdays.${toWeekdayKey(wd.weekday)}`);
                  const daysLabel = t("statistics.daysCount", { count: wd.day_count });
                  const avgLabel = t("statistics.avgPerDay", {
                    hours: formatNumber(wd.hours_per_day, locale, 1),
                  });
                  return (
                    <WeekdayUtilizationChart
                      key={wd.weekday}
                      title={weekdayName}
                      subtitle={`${daysLabel} · ${avgLabel}`}
                      hours={wd.hours}
                      minHour={stats.min_hour}
                      maxHour={stats.max_hour}
                      yAxisMax={yAxisMax}
                      userColor={userBarColor}
                      orgColor={orgBarColor}
                      locale={locale}
                    />
                  );
                })}
              </Box>
            )}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}
