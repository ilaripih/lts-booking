import DownloadIcon from "@mui/icons-material/Download";
import FilterListIcon from "@mui/icons-material/FilterList";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  MenuItem,
  Stack,
  TextField,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { useTheme } from "@mui/material/styles";
import type { GridColDef, GridSortDirection, GridSortModel } from "@mui/x-data-grid";
import { DateTimePicker } from "@mui/x-date-pickers/DateTimePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, getAuditLogsCsvUrl } from "../api/client";
import { queryKeys } from "../api/queryKeys";
import {
  RESPONSIVE_DATAGRID_CARD_HEIGHT,
  RESPONSIVE_DATAGRID_CONTAINER_SX,
} from "../components/AppShell";
import { CursorPaginatedDataGrid } from "../components/CursorPaginatedDataGrid";
import { DatePickerLocalizationProvider } from "../components/DatePickerLocalizationProvider";
import { MobileCollapsiblePanel } from "../components/MobileCollapsiblePanel";
import { RouterMuiLink } from "../components/RouterLinks";
import { translateError } from "../i18n";
import type {
  AuditAction,
  AuditCategory,
  AuditLogEntry,
  AuditLogsPageQuery,
  AuditLogsPageResponse,
  AuditStatus,
  CursorPage,
} from "../types/api";
import {
  formatDateTimeLocalQuery,
  formatDateTimeSecondsFi,
  getHelsinkiTodayStr,
  parseDateStr,
} from "../utils/dateTime";

const AUDIT_SORTING_ORDER: GridSortDirection[] = ["desc", "asc"];
const DEFAULT_AUDIT_SORT_MODEL: GridSortModel = [{ field: "timestamp", sort: "desc" }];

const AUDIT_CATEGORIES: readonly AuditCategory[] = [
  "user",
  "court",
  "court_category",
  "booking",
  "org",
];
const AUDIT_ACTIONS: readonly AuditAction[] = [
  "login",
  "logout",
  "create",
  "update",
  "delete",
  "move",
];
const AUDIT_STATUSES: readonly AuditStatus[] = ["allowed", "denied"];

function isAuditCategory(val: string): val is AuditCategory {
  return AUDIT_CATEGORIES.some((c) => c === val);
}

function isAuditAction(val: string): val is AuditAction {
  return AUDIT_ACTIONS.some((a) => a === val);
}

function isAuditStatus(val: string): val is AuditStatus {
  return AUDIT_STATUSES.some((s) => s === val);
}

function getDefaultStartDateTime(): Dayjs {
  return parseDateStr(getHelsinkiTodayStr()).subtract(1, "month").hour(0).minute(0).second(0);
}

function getDefaultEndDateTime(): Dayjs {
  return parseDateStr(getHelsinkiTodayStr()).hour(23).minute(59).second(0);
}

function toCursorPage(resp: AuditLogsPageResponse): CursorPage<AuditLogEntry> {
  return {
    items: resp.logs,
    limit: resp.limit,
    has_next: resp.has_next,
    has_prev: resp.has_prev,
    next_cursor: resp.next_cursor,
    prev_cursor: resp.prev_cursor,
    links: resp.links,
  };
}

async function fetchAuditLogsPageLink(
  link: string,
  signal?: AbortSignal,
): Promise<CursorPage<AuditLogEntry>> {
  const data = await api.getAuditLogsPageLink(link, signal);
  return toCursorPage(data);
}

function identityMapRows(items: AuditLogEntry[]): AuditLogEntry[] {
  return items;
}

export function AuditLogPage() {
  const { t } = useTranslation();
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down("sm"));
  const [startDateTime, setStartDateTime] = useState<Dayjs>(() => getDefaultStartDateTime());
  const [endDateTime, setEndDateTime] = useState<Dayjs>(() => getDefaultEndDateTime());
  const [usernameInput, setUsernameInput] = useState("");
  const [usernameFilter, setUsernameFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState<AuditCategory | "">("");
  const [actionFilter, setActionFilter] = useState<AuditAction | "">("");
  const [statusFilter, setStatusFilter] = useState<AuditStatus | "">("");
  const [sortDesc, setSortDesc] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const trimmed = usernameInput.trim();
    if (trimmed === usernameFilter) {
      return undefined;
    }
    const timer = window.setTimeout(() => {
      setUsernameFilter(trimmed);
    }, 250);
    return () => {
      window.clearTimeout(timer);
    };
  }, [usernameInput, usernameFilter]);

  function handleStartChange(val: Dayjs | null) {
    if (val?.isValid()) {
      setStartDateTime(val);
    }
  }

  function handleEndChange(val: Dayjs | null) {
    if (val?.isValid()) {
      setEndDateTime(val);
    }
  }

  const isInvalidRange = startDateTime.isAfter(endDateTime);

  const dateBeginStr = formatDateTimeLocalQuery(startDateTime);
  const dateEndStr = formatDateTimeLocalQuery(endDateTime);

  const activeFilters: Omit<AuditLogsPageQuery, "limit" | "after" | "before"> = {
    date_begin: dateBeginStr,
    date_end: dateEndStr,
    ...(usernameFilter ? { user_id: usernameFilter } : {}),
    ...(categoryFilter ? { category: categoryFilter } : {}),
    ...(actionFilter ? { action: actionFilter } : {}),
    ...(statusFilter ? { status: statusFilter } : {}),
    sort_desc: sortDesc,
  };

  const queryKey = [
    dateBeginStr,
    dateEndStr,
    usernameFilter,
    categoryFilter,
    actionFilter,
    statusFilter,
  ].join("|");

  const csvExportUrl = getAuditLogsCsvUrl(activeFilters);

  async function fetchFirstPage(limit: number, sortModel: GridSortModel, signal?: AbortSignal) {
    const nextSortDesc = sortModel[0]?.sort !== "asc";
    const data = await api.getAuditLogsPage(
      {
        date_begin: dateBeginStr,
        date_end: dateEndStr,
        ...(usernameFilter ? { user_id: usernameFilter } : {}),
        ...(categoryFilter ? { category: categoryFilter } : {}),
        ...(actionFilter ? { action: actionFilter } : {}),
        ...(statusFilter ? { status: statusFilter } : {}),
        sort_desc: nextSortDesc,
        limit,
      },
      signal,
    );
    return toCursorPage(data);
  }

  const columns: GridColDef<AuditLogEntry>[] = [
    {
      field: "timestamp",
      headerName: t("common.time"),
      width: 170,
      sortable: true,
      valueFormatter: (value: string) => formatDateTimeSecondsFi(value),
    },
    {
      field: "user_id",
      headerName: t("common.username"),
      width: 135,
      sortable: false,
      renderCell: (params) =>
        params.row.user_id ? (
          <RouterMuiLink
            to="/user/$username"
            params={{ username: params.row.user_id }}
            underline="hover"
          >
            {params.row.user_id}
          </RouterMuiLink>
        ) : (
          "—"
        ),
    },
    {
      field: "category",
      headerName: t("auditLog.category"),
      width: 135,
      sortable: false,
      valueFormatter: (value: AuditCategory) => t(`auditLog.categories.${value}`),
    },
    {
      field: "action",
      headerName: t("auditLog.action"),
      width: 140,
      sortable: false,
      valueFormatter: (value: AuditAction) => t(`auditLog.actions.${value}`),
    },
    {
      field: "status",
      headerName: t("auditLog.status"),
      width: 110,
      sortable: false,
      renderCell: (params) => (
        <Chip
          label={t(`auditLog.statuses.${params.row.status}`)}
          size="small"
          color={params.row.status === "allowed" ? "success" : "error"}
          variant="outlined"
        />
      ),
    },
    {
      field: "asset_id",
      headerName: t("auditLog.assetId"),
      width: 165,
      sortable: false,
      renderCell: (params) => (
        <Box
          component="span"
          title={params.row.asset_id}
          sx={{
            fontFamily: "monospace",
            fontSize: "0.82rem",
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {params.row.asset_id || "—"}
        </Box>
      ),
    },
    {
      field: "message",
      headerName: t("auditLog.message"),
      flex: 2,
      minWidth: 240,
      sortable: false,
      renderCell: (params) => (
        <Box
          component="span"
          title={params.row.message}
          sx={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {params.row.message}
        </Box>
      ),
    },
    {
      field: "ip_address",
      headerName: t("auditLog.ipAddress"),
      width: 130,
      sortable: false,
    },
    {
      field: "user_agent",
      headerName: t("auditLog.userAgent"),
      flex: 1,
      minWidth: 180,
      sortable: false,
      renderCell: (params) => (
        <Box
          component="span"
          title={params.row.user_agent}
          sx={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {params.row.user_agent}
        </Box>
      ),
    },
  ];

  const activeFilterCount =
    (usernameFilter ? 1 : 0) +
    (categoryFilter ? 1 : 0) +
    (actionFilter ? 1 : 0) +
    (statusFilter ? 1 : 0);

  const dateRangeSummary = `${startDateTime.format("DD.MM.YYYY HH:mm")} – ${endDateTime.format("DD.MM.YYYY HH:mm")}`;

  const exportCsvButton = isInvalidRange ? (
    <Button
      variant="outlined"
      size="small"
      startIcon={<DownloadIcon aria-hidden="true" />}
      disabled
    >
      {t("auditLog.exportCsv")}
    </Button>
  ) : (
    <Button
      component="a"
      href={csvExportUrl}
      target="_blank"
      rel="noopener noreferrer"
      download
      variant="outlined"
      size="small"
      startIcon={<DownloadIcon aria-hidden="true" />}
    >
      {t("auditLog.exportCsv")}
    </Button>
  );

  return (
    <Card
      sx={{
        display: "flex",
        flexDirection: "column",
        height: RESPONSIVE_DATAGRID_CARD_HEIGHT,
        minHeight: { sm: 560 },
      }}
    >
      <CardContent
        sx={{
          p: { xs: 1.5, sm: 3 },
          "&:last-child": { pb: { xs: 1.5, sm: 3 } },
          display: "flex",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
        }}
      >
        <Stack
          direction={{ xs: "column", sm: "row" }}
          spacing={1.5}
          sx={{
            mb: { xs: 1.5, sm: 2 },
            alignItems: { xs: "flex-start", sm: "center" },
            justifyContent: "space-between",
          }}
        >
          <Typography variant="h1">{t("auditLog.title")}</Typography>
          {!isMobile && exportCsvButton}
        </Stack>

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

        <MobileCollapsiblePanel
          label={t("common.filters")}
          icon={<FilterListIcon aria-hidden="true" />}
          activeCount={activeFilterCount}
          summary={dateRangeSummary}
          actions={exportCsvButton}
          forceExpanded={isInvalidRange}
        >
          <Stack
            direction={{ xs: "column", sm: "row" }}
            spacing={1.5}
            useFlexGap
            sx={{
              mb: { xs: 0, sm: 2 },
              alignItems: { xs: "stretch", sm: "center" },
              flexWrap: "wrap",
            }}
          >
            <DatePickerLocalizationProvider>
              <DateTimePicker
                label={t("auditLog.startDateTime")}
                value={startDateTime}
                onChange={handleStartChange}
                ampm={false}
                format="DD.MM.YYYY HH:mm"
                slotProps={{
                  textField: {
                    size: "small",
                    required: true,
                    sx: { width: { xs: "100%", sm: 250 } },
                  },
                }}
              />
              <DateTimePicker
                label={t("auditLog.endDateTime")}
                value={endDateTime}
                onChange={handleEndChange}
                ampm={false}
                format="DD.MM.YYYY HH:mm"
                slotProps={{
                  textField: {
                    size: "small",
                    required: true,
                    sx: { width: { xs: "100%", sm: 250 } },
                  },
                }}
              />
            </DatePickerLocalizationProvider>
            <TextField
              label={t("common.username")}
              size="small"
              value={usernameInput}
              onChange={(e) => setUsernameInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  setUsernameFilter(usernameInput.trim());
                }
              }}
              sx={{ width: { xs: "100%", sm: 170 } }}
            />
            <TextField
              select
              label={t("auditLog.category")}
              size="small"
              value={categoryFilter}
              onChange={(e) => {
                const val = e.target.value;
                setCategoryFilter(isAuditCategory(val) ? val : "");
              }}
              sx={{ width: { xs: "100%", sm: 155 } }}
            >
              <MenuItem value="">{t("auditLog.all")}</MenuItem>
              {AUDIT_CATEGORIES.map((cat) => (
                <MenuItem key={cat} value={cat}>
                  {t(`auditLog.categories.${cat}`)}
                </MenuItem>
              ))}
            </TextField>
            <TextField
              select
              label={t("auditLog.action")}
              size="small"
              value={actionFilter}
              onChange={(e) => {
                const val = e.target.value;
                setActionFilter(isAuditAction(val) ? val : "");
              }}
              sx={{ width: { xs: "100%", sm: 155 } }}
            >
              <MenuItem value="">{t("auditLog.all")}</MenuItem>
              {AUDIT_ACTIONS.map((act) => (
                <MenuItem key={act} value={act}>
                  {t(`auditLog.actions.${act}`)}
                </MenuItem>
              ))}
            </TextField>
            <TextField
              select
              label={t("auditLog.status")}
              size="small"
              value={statusFilter}
              onChange={(e) => {
                const val = e.target.value;
                setStatusFilter(isAuditStatus(val) ? val : "");
              }}
              sx={{ width: { xs: "100%", sm: 135 } }}
            >
              <MenuItem value="">{t("auditLog.all")}</MenuItem>
              {AUDIT_STATUSES.map((st) => (
                <MenuItem key={st} value={st}>
                  {t(`auditLog.statuses.${st}`)}
                </MenuItem>
              ))}
            </TextField>
          </Stack>
        </MobileCollapsiblePanel>

        <Box sx={RESPONSIVE_DATAGRID_CONTAINER_SX}>
          <CursorPaginatedDataGrid<AuditLogEntry, AuditLogEntry>
            columns={columns}
            getRowId={(row) => row._id}
            queryKey={queryKey}
            getQueryKey={queryKeys.auditLogsPage.page}
            fetchFirstPage={fetchFirstPage}
            fetchPageLink={fetchAuditLogsPageLink}
            mapRows={identityMapRows}
            defaultSortModel={DEFAULT_AUDIT_SORT_MODEL}
            sortingOrder={AUDIT_SORTING_ORDER}
            disabled={isInvalidRange}
            noRowsLabel={t("auditLog.noLogs")}
            ariaLabel={t("auditLog.title")}
            onError={setError}
            onSortModelChange={(model) => setSortDesc(model[0]?.sort !== "asc")}
          />
        </Box>
      </CardContent>
    </Card>
  );
}
