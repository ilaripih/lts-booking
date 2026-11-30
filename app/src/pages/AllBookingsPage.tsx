import { Alert, Box, Card, CardContent, Link as MuiLink, Stack, Typography } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationMeta,
  type GridPaginationModel,
  type GridSortDirection,
  type GridSortModel,
} from "@mui/x-data-grid";
import { enUS as dataGridEnUS, fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";
import { api, getErrorCode } from "../api/client";
import { FULL_HEIGHT_PAGE_CARD_HEIGHT } from "../components/AppShell";
import { useApp } from "../context/AppContext";
import { translateError, translatePaymentType } from "../i18n";
import type { Booking, PaginationLinks } from "../types/api";
import {
  formatBookingTimes,
  formatDateFi,
  formatDateStr,
  getHelsinkiTodayStr,
  parseDateStr,
} from "../utils/dateTime";

const DEFAULT_PAGE_SIZE = 25;
const PAGE_SIZE_OPTIONS = [25, 50, 100];
const SORTING_ORDER: GridSortDirection[] = ["desc", "asc"];
const SORT_DESC_MODEL: GridSortModel = [{ field: "beginSort", sort: "desc" }];
const SORT_ASC_MODEL: GridSortModel = [{ field: "beginSort", sort: "asc" }];
const PAGINATION_META_HAS_NEXT: GridPaginationMeta = { hasNextPage: true };
const PAGINATION_META_NO_NEXT: GridPaginationMeta = { hasNextPage: false };

interface BookingRow {
  id: string;
  beginSort: string;
  timeDisplay: string;
  durationHours: number;
  courtName: string;
  title: string;
  paidAtDisplay: string;
  paymentTypeDisplay: string;
}

interface PageState {
  bookings: Booking[];
  links: PaginationLinks;
  hasNext: boolean;
  hasPrev: boolean;
  page: number;
  pageSize: number;
}

type BookingsPageRequest =
  | {
      kind: "first";
      dateBegin: string;
      dateEnd: string;
      pageSize: number;
      sortDesc: boolean;
    }
  | {
      kind: "link";
      url: string;
      targetPage: number;
      pageSize: number;
    };

function getDefaultBeginDate(): string {
  const today = parseDateStr(getHelsinkiTodayStr());
  return formatDateStr(today.subtract(1, "month"));
}

export function AllBookingsPage() {
  const { courts } = useApp();
  const { t, i18n } = useTranslation();
  const [dateBegin, setDateBegin] = useState<string>(() => getDefaultBeginDate());
  const [dateEnd, setDateEnd] = useState<string>(() => getHelsinkiTodayStr());
  const [sortDesc, setSortDesc] = useState(true);
  const [paginationModel, setPaginationModel] = useState<GridPaginationModel>({
    page: 0,
    pageSize: DEFAULT_PAGE_SIZE,
  });
  const [request, setRequest] = useState<BookingsPageRequest>(() => ({
    kind: "first",
    dateBegin: getDefaultBeginDate(),
    dateEnd: getHelsinkiTodayStr(),
    pageSize: DEFAULT_PAGE_SIZE,
    sortDesc: true,
  }));
  const [pageData, setPageData] = useState<PageState>({
    bookings: [],
    links: {},
    hasNext: true,
    hasPrev: false,
    page: 0,
    pageSize: DEFAULT_PAGE_SIZE,
  });
  const lastLoadedRef = useRef<{ page: number; pageSize: number }>({
    page: 0,
    pageSize: DEFAULT_PAGE_SIZE,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const isInvalidRange = dateBegin > dateEnd;

  useEffect(() => {
    if (isInvalidRange) {
      return undefined;
    }

    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const data =
          request.kind === "link"
            ? await api.getBookingsPageLink(request.url)
            : await api.getBookingsPage({
                date_begin: request.dateBegin,
                date_end: request.dateEnd,
                my_bookings: false,
                sort_desc: request.sortDesc,
                booking_type: "one-off",
                limit: request.pageSize,
              });
        if (active) {
          const resolvedPage =
            request.kind === "first"
              ? 0
              : request.targetPage === 0 && data.has_prev
                ? 1
                : request.targetPage;
          lastLoadedRef.current = { page: resolvedPage, pageSize: request.pageSize };
          setPageData({
            bookings: data.bookings,
            links: data.links,
            hasNext: data.has_next,
            hasPrev: data.has_prev,
            page: resolvedPage,
            pageSize: request.pageSize,
          });
          setPaginationModel({ page: resolvedPage, pageSize: request.pageSize });
        }
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
          setPaginationModel({
            page: lastLoadedRef.current.page,
            pageSize: lastLoadedRef.current.pageSize,
          });
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [request, isInvalidRange]);

  const columns: GridColDef<BookingRow>[] = [
    {
      field: "beginSort",
      headerName: t("common.time"),
      flex: 1.2,
      minWidth: 190,
      sortable: true,
      renderCell: (params) => (
        <MuiLink component={RouterLink} to={`/edit-booking/${params.row.id}`} underline="hover">
          {params.row.timeDisplay}
        </MuiLink>
      ),
    },
    {
      field: "durationHours",
      headerName: t("common.durationHours"),
      type: "number",
      width: 115,
      sortable: false,
    },
    {
      field: "courtName",
      headerName: t("common.court"),
      flex: 1,
      minWidth: 140,
      sortable: false,
    },
    {
      field: "title",
      headerName: t("common.customer"),
      flex: 1.2,
      minWidth: 160,
      sortable: false,
    },
    {
      field: "paidAtDisplay",
      headerName: t("common.paidAt"),
      width: 130,
      sortable: false,
    },
    {
      field: "paymentTypeDisplay",
      headerName: t("common.paymentType"),
      width: 150,
      sortable: false,
    },
  ];

  const courtMap = new Map(courts.map((c) => [c._id, c.name]));

  const rows: BookingRow[] = isInvalidRange
    ? []
    : pageData.bookings.map((b) => {
        const durationHours =
          Math.round(
            ((new Date(b.end).getTime() - new Date(b.begin).getTime()) / 3_600_000) * 100,
          ) / 100;
        return {
          id: b._id,
          beginSort: b.begin,
          timeDisplay: formatBookingTimes(b),
          durationHours,
          courtName: courtMap.get(b.court_id) ?? "?",
          title: b.title,
          paidAtDisplay: b.paid_at ? formatDateFi(b.paid_at) : "",
          paymentTypeDisplay: translatePaymentType(t, b.payment_type),
        };
      });

  const rowCount = isInvalidRange
    ? 0
    : pageData.hasNext
      ? -1
      : pageData.page * pageData.pageSize + pageData.bookings.length;
  const paginationMeta =
    !isInvalidRange && pageData.hasNext ? PAGINATION_META_HAS_NEXT : PAGINATION_META_NO_NEXT;
  const sortModel = sortDesc ? SORT_DESC_MODEL : SORT_ASC_MODEL;

  function handleBeginChange(val: Dayjs | null) {
    if (val?.isValid()) {
      const nextBegin = formatDateStr(val);
      if (nextBegin === dateBegin) {
        return;
      }
      setDateBegin(nextBegin);
      setPaginationModel({ page: 0, pageSize: paginationModel.pageSize });
      setRequest({
        kind: "first",
        dateBegin: nextBegin,
        dateEnd,
        pageSize: paginationModel.pageSize,
        sortDesc,
      });
    }
  }

  function handleEndChange(val: Dayjs | null) {
    if (val?.isValid()) {
      const nextEnd = formatDateStr(val);
      if (nextEnd === dateEnd) {
        return;
      }
      setDateEnd(nextEnd);
      setPaginationModel({ page: 0, pageSize: paginationModel.pageSize });
      setRequest({
        kind: "first",
        dateBegin,
        dateEnd: nextEnd,
        pageSize: paginationModel.pageSize,
        sortDesc,
      });
    }
  }

  function handleSortModelChange(model: GridSortModel) {
    const nextSortDesc = model[0]?.sort !== "asc";
    if (nextSortDesc === sortDesc) {
      return;
    }
    setSortDesc(nextSortDesc);
    setPaginationModel({ page: 0, pageSize: paginationModel.pageSize });
    setRequest({
      kind: "first",
      dateBegin,
      dateEnd,
      pageSize: paginationModel.pageSize,
      sortDesc: nextSortDesc,
    });
  }

  function handlePaginationModelChange(nextModel: GridPaginationModel) {
    if (loading) {
      return;
    }
    if (nextModel.pageSize !== paginationModel.pageSize) {
      setPaginationModel({ page: 0, pageSize: nextModel.pageSize });
      setRequest({
        kind: "first",
        dateBegin,
        dateEnd,
        pageSize: nextModel.pageSize,
        sortDesc,
      });
      return;
    }
    if (nextModel.page === paginationModel.page + 1 && pageData.links.next) {
      setPaginationModel(nextModel);
      setRequest({
        kind: "link",
        url: pageData.links.next,
        targetPage: nextModel.page,
        pageSize: nextModel.pageSize,
      });
      return;
    }
    if (nextModel.page === paginationModel.page - 1 && pageData.links.prev) {
      setPaginationModel(nextModel);
      setRequest({
        kind: "link",
        url: pageData.links.prev,
        targetPage: nextModel.page,
        pageSize: nextModel.pageSize,
      });
      return;
    }
    if (nextModel.page === 0 && paginationModel.page !== 0) {
      setPaginationModel({ page: 0, pageSize: nextModel.pageSize });
      setRequest({
        kind: "first",
        dateBegin,
        dateEnd,
        pageSize: nextModel.pageSize,
        sortDesc,
      });
    }
  }

  return (
    <Card
      sx={{
        display: "flex",
        flexDirection: "column",
        height: FULL_HEIGHT_PAGE_CARD_HEIGHT,
        minHeight: 520,
      }}
    >
      <CardContent
        sx={{
          p: { xs: 2, sm: 3 },
          "&:last-child": { pb: { xs: 2, sm: 3 } },
          display: "flex",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
        }}
      >
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("booking.bookings")}
        </Typography>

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

        <Stack
          direction={{ xs: "column", sm: "row" }}
          spacing={2}
          useFlexGap
          sx={{ mb: 2, alignItems: { xs: "stretch", sm: "center" }, flexWrap: "wrap" }}
        >
          <DatePicker
            label={t("booking.beginDate")}
            value={parseDateStr(dateBegin)}
            onChange={handleBeginChange}
            format="DD.MM.YYYY"
            slotProps={{ textField: { size: "small", sx: { width: { xs: "100%", sm: 185 } } } }}
          />
          <DatePicker
            label={t("booking.endDate")}
            value={parseDateStr(dateEnd)}
            onChange={handleEndChange}
            format="DD.MM.YYYY"
            slotProps={{ textField: { size: "small", sx: { width: { xs: "100%", sm: 185 } } } }}
          />
        </Stack>

        <Box
          sx={{ flex: 1, minHeight: 0, width: "100%", display: "flex", flexDirection: "column" }}
        >
          <DataGrid
            rows={rows}
            columns={columns}
            loading={!isInvalidRange && loading}
            disableRowSelectionOnClick
            disableColumnFilter
            paginationMode="server"
            sortingMode="server"
            sortModel={sortModel}
            onSortModelChange={handleSortModelChange}
            sortingOrder={SORTING_ORDER}
            paginationModel={paginationModel}
            onPaginationModelChange={handlePaginationModelChange}
            paginationMeta={paginationMeta}
            rowCount={rowCount}
            pageSizeOptions={PAGE_SIZE_OPTIONS}
            localeText={{
              ...(i18n.language === "en" ? dataGridEnUS : dataGridFiFI).components.MuiDataGrid
                .defaultProps.localeText,
              paginationDisplayedRows: ({ from, to, count }) =>
                count === -1
                  ? t("common.paginationDisplayedRowsMore", { from, to })
                  : t("common.paginationDisplayedRows", { from, to, count }),
            }}
          />
        </Box>
      </CardContent>
    </Card>
  );
}
