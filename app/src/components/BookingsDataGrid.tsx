import type { GridColDef, GridSortDirection, GridSortModel } from "@mui/x-data-grid";
import { useTranslation } from "react-i18next";
import { api } from "../api/client";
import { queryKeys } from "../api/queryKeys";
import { useApp } from "../context/AppContext";
import { translatePaymentType } from "../i18n";
import type { Booking, BookingsPageQuery, BookingsPageResponse, CursorPage } from "../types/api";
import { formatBookingTimes, formatDateFi, formatDateTimeFi } from "../utils/dateTime";
import { CursorPaginatedDataGrid } from "./CursorPaginatedDataGrid";
import { RouterMuiLink } from "./RouterLinks";

const BOOKING_SORTING_ORDER: GridSortDirection[] = ["desc", "asc"];
const DEFAULT_BOOKING_SORT_DESC: GridSortModel = [{ field: "beginSort", sort: "desc" }];
const DEFAULT_BOOKING_SORT_ASC: GridSortModel = [{ field: "beginSort", sort: "asc" }];

export interface BookingGridRow {
  id: string;
  booking: Booking;
  beginSort: string;
  timeDisplay: string;
  durationHours: number;
  courtName: string;
  title: string;
  username: string;
  paidAtDisplay: string;
  paymentTypeDisplay: string;
}

export type BookingsGridQuery = Omit<BookingsPageQuery, "limit" | "sort_desc" | "after" | "before">;

export interface BookingsDataGridProps {
  query: BookingsGridQuery;
  disabled?: boolean;
  defaultSortDesc?: boolean;
  showDuration?: boolean;
  showCustomer?: boolean;
  showUser?: boolean;
  showPayment?: boolean;
  paidAtFormat?: "date" | "dateTime";
  extraColumns?: GridColDef<BookingGridRow>[];
  ariaLabel?: string;
  onError?: (errorCode: string) => void;
  onPageLoaded?: (bookings: Booking[]) => void;
}

function toCursorPage(resp: BookingsPageResponse): CursorPage<Booking> {
  return {
    items: resp.bookings,
    limit: resp.limit,
    has_next: resp.has_next,
    has_prev: resp.has_prev,
    next_cursor: resp.next_cursor,
    prev_cursor: resp.prev_cursor,
    links: resp.links,
  };
}

async function fetchBookingsPageLink(
  link: string,
  signal?: AbortSignal,
): Promise<CursorPage<Booking>> {
  const data = await api.getBookingsPageLink(link, signal);
  return toCursorPage(data);
}

function serializeBookingsQuery(query: BookingsGridQuery): string {
  return [
    query.date_begin ?? "",
    query.date_end ?? "",
    query.recurring === undefined ? "" : String(query.recurring),
    query.booking_type ?? "",
    query.court_id ?? "",
    query.username ?? "",
    query.paid === undefined ? "" : String(query.paid),
    query.my_bookings === undefined ? "" : String(query.my_bookings),
    query.exclude_children === undefined ? "" : String(query.exclude_children),
  ].join("|");
}

export function BookingsDataGrid({
  query,
  disabled = false,
  defaultSortDesc = true,
  showDuration = false,
  showCustomer = false,
  showUser = false,
  showPayment = false,
  paidAtFormat = "date",
  extraColumns = [],
  ariaLabel,
  onError,
  onPageLoaded,
}: BookingsDataGridProps) {
  const { courts } = useApp();
  const { t } = useTranslation();

  const courtMap = new Map(courts.map((c) => [c._id, c.name]));
  const queryKey = serializeBookingsQuery(query);

  const columns: GridColDef<BookingGridRow>[] = [
    {
      field: "beginSort",
      headerName: t("common.time"),
      flex: 1.2,
      minWidth: 190,
      sortable: true,
      renderCell: (params) => (
        <RouterMuiLink
          to="/edit-booking/$bookingId"
          params={{ bookingId: params.row.id }}
          underline="hover"
        >
          {params.row.timeDisplay}
        </RouterMuiLink>
      ),
    },
    ...(showDuration
      ? [
          {
            field: "durationHours",
            headerName: t("common.durationHours"),
            type: "number" as const,
            width: 115,
            sortable: false,
          },
        ]
      : []),
    {
      field: "courtName",
      headerName: t("common.court"),
      flex: 1,
      minWidth: 140,
      sortable: false,
    },
    ...(showCustomer
      ? [
          {
            field: "title",
            headerName: t("common.customer"),
            flex: 1.2,
            minWidth: 160,
            sortable: false,
          },
        ]
      : []),
    ...(showUser
      ? [
          {
            field: "username",
            headerName: t("common.user"),
            flex: 0.9,
            minWidth: 130,
            sortable: false,
            renderCell: (params) =>
              params.row.username ? (
                <RouterMuiLink
                  to="/user/$username"
                  params={{ username: params.row.username }}
                  underline="hover"
                >
                  {params.row.username}
                </RouterMuiLink>
              ) : (
                "—"
              ),
          } satisfies GridColDef<BookingGridRow>,
        ]
      : []),
    ...(showPayment
      ? [
          {
            field: "paidAtDisplay",
            headerName: t("common.paidAt"),
            width: paidAtFormat === "dateTime" ? 160 : 130,
            sortable: false,
          },
          {
            field: "paymentTypeDisplay",
            headerName: t("common.paymentType"),
            width: 150,
            sortable: false,
          },
        ]
      : []),
    ...extraColumns,
  ];

  async function fetchFirstPage(limit: number, sortModel: GridSortModel, signal?: AbortSignal) {
    const sortDesc = sortModel[0]?.sort !== "asc";
    const data = await api.getBookingsPage(
      {
        ...query,
        sort_desc: sortDesc,
        limit,
      },
      signal,
    );
    return toCursorPage(data);
  }

  function mapRows(bookings: Booking[]): BookingGridRow[] {
    return bookings.map((b) => {
      const durationHours =
        Math.round(((new Date(b.end).getTime() - new Date(b.begin).getTime()) / 3_600_000) * 100) /
        100;
      const paidAtDisplay = b.paid_at
        ? paidAtFormat === "dateTime"
          ? formatDateTimeFi(b.paid_at)
          : formatDateFi(b.paid_at)
        : "";
      return {
        id: b._id,
        booking: b,
        beginSort: b.begin,
        timeDisplay: formatBookingTimes(b),
        durationHours,
        courtName: courtMap.get(b.court_id) ?? "?",
        title: b.title,
        username: b.username ?? "",
        paidAtDisplay,
        paymentTypeDisplay: translatePaymentType(t, b.payment_type),
      };
    });
  }

  return (
    <CursorPaginatedDataGrid<Booking, BookingGridRow>
      columns={columns}
      queryKey={queryKey}
      getQueryKey={queryKeys.bookingsPage.page}
      fetchFirstPage={fetchFirstPage}
      fetchPageLink={fetchBookingsPageLink}
      mapRows={mapRows}
      defaultSortModel={defaultSortDesc ? DEFAULT_BOOKING_SORT_DESC : DEFAULT_BOOKING_SORT_ASC}
      sortingOrder={BOOKING_SORTING_ORDER}
      disabled={disabled}
      noRowsLabel={t("booking.noBookings")}
      ariaLabel={ariaLabel}
      onError={onError}
      onPageLoaded={onPageLoaded}
    />
  );
}
