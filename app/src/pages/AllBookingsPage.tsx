import { Alert, Box, Card, CardContent, Link as MuiLink, Stack, Typography } from "@mui/material";
import { DataGrid, type GridColDef } from "@mui/x-data-grid";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useState } from "react";
import { Link as RouterLink } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
import { t } from "../i18n/localize";
import type { Booking } from "../types/api";
import {
  formatBookingTimes,
  formatDateFi,
  formatDateStr,
  getHelsinkiTodayStr,
  parseDateStr,
} from "../utils/dateTime";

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

function getDefaultBeginDate(): string {
  const today = parseDateStr(getHelsinkiTodayStr());
  return formatDateStr(today.subtract(1, "month"));
}

const COLUMNS: GridColDef<BookingRow>[] = [
  {
    field: "beginSort",
    headerName: t("time"),
    flex: 1.2,
    minWidth: 190,
    renderCell: (params) => (
      <MuiLink component={RouterLink} to={`/edit-booking/${params.row.id}`} underline="hover">
        {params.row.timeDisplay}
      </MuiLink>
    ),
  },
  {
    field: "durationHours",
    headerName: t("duration_h"),
    type: "number",
    width: 115,
  },
  {
    field: "courtName",
    headerName: t("court"),
    flex: 1,
    minWidth: 140,
  },
  {
    field: "title",
    headerName: t("customer"),
    flex: 1.2,
    minWidth: 160,
  },
  {
    field: "paidAtDisplay",
    headerName: t("paid_at"),
    width: 130,
  },
  {
    field: "paymentTypeDisplay",
    headerName: t("payment_type"),
    width: 150,
  },
];

export function AllBookingsPage() {
  const { courts } = useApp();
  const [dateBegin, setDateBegin] = useState<string>(() => getDefaultBeginDate());
  const [dateEnd, setDateEnd] = useState<string>(() => getHelsinkiTodayStr());
  const [bookings, setBookings] = useState<Booking[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const data = await api.getBookings({
          date_begin: dateBegin,
          date_end: dateEnd,
          my_bookings: false,
          sort_desc: true,
          booking_type: "one-off",
        });
        if (active) {
          setBookings(data);
        }
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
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
  }, [dateBegin, dateEnd]);

  const courtMap = new Map(courts.map((c) => [c._id, c.name]));

  const rows: BookingRow[] = bookings.map((b) => {
    const durationHours =
      Math.round(((new Date(b.end).getTime() - new Date(b.begin).getTime()) / 3_600_000) * 100) /
      100;
    return {
      id: b._id,
      beginSort: b.begin,
      timeDisplay: formatBookingTimes(b),
      durationHours,
      courtName: courtMap.get(b.court_id) ?? "?",
      title: b.title,
      paidAtDisplay: b.paid_at ? formatDateFi(b.paid_at) : "",
      paymentTypeDisplay: b.payment_type ? t(b.payment_type) : "",
    };
  });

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

  return (
    <Card>
      <CardContent sx={{ p: { xs: 2, sm: 3 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("bookings")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {t(error)}
          </Alert>
        )}

        <Stack
          direction={{ xs: "column", sm: "row" }}
          spacing={2}
          sx={{ mb: 2, alignItems: { xs: "stretch", sm: "center" } }}
        >
          <DatePicker
            label={t("begin_date")}
            value={parseDateStr(dateBegin)}
            onChange={handleBeginChange}
            format="DD.MM.YYYY"
            slotProps={{ textField: { size: "small", sx: { width: 185 } } }}
          />
          <DatePicker
            label={t("end_date")}
            value={parseDateStr(dateEnd)}
            onChange={handleEndChange}
            format="DD.MM.YYYY"
            slotProps={{ textField: { size: "small", sx: { width: 185 } } }}
          />
          <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 500 }}>
            {rows.length} {t("results")}
          </Typography>
        </Stack>

        <Box sx={{ height: 560, width: "100%" }}>
          <DataGrid
            rows={rows}
            columns={COLUMNS}
            loading={loading}
            disableRowSelectionOnClick
            pageSizeOptions={[25, 50, 100]}
            initialState={{
              pagination: { paginationModel: { pageSize: 25, page: 0 } },
            }}
          />
        </Box>
      </CardContent>
    </Card>
  );
}
