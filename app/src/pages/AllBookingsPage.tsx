import { Alert, Box, Card, CardContent, Stack, Typography } from "@mui/material";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { FULL_HEIGHT_PAGE_CARD_HEIGHT } from "../components/AppShell";
import { BookingsDataGrid } from "../components/BookingsDataGrid";
import { translateError } from "../i18n";
import { formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";

function getDefaultBeginDate(): string {
  const today = parseDateStr(getHelsinkiTodayStr());
  return formatDateStr(today.subtract(1, "month"));
}

export function AllBookingsPage() {
  const { t } = useTranslation();
  const [dateBegin, setDateBegin] = useState<string>(() => getDefaultBeginDate());
  const [dateEnd, setDateEnd] = useState<string>(() => getHelsinkiTodayStr());
  const [error, setError] = useState("");

  const isInvalidRange = dateBegin > dateEnd;

  function handleBeginChange(val: Dayjs | null) {
    if (val?.isValid()) {
      const nextBegin = formatDateStr(val);
      if (nextBegin !== dateBegin) {
        setDateBegin(nextBegin);
      }
    }
  }

  function handleEndChange(val: Dayjs | null) {
    if (val?.isValid()) {
      const nextEnd = formatDateStr(val);
      if (nextEnd !== dateEnd) {
        setDateEnd(nextEnd);
      }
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
          <BookingsDataGrid
            query={{
              date_begin: dateBegin,
              date_end: dateEnd,
              my_bookings: false,
              booking_type: "one-off",
            }}
            disabled={isInvalidRange}
            showDuration
            showCustomer
            showPayment
            paidAtFormat="date"
            onError={setError}
          />
        </Box>
      </CardContent>
    </Card>
  );
}
