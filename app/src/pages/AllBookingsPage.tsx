import CloseIcon from "@mui/icons-material/Close";
import FilterListIcon from "@mui/icons-material/FilterList";
import {
  Alert,
  Box,
  Card,
  CardContent,
  IconButton,
  InputAdornment,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  RESPONSIVE_DATAGRID_CARD_HEIGHT,
  RESPONSIVE_DATAGRID_CONTAINER_SX,
} from "../components/AppShell";
import { BookingsDataGrid } from "../components/BookingsDataGrid";
import { DatePickerLocalizationProvider } from "../components/DatePickerLocalizationProvider";
import { MobileCollapsiblePanel } from "../components/MobileCollapsiblePanel";
import { useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import { formatDateFi, formatDateStr, getHelsinkiTodayStr, parseDateStr } from "../utils/dateTime";

type PaidFilter = "" | "paid" | "unpaid";

function isPaidFilter(value: string): value is PaidFilter {
  return value === "" || value === "paid" || value === "unpaid";
}

function getDefaultBeginDate(): string {
  const today = parseDateStr(getHelsinkiTodayStr());
  return formatDateStr(today.subtract(1, "month"));
}

export function AllBookingsPage() {
  const { courts } = useApp();
  const { t } = useTranslation();
  const [dateBegin, setDateBegin] = useState<string>(() => getDefaultBeginDate());
  const [dateEnd, setDateEnd] = useState<string>(() => getHelsinkiTodayStr());
  const [courtFilter, setCourtFilter] = useState("");
  const [usernameInput, setUsernameInput] = useState("");
  const [usernameFilter, setUsernameFilter] = useState("");
  const [paidFilter, setPaidFilter] = useState<PaidFilter>("");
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

  const effectiveCourtFilter = courts.some((c) => c._id === courtFilter) ? courtFilter : "";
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

  function handleClearUsername() {
    setUsernameInput("");
    setUsernameFilter("");
  }

  const activeFilterCount =
    (effectiveCourtFilter ? 1 : 0) + (usernameFilter ? 1 : 0) + (paidFilter ? 1 : 0);
  const dateRangeSummary = `${formatDateFi(dateBegin)} – ${formatDateFi(dateEnd)}`;

  return (
    <Card
      sx={{
        display: "flex",
        flexDirection: "column",
        height: RESPONSIVE_DATAGRID_CARD_HEIGHT,
        minHeight: { sm: 520 },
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
        <Typography variant="h1" sx={{ mb: { xs: 1.5, sm: 2.5 } }}>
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

        <MobileCollapsiblePanel
          label={t("common.filters")}
          icon={<FilterListIcon aria-hidden="true" />}
          activeCount={activeFilterCount}
          summary={dateRangeSummary}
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
            </DatePickerLocalizationProvider>
            <TextField
              select
              label={t("common.court")}
              size="small"
              value={effectiveCourtFilter}
              onChange={(e) => setCourtFilter(e.target.value)}
              sx={{ width: { xs: "100%", sm: 185 } }}
            >
              <MenuItem value="">{t("booking.allCourts")}</MenuItem>
              {courts.map((court) => (
                <MenuItem key={court._id} value={court._id}>
                  {court.name}
                </MenuItem>
              ))}
            </TextField>
            <TextField
              label={t("common.user")}
              placeholder={t("common.username")}
              size="small"
              value={usernameInput}
              onChange={(e) => setUsernameInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  setUsernameFilter(usernameInput.trim());
                } else if (e.key === "Escape" && usernameInput) {
                  handleClearUsername();
                }
              }}
              slotProps={{
                input: {
                  endAdornment: usernameInput ? (
                    <InputAdornment position="end">
                      <IconButton
                        size="small"
                        edge="end"
                        aria-label={t("booking.clearUserFilter")}
                        onClick={handleClearUsername}
                      >
                        <CloseIcon fontSize="small" aria-hidden="true" />
                      </IconButton>
                    </InputAdornment>
                  ) : undefined,
                },
              }}
              sx={{ width: { xs: "100%", sm: 180 } }}
            />
            <TextField
              select
              label={t("booking.paymentStatus")}
              size="small"
              value={paidFilter}
              onChange={(e) => {
                const val = e.target.value;
                setPaidFilter(isPaidFilter(val) ? val : "");
              }}
              sx={{ width: { xs: "100%", sm: 160 } }}
            >
              <MenuItem value="">{t("booking.paymentStatusAll")}</MenuItem>
              <MenuItem value="paid">{t("booking.paymentStatusPaid")}</MenuItem>
              <MenuItem value="unpaid">{t("booking.paymentStatusUnpaid")}</MenuItem>
            </TextField>
          </Stack>
        </MobileCollapsiblePanel>

        <Box sx={RESPONSIVE_DATAGRID_CONTAINER_SX}>
          <BookingsDataGrid
            query={{
              date_begin: dateBegin,
              date_end: dateEnd,
              my_bookings: false,
              booking_type: "one-off",
              ...(effectiveCourtFilter ? { court_id: effectiveCourtFilter } : {}),
              ...(usernameFilter ? { username: usernameFilter } : {}),
              ...(paidFilter === "paid"
                ? { paid: true }
                : paidFilter === "unpaid"
                  ? { paid: false }
                  : {}),
            }}
            disabled={isInvalidRange}
            showDuration
            showCustomer
            showUser
            showPayment
            paidAtFormat="date"
            onError={setError}
          />
        </Box>
      </CardContent>
    </Card>
  );
}
