import CancelIcon from "@mui/icons-material/Cancel";
import { Alert, Box, Button, Card, CardContent, Stack, Typography } from "@mui/material";
import type { GridColDef } from "@mui/x-data-grid";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, getErrorCode } from "../api/client";
import {
  FULL_HEIGHT_PAGE_CARD_HEIGHT,
  RESPONSIVE_DATAGRID_CARD_HEIGHT,
  RESPONSIVE_DATAGRID_CONTAINER_SX,
} from "../components/AppShell";
import { BookingsDataGrid, type BookingGridRow } from "../components/BookingsDataGrid";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import type { Booking } from "../types/api";

interface CancelTarget {
  booking: Booking;
  type: "oneOff" | "weekly";
}

export function MyBookingsPage() {
  const { courts, isAdmin } = useApp();
  const { t } = useTranslation();

  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [cancelling, setCancelling] = useState(false);
  const [cancelTarget, setCancelTarget] = useState<CancelTarget | null>(null);
  const [weeklyReloadToken, setWeeklyReloadToken] = useState(0);
  const [oneOffReloadToken, setOneOffReloadToken] = useState(0);
  const [actionError, setActionError] = useState("");
  const [weeklyError, setWeeklyError] = useState("");
  const [oneOffError, setOneOffError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  function canCancel(booking: Booking, type: "oneOff" | "weekly"): boolean {
    if (isAdmin) {
      if (type === "weekly") {
        return true;
      }
      return new Date(booking.begin).getTime() > nowMs;
    }
    const court = courts.find((c) => c._id === booking.court_id);
    if (!court) {
      return false;
    }
    const diffHours = (new Date(booking.begin).getTime() - nowMs) / 3_600_000;
    return diffHours > court.cancellation_period;
  }

  async function confirmCancel() {
    if (!cancelTarget) {
      return;
    }
    setCancelling(true);
    setActionError("");
    setSuccess("");
    try {
      await api.cancelBooking(cancelTarget.booking._id);
      if (cancelTarget.type === "weekly") {
        setWeeklyReloadToken((prev) => prev + 1);
      } else {
        setOneOffReloadToken((prev) => prev + 1);
      }
      setSuccess("booking.cancelSuccess");
    } catch (err) {
      const code = getErrorCode(err);
      setActionError(code === "not found" ? "cancel_error" : code);
    } finally {
      setCancelling(false);
      setCancelTarget(null);
    }
  }

  function makeCancelColumn(type: "oneOff" | "weekly"): GridColDef<BookingGridRow> {
    return {
      field: "cancel",
      headerName: t("common.cancel"),
      width: 140,
      sortable: false,
      renderCell: (params) =>
        canCancel(params.row.booking, type) ? (
          <Button
            size="small"
            color="error"
            variant="outlined"
            startIcon={<CancelIcon aria-hidden="true" />}
            onClick={() => setCancelTarget({ booking: params.row.booking, type })}
          >
            {t("common.cancel")}
          </Button>
        ) : null,
    };
  }

  const displayedError = actionError || weeklyError || oneOffError;

  return (
    <Card
      sx={
        isAdmin
          ? {
              display: "flex",
              flexDirection: "column",
              minHeight: FULL_HEIGHT_PAGE_CARD_HEIGHT,
            }
          : {
              display: "flex",
              flexDirection: "column",
              height: RESPONSIVE_DATAGRID_CARD_HEIGHT,
              minHeight: { sm: 520 },
            }
      }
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
          {t("booking.myBookings")}
        </Typography>

        {displayedError && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, displayedError)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t(success)}
          </Alert>
        )}

        {isAdmin ? (
          <Stack spacing={4} sx={{ flex: 1, minHeight: 0 }}>
            <Box component="section" aria-labelledby="weekly-bookings-heading">
              <Typography id="weekly-bookings-heading" variant="h2" sx={{ mb: 1.5 }}>
                {t("booking.myWeeklyBookings")}
              </Typography>
              <Box sx={{ height: 340, width: "100%", display: "flex", flexDirection: "column" }}>
                <BookingsDataGrid
                  query={{
                    my_bookings: true,
                    booking_type: "weekly",
                    exclude_children: true,
                  }}
                  reloadToken={weeklyReloadToken}
                  showCustomer
                  extraColumns={[makeCancelColumn("weekly")]}
                  ariaLabel={t("booking.myWeeklyBookings")}
                  onError={setWeeklyError}
                  onPageLoaded={() => setNowMs(Date.now())}
                />
              </Box>
            </Box>

            <Box
              component="section"
              aria-labelledby="oneoff-bookings-heading"
              sx={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}
            >
              <Typography id="oneoff-bookings-heading" variant="h2" sx={{ mb: 1.5 }}>
                {t("booking.oneOffBookings")}
              </Typography>
              <Box
                sx={{
                  flex: 1,
                  minHeight: 400,
                  width: "100%",
                  position: "relative",
                }}
              >
                <Box
                  sx={{
                    position: "absolute",
                    inset: 0,
                    display: "flex",
                    flexDirection: "column",
                  }}
                >
                  <BookingsDataGrid
                    query={{
                      my_bookings: true,
                      booking_type: "one-off",
                      exclude_children: true,
                    }}
                    reloadToken={oneOffReloadToken}
                    showCustomer
                    extraColumns={[makeCancelColumn("oneOff")]}
                    ariaLabel={t("booking.oneOffBookings")}
                    onError={setOneOffError}
                    onPageLoaded={() => setNowMs(Date.now())}
                  />
                </Box>
              </Box>
            </Box>
          </Stack>
        ) : (
          <Box sx={RESPONSIVE_DATAGRID_CONTAINER_SX}>
            <BookingsDataGrid
              query={{
                my_bookings: true,
                booking_type: "one-off",
                exclude_children: true,
              }}
              reloadToken={oneOffReloadToken}
              extraColumns={[makeCancelColumn("oneOff")]}
              ariaLabel={t("booking.myBookings")}
              onError={setOneOffError}
              onPageLoaded={() => setNowMs(Date.now())}
            />
          </Box>
        )}

        <ConfirmDialog
          open={cancelTarget !== null}
          title={t("booking.cancelBooking")}
          message={t("booking.bookCancelConfirm")}
          confirmLabel={t("booking.cancelBooking")}
          loading={cancelling}
          onConfirm={() => void confirmCancel()}
          onCancel={() => setCancelTarget(null)}
        />
      </CardContent>
    </Card>
  );
}
