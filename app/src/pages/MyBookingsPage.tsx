import CancelIcon from "@mui/icons-material/Cancel";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Link as MuiLink,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { useTheme } from "@mui/material/styles";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";
import { api, getErrorCode } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import type { Booking } from "../types/api";
import { formatBookingTimes } from "../utils/dateTime";

interface CancelTarget {
  booking: Booking;
  type: "oneOff" | "weekly";
}

export function MyBookingsPage() {
  const { courts, isAdmin } = useApp();
  const { t } = useTranslation();
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down("sm"));

  const [oneOffBookings, setOneOffBookings] = useState<Booking[]>([]);
  const [weeklyBookings, setWeeklyBookings] = useState<Booking[]>([]);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [loading, setLoading] = useState(true);
  const [cancelling, setCancelling] = useState(false);
  const [cancelTarget, setCancelTarget] = useState<CancelTarget | null>(null);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const oneOffPromise = api.getBookings({
          date_begin: "2017-06-01",
          date_end: "2099-06-01",
          my_bookings: true,
          sort_desc: true,
          booking_type: "one-off",
        });
        const weeklyPromise = isAdmin
          ? api.getBookings({
              date_begin: "2017-06-01",
              date_end: "2099-06-01",
              my_bookings: true,
              sort_desc: true,
              booking_type: "weekly",
            })
          : Promise.resolve<Booking[]>([]);

        const [oneOff, weekly] = await Promise.all([oneOffPromise, weeklyPromise]);
        if (active) {
          setNowMs(Date.now());
          setOneOffBookings(oneOff.filter((b) => !b.parent));
          setWeeklyBookings(weekly.filter((b) => !b.parent));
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
  }, [isAdmin]);

  function getCourtName(courtId: string): string {
    return courts.find((c) => c._id === courtId)?.name ?? "?";
  }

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
    setError("");
    setSuccess("");
    try {
      await api.cancelBooking(cancelTarget.booking._id);
      if (cancelTarget.type === "weekly") {
        setWeeklyBookings((prev) => prev.filter((b) => b._id !== cancelTarget.booking._id));
      } else {
        setOneOffBookings((prev) => prev.filter((b) => b._id !== cancelTarget.booking._id));
      }
      setSuccess("booking.cancelSuccess");
    } catch (err) {
      const code = getErrorCode(err);
      setError(code === "not found" ? "cancel_error" : code);
    } finally {
      setCancelling(false);
      setCancelTarget(null);
    }
  }

  function renderBookingList(
    bookings: Booking[],
    type: "oneOff" | "weekly",
    showCustomer: boolean,
  ) {
    if (bookings.length === 0) {
      return <Typography color="text.secondary">{t("booking.noBookings")}</Typography>;
    }

    if (isMobile) {
      return (
        <Stack spacing={1.5}>
          {bookings.map((booking) => (
            <Paper key={booking._id} variant="outlined" sx={{ p: 1.75, borderRadius: 1.5 }}>
              <Stack spacing={1}>
                <MuiLink
                  component={RouterLink}
                  to={`/edit-booking/${booking._id}`}
                  sx={{ fontWeight: 600, fontSize: "0.95rem" }}
                >
                  {formatBookingTimes(booking)}
                </MuiLink>
                <Typography variant="body2" color="text.primary">
                  <Box component="span" sx={{ color: "text.secondary", fontWeight: 500 }}>
                    {t("common.court")}:{" "}
                  </Box>
                  {getCourtName(booking.court_id)}
                </Typography>
                {showCustomer && (
                  <Typography variant="body2" color="text.primary">
                    <Box component="span" sx={{ color: "text.secondary", fontWeight: 500 }}>
                      {t("common.customer")}:{" "}
                    </Box>
                    {booking.title}
                  </Typography>
                )}
                {canCancel(booking, type) && (
                  <Box sx={{ pt: 0.5 }}>
                    <Button
                      size="small"
                      color="error"
                      variant="outlined"
                      startIcon={<CancelIcon aria-hidden="true" />}
                      onClick={() => setCancelTarget({ booking, type })}
                    >
                      {t("common.cancel")}
                    </Button>
                  </Box>
                )}
              </Stack>
            </Paper>
          ))}
        </Stack>
      );
    }

    return (
      <TableContainer
        sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5, overflowX: "auto" }}
      >
        <Table size="small">
          <TableHead>
            <TableRow sx={{ bgcolor: "action.hover" }}>
              <TableCell component="th" scope="col" sx={{ fontWeight: 700 }}>
                {t("common.time")}
              </TableCell>
              <TableCell component="th" scope="col" sx={{ fontWeight: 700 }}>
                {t("common.court")}
              </TableCell>
              {showCustomer && (
                <TableCell component="th" scope="col" sx={{ fontWeight: 700 }}>
                  {t("common.customer")}
                </TableCell>
              )}
              <TableCell component="th" scope="col" sx={{ fontWeight: 700, width: 140 }}>
                {t("common.cancel")}
              </TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {bookings.map((booking) => (
              <TableRow key={booking._id} hover>
                <TableCell>
                  <MuiLink component={RouterLink} to={`/edit-booking/${booking._id}`}>
                    {formatBookingTimes(booking)}
                  </MuiLink>
                </TableCell>
                <TableCell>{getCourtName(booking.court_id)}</TableCell>
                {showCustomer && <TableCell>{booking.title}</TableCell>}
                <TableCell>
                  {canCancel(booking, type) && (
                    <Button
                      size="small"
                      color="error"
                      variant="outlined"
                      startIcon={<CancelIcon aria-hidden="true" />}
                      onClick={() => setCancelTarget({ booking, type })}
                    >
                      {t("common.cancel")}
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
    );
  }

  return (
    <Card>
      <CardContent sx={{ p: { xs: 2, sm: 3 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("booking.myBookings")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t(success)}
          </Alert>
        )}

        {loading ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : (
          <Stack spacing={4}>
            {isAdmin && (
              <Box component="section" aria-labelledby="weekly-bookings-heading">
                <Typography id="weekly-bookings-heading" variant="h2" sx={{ mb: 1.5 }}>
                  {t("booking.myWeeklyBookings")}
                </Typography>
                {renderBookingList(weeklyBookings, "weekly", true)}
              </Box>
            )}

            <Box
              component="section"
              aria-labelledby={isAdmin ? "oneoff-bookings-heading" : undefined}
            >
              {isAdmin && (
                <Typography id="oneoff-bookings-heading" variant="h2" sx={{ mb: 1.5 }}>
                  {t("booking.oneOffBookings")}
                </Typography>
              )}
              {renderBookingList(oneOffBookings, "oneOff", isAdmin)}
            </Box>
          </Stack>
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
