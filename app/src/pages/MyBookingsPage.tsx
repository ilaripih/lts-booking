import CancelIcon from "@mui/icons-material/Cancel";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Link as MuiLink,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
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

  return (
    <Card>
      <CardContent sx={{ p: { xs: 2, sm: 3 } }}>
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
          <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress />
          </Box>
        ) : (
          <Stack spacing={4}>
            {isAdmin && (
              <Box>
                <Typography variant="h1" sx={{ mb: 2 }}>
                  {t("booking.myWeeklyBookings")}
                </Typography>
                {weeklyBookings.length === 0 ? (
                  <Typography color="text.secondary">{t("booking.noBookings")}</Typography>
                ) : (
                  <TableContainer
                    sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5 }}
                  >
                    <Table size="small">
                      <TableHead>
                        <TableRow sx={{ bgcolor: "action.hover" }}>
                          <TableCell sx={{ fontWeight: 700 }}>{t("common.time")}</TableCell>
                          <TableCell sx={{ fontWeight: 700 }}>{t("common.court")}</TableCell>
                          <TableCell sx={{ fontWeight: 700 }}>{t("common.customer")}</TableCell>
                          <TableCell sx={{ fontWeight: 700, width: 130 }}>
                            {t("common.cancel")}
                          </TableCell>
                        </TableRow>
                      </TableHead>
                      <TableBody>
                        {weeklyBookings.map((booking) => (
                          <TableRow key={booking._id} hover>
                            <TableCell>
                              <MuiLink component={RouterLink} to={`/edit-booking/${booking._id}`}>
                                {formatBookingTimes(booking)}
                              </MuiLink>
                            </TableCell>
                            <TableCell>{getCourtName(booking.court_id)}</TableCell>
                            <TableCell>{booking.title}</TableCell>
                            <TableCell>
                              {canCancel(booking, "weekly") && (
                                <Button
                                  size="small"
                                  color="error"
                                  variant="outlined"
                                  startIcon={<CancelIcon />}
                                  onClick={() => setCancelTarget({ booking, type: "weekly" })}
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
                )}
              </Box>
            )}

            <Box>
              <Typography variant="h1" sx={{ mb: 2 }}>
                {t("booking.myBookings")}
              </Typography>
              {oneOffBookings.length === 0 ? (
                <Typography color="text.secondary">{t("booking.noBookings")}</Typography>
              ) : (
                <TableContainer
                  sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5 }}
                >
                  <Table size="small">
                    <TableHead>
                      <TableRow sx={{ bgcolor: "action.hover" }}>
                        <TableCell sx={{ fontWeight: 700 }}>{t("common.time")}</TableCell>
                        <TableCell sx={{ fontWeight: 700 }}>{t("common.court")}</TableCell>
                        {isAdmin && (
                          <TableCell sx={{ fontWeight: 700 }}>{t("common.customer")}</TableCell>
                        )}
                        <TableCell sx={{ fontWeight: 700, width: 130 }}>
                          {t("common.cancel")}
                        </TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {oneOffBookings.map((booking) => (
                        <TableRow key={booking._id} hover>
                          <TableCell>
                            <MuiLink component={RouterLink} to={`/edit-booking/${booking._id}`}>
                              {formatBookingTimes(booking)}
                            </MuiLink>
                          </TableCell>
                          <TableCell>{getCourtName(booking.court_id)}</TableCell>
                          {isAdmin && <TableCell>{booking.title}</TableCell>}
                          <TableCell>
                            {canCancel(booking, "oneOff") && (
                              <Button
                                size="small"
                                color="error"
                                variant="outlined"
                                startIcon={<CancelIcon />}
                                onClick={() => setCancelTarget({ booking, type: "oneOff" })}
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
              )}
            </Box>
          </Stack>
        )}

        <ConfirmDialog
          open={cancelTarget !== null}
          title={t("common.cancel")}
          message={t("booking.bookCancelConfirm")}
          confirmLabel={t("common.cancel")}
          loading={cancelling}
          onConfirm={() => void confirmCancel()}
          onCancel={() => setCancelTarget(null)}
        />
      </CardContent>
    </Card>
  );
}
