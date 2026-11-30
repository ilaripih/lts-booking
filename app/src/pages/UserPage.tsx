import DeleteIcon from "@mui/icons-material/Delete";
import EditIcon from "@mui/icons-material/Edit";
import LockResetIcon from "@mui/icons-material/LockReset";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Divider,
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
import { Link as RouterLink, useParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { translateError, translatePaymentType } from "../i18n";
import type { Booking, User } from "../types/api";
import { formatBookingTimes, formatDateTimeFi } from "../utils/dateTime";

type UserPageSuccess = { kind: "passwordReset"; password: string } | { kind: "deleted" } | null;

function generateRandomPassword(length = 10): string {
  const chars = "abcdefghijkmnpqrstuvwxyz23456789";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => chars[b % chars.length]).join("");
}

export function UserPage() {
  const { courts } = useApp();
  const { t } = useTranslation();
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down("sm"));
  const params = useParams<{ username: string }>();
  const username = params.username ?? "";

  const [user, setUser] = useState<User | null>(null);
  const [bookings, setBookings] = useState<Booking[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<UserPageSuccess>(null);
  const [deleted, setDeleted] = useState(false);

  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!username) {
      return undefined;
    }

    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      setSuccess(null);
      setDeleted(false);
      try {
        const [userData, bookingsData] = await Promise.all([
          api.getUser(username),
          api.getBookings({
            username,
            date_begin: "2017-06-01",
            date_end: "2099-06-01",
            sort_desc: true,
          }),
        ]);
        if (active) {
          setUser(userData);
          setBookings(bookingsData.filter((b) => !b.parent));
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
  }, [username]);

  function getCourtName(courtId: string): string {
    return courts.find((c) => c._id === courtId)?.name ?? "?";
  }

  async function handleResetPassword() {
    if (!user) {
      return;
    }
    setBusy(true);
    setError("");
    setSuccess(null);
    const newPassword = generateRandomPassword(10);
    try {
      await api.updateUserPassword({
        username: user.username,
        new_password: newPassword,
      });
      setSuccess({ kind: "passwordReset", password: newPassword });
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setBusy(false);
      setResetConfirmOpen(false);
    }
  }

  async function handleDeleteUser() {
    if (!user) {
      return;
    }
    setBusy(true);
    setError("");
    setSuccess(null);
    try {
      await api.deleteUser(user.username);
      setDeleted(true);
      setSuccess({ kind: "deleted" });
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setBusy(false);
      setDeleteConfirmOpen(false);
    }
  }

  const isAdminUser = user?.level === "admin";
  const successMessage =
    success?.kind === "passwordReset"
      ? `${t("auth.newPassword")}: ${success.password}`
      : success?.kind === "deleted"
        ? t("user.deleteUserSuccess")
        : "";

  const detailItems = user
    ? [
        { label: t("common.username"), value: user.username },
        { label: t("common.name"), value: user.name || "—" },
        { label: t("common.email"), value: user.email || "—" },
        { label: t("user.streetAddress"), value: user.street_address || "—" },
        { label: t("user.postalCode"), value: user.postal_code || "—" },
        { label: t("user.phoneNumber"), value: user.phone_number || "—" },
        ...user.custom.map((item) => ({ label: item.name, value: item.value || "—" })),
      ]
    : [];

  return (
    <Card>
      <CardContent sx={{ p: { xs: 2, sm: 3.5 } }}>
        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}
        {successMessage && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {successMessage}
          </Alert>
        )}

        {loading ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : !user ? (
          <Typography color="text.secondary">{t("errors.not_found")}</Typography>
        ) : (
          <Stack spacing={4}>
            <Box component="section" aria-labelledby="user-details-heading">
              <Typography id="user-details-heading" variant="h1" sx={{ mb: 2 }}>
                {t("user.userDetails")}
              </Typography>

              <Box component="dl" sx={{ m: 0, maxWidth: 580, mb: 2.5 }}>
                {detailItems.map((item, idx) => (
                  <Box key={item.label}>
                    {idx > 0 && <Divider />}
                    <Box
                      sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", sm: "180px minmax(0, 1fr)" },
                        gap: { xs: 0.25, sm: 2 },
                        py: 1,
                      }}
                    >
                      <Typography
                        component="dt"
                        variant="body2"
                        sx={{ fontWeight: 700, color: "text.secondary" }}
                      >
                        {item.label}
                      </Typography>
                      <Typography
                        component="dd"
                        variant="body2"
                        sx={{ m: 0, overflowWrap: "break-word" }}
                      >
                        {item.value}
                      </Typography>
                    </Box>
                  </Box>
                ))}
              </Box>

              {!deleted && (
                <Stack direction="row" spacing={1.25} useFlexGap sx={{ flexWrap: "wrap" }}>
                  <Button
                    component={RouterLink}
                    to={`/settings/${user.username}`}
                    variant="contained"
                    startIcon={<EditIcon aria-hidden="true" />}
                    disabled={busy}
                  >
                    {t("user.editUserDetails")}
                  </Button>
                  <Button
                    variant="outlined"
                    startIcon={<LockResetIcon aria-hidden="true" />}
                    disabled={busy}
                    onClick={() => setResetConfirmOpen(true)}
                  >
                    {t("user.resetPassword")}
                  </Button>
                  <Button
                    variant="contained"
                    color="error"
                    startIcon={<DeleteIcon aria-hidden="true" />}
                    disabled={busy}
                    onClick={() => setDeleteConfirmOpen(true)}
                  >
                    {t("user.deleteUser")}
                  </Button>
                </Stack>
              )}
            </Box>

            <Box component="section" aria-labelledby="user-bookings-heading">
              <Typography id="user-bookings-heading" variant="h2" sx={{ mb: 2 }}>
                {t("booking.bookings")}
              </Typography>
              {bookings.length === 0 ? (
                <Typography color="text.secondary">{t("booking.noBookings")}</Typography>
              ) : isMobile ? (
                <Stack spacing={1.5}>
                  {bookings.map((booking) => (
                    <Paper key={booking._id} variant="outlined" sx={{ p: 1.75, borderRadius: 1.5 }}>
                      <Stack spacing={0.75}>
                        <MuiLink
                          component={RouterLink}
                          to={`/edit-booking/${booking._id}`}
                          sx={{ fontWeight: 600 }}
                        >
                          {formatBookingTimes(booking)}
                        </MuiLink>
                        <Typography variant="body2">
                          <Box component="span" sx={{ color: "text.secondary", fontWeight: 500 }}>
                            {t("common.court")}:{" "}
                          </Box>
                          {getCourtName(booking.court_id)}
                        </Typography>
                        {isAdminUser && (
                          <Typography variant="body2">
                            <Box component="span" sx={{ color: "text.secondary", fontWeight: 500 }}>
                              {t("common.customer")}:{" "}
                            </Box>
                            {booking.title}
                          </Typography>
                        )}
                        <Typography variant="body2">
                          <Box component="span" sx={{ color: "text.secondary", fontWeight: 500 }}>
                            {t("common.paymentType")}:{" "}
                          </Box>
                          {translatePaymentType(t, booking.payment_type) || "—"}
                        </Typography>
                        {booking.paid_at && (
                          <Typography variant="body2">
                            <Box component="span" sx={{ color: "text.secondary", fontWeight: 500 }}>
                              {t("common.paidAt")}:{" "}
                            </Box>
                            {formatDateTimeFi(booking.paid_at)}
                          </Typography>
                        )}
                      </Stack>
                    </Paper>
                  ))}
                </Stack>
              ) : (
                <TableContainer
                  sx={{
                    border: "1px solid",
                    borderColor: "divider",
                    borderRadius: 1.5,
                    overflowX: "auto",
                  }}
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
                        {isAdminUser && (
                          <TableCell component="th" scope="col" sx={{ fontWeight: 700 }}>
                            {t("common.customer")}
                          </TableCell>
                        )}
                        <TableCell component="th" scope="col" sx={{ fontWeight: 700 }}>
                          {t("common.paidAt")}
                        </TableCell>
                        <TableCell component="th" scope="col" sx={{ fontWeight: 700 }}>
                          {t("common.paymentType")}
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
                          {isAdminUser && <TableCell>{booking.title}</TableCell>}
                          <TableCell>{formatDateTimeFi(booking.paid_at)}</TableCell>
                          <TableCell>{translatePaymentType(t, booking.payment_type)}</TableCell>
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
          open={resetConfirmOpen}
          title={t("user.resetPassword")}
          message={t("user.confirmResetUserPassword")}
          confirmLabel={t("user.resetPassword")}
          confirmColor="warning"
          loading={busy}
          onConfirm={() => void handleResetPassword()}
          onCancel={() => setResetConfirmOpen(false)}
        />

        <ConfirmDialog
          open={deleteConfirmOpen}
          title={t("user.deleteUser")}
          message={t("user.confirmDeleteUser")}
          confirmLabel={t("user.deleteUser")}
          confirmColor="error"
          loading={busy}
          onConfirm={() => void handleDeleteUser()}
          onCancel={() => setDeleteConfirmOpen(false)}
        />
      </CardContent>
    </Card>
  );
}
