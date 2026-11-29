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
          <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress />
          </Box>
        ) : !user ? (
          <Typography color="text.secondary">{t("errors.not_found")}</Typography>
        ) : (
          <Stack spacing={4}>
            <Box>
              <Typography variant="h1" sx={{ mb: 2 }}>
                {t("user.userDetails")}
              </Typography>

              <Table size="small" sx={{ maxWidth: 560, mb: 2.5 }}>
                <TableBody>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, width: 180, pl: 0 }}>
                      {t("common.username")}
                    </TableCell>
                    <TableCell>{user.username}</TableCell>
                  </TableRow>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("common.name")}</TableCell>
                    <TableCell>{user.name || "—"}</TableCell>
                  </TableRow>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("common.email")}</TableCell>
                    <TableCell>{user.email || "—"}</TableCell>
                  </TableRow>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("user.streetAddress")}</TableCell>
                    <TableCell>{user.street_address || "—"}</TableCell>
                  </TableRow>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("user.postalCode")}</TableCell>
                    <TableCell>{user.postal_code || "—"}</TableCell>
                  </TableRow>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("user.phoneNumber")}</TableCell>
                    <TableCell>{user.phone_number || "—"}</TableCell>
                  </TableRow>
                  {user.custom.map((item) => (
                    <TableRow key={item.name}>
                      <TableCell sx={{ fontWeight: 700, pl: 0 }}>{item.name}</TableCell>
                      <TableCell>{item.value || "—"}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>

              {!deleted && (
                <Stack direction="row" spacing={1.5} sx={{ flexWrap: "wrap", gap: 1 }}>
                  <Button
                    component={RouterLink}
                    to={`/settings/${user.username}`}
                    variant="contained"
                    startIcon={<EditIcon />}
                    disabled={busy}
                  >
                    {t("user.editUserDetails")}
                  </Button>
                  <Button
                    variant="outlined"
                    startIcon={<LockResetIcon />}
                    disabled={busy}
                    onClick={() => setResetConfirmOpen(true)}
                  >
                    {t("user.resetPassword")}
                  </Button>
                  <Button
                    variant="contained"
                    color="error"
                    startIcon={<DeleteIcon />}
                    disabled={busy}
                    onClick={() => setDeleteConfirmOpen(true)}
                  >
                    {t("user.deleteUser")}
                  </Button>
                </Stack>
              )}
            </Box>

            <Box>
              <Typography variant="h2" sx={{ mb: 2 }}>
                {t("booking.bookings")}
              </Typography>
              {bookings.length === 0 ? (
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
                        {isAdminUser && (
                          <TableCell sx={{ fontWeight: 700 }}>{t("common.customer")}</TableCell>
                        )}
                        <TableCell sx={{ fontWeight: 700 }}>{t("common.paidAt")}</TableCell>
                        <TableCell sx={{ fontWeight: 700 }}>{t("common.paymentType")}</TableCell>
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
