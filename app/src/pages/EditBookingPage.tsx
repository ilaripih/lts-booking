import CloseIcon from "@mui/icons-material/Close";
import DeleteIcon from "@mui/icons-material/Delete";
import SaveIcon from "@mui/icons-material/Save";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  FormControlLabel,
  Link as MuiLink,
  Radio,
  RadioGroup,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableRow,
  Typography,
} from "@mui/material";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useState } from "react";
import { Link as RouterLink, useLocation, useNavigate, useParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { t } from "../i18n/localize";
import type { Booking, PaymentType } from "../types/api";
import { buildCalendarUrl, getReturnTo } from "../utils/calendarNavigation";
import {
  formatBookingTimes,
  formatDateStr,
  formatDateTimeFi,
  formatIsoToPickerDate,
  isRecurringBooking,
  parseDateStr,
} from "../utils/dateTime";

const PAYMENT_OPTIONS: { value: PaymentType; labelKey: string }[] = [
  { value: "not_paid", labelKey: "not_paid" },
  { value: "cash", labelKey: "cash" },
  { value: "bank_transfer", labelKey: "bank_transfer" },
  { value: "mobilepay", labelKey: "mobilepay" },
  { value: "game_pass", labelKey: "game_pass" },
];

export function EditBookingPage() {
  const { courts, isAdmin } = useApp();
  const location = useLocation();
  const navigate = useNavigate();
  const params = useParams<{ bookingId: string }>();
  const bookingId = params.bookingId ?? "";

  const [booking, setBooking] = useState<Booking | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [paymentType, setPaymentType] = useState<string>("not_paid");
  const [expiresAtStr, setExpiresAtStr] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleted, setDeleted] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    if (!bookingId) {
      return undefined;
    }

    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      setSuccess("");
      setDeleted(false);
      try {
        const data = await api.getBooking(bookingId);
        if (active) {
          setBooking(data);
          setNowMs(Date.now());
          setPaymentType(data.payment_type || "not_paid");
          setExpiresAtStr(formatIsoToPickerDate(data.expires_at));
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
  }, [bookingId]);

  const court = booking ? courts.find((c) => c._id === booking.court_id) : undefined;
  const courtName = court?.name ?? "?";

  function canCancelBooking(): boolean {
    if (!booking || deleted) {
      return false;
    }
    if (isAdmin) {
      return true;
    }
    if (!court) {
      return false;
    }
    const beginMs = new Date(booking.begin).getTime();
    const diffHours = (beginMs - nowMs) / 3_600_000;
    return diffHours > court.cancellation_period;
  }

  async function handleSave() {
    if (!booking) {
      return;
    }
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      await api.setBookingPayment({
        _id: booking._id,
        payment_type: paymentType,
        expires_at: expiresAtStr,
      });
      const refreshed = await api.getBooking(booking._id);
      setBooking(refreshed);
      setPaymentType(refreshed.payment_type || "not_paid");
      setExpiresAtStr(formatIsoToPickerDate(refreshed.expires_at));
      setSuccess("booking_info_success");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete() {
    if (!booking) {
      return;
    }
    setDeleting(true);
    setError("");
    setSuccess("");
    try {
      await api.cancelBooking(booking._id);
      setDeleted(true);
      setConfirmOpen(false);
      setSuccess("booking_deletion_success");
    } catch (err) {
      setError(getErrorCode(err));
      setConfirmOpen(false);
    } finally {
      setDeleting(false);
    }
  }

  function handleExpiresChange(value: Dayjs | null) {
    if (!value) {
      setExpiresAtStr("");
      return;
    }
    if (value.isValid()) {
      setExpiresAtStr(formatDateStr(value));
    }
  }

  function handleClose() {
    const returnTo = getReturnTo(location.state);
    if (returnTo) {
      void navigate(returnTo);
      return;
    }
    if (location.key !== "default") {
      void navigate(-1);
      return;
    }
    const fallbackDate =
      booking && !isRecurringBooking(booking) ? formatIsoToPickerDate(booking.begin) : undefined;
    void navigate(buildCalendarUrl({ date: fallbackDate }));
  }

  return (
    <Card sx={{ maxWidth: 720, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("booking_info")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {t(error)}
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
        ) : !booking ? (
          <Button variant="outlined" startIcon={<CloseIcon />} onClick={handleClose}>
            {t("close")}
          </Button>
        ) : (
          <Stack spacing={3}>
            <Table size="small">
              <TableBody>
                <TableRow>
                  <TableCell sx={{ fontWeight: 700, width: 160, pl: 0 }}>{t("date")}</TableCell>
                  <TableCell>{formatBookingTimes(booking)}</TableCell>
                </TableRow>
                {isRecurringBooking(booking) && (
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("last_day")}</TableCell>
                    <TableCell>
                      <DatePicker
                        label={t("date")}
                        value={expiresAtStr ? parseDateStr(expiresAtStr) : null}
                        onChange={handleExpiresChange}
                        format="DD.MM.YYYY"
                        disabled={!isAdmin || saving || deleted}
                        slotProps={{
                          field: { clearable: isAdmin && !saving && !deleted },
                          textField: { size: "small", sx: { width: 210 } },
                        }}
                      />
                    </TableCell>
                  </TableRow>
                )}
                <TableRow>
                  <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("created_at")}</TableCell>
                  <TableCell>{formatDateTimeFi(booking.created_at)}</TableCell>
                </TableRow>
                <TableRow>
                  <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("court")}</TableCell>
                  <TableCell>{courtName}</TableCell>
                </TableRow>
                <TableRow>
                  <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("customer")}</TableCell>
                  <TableCell>
                    {booking.title} ({t("booked_by")}{" "}
                    {isAdmin && booking.username ? (
                      <MuiLink component={RouterLink} to={`/user/${booking.username}`}>
                        {booking.username}
                      </MuiLink>
                    ) : (
                      (booking.username ?? "")
                    )}
                    )
                  </TableCell>
                </TableRow>
                {booking.paid_at && (
                  <TableRow>
                    <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("paid_at")}</TableCell>
                    <TableCell>{formatDateTimeFi(booking.paid_at)}</TableCell>
                  </TableRow>
                )}
                <TableRow>
                  <TableCell sx={{ fontWeight: 700, pl: 0, verticalAlign: "top", pt: 1.5 }}>
                    {t("payment_type")}
                  </TableCell>
                  <TableCell>
                    <RadioGroup
                      row
                      value={paymentType}
                      onChange={(e) => setPaymentType(e.target.value)}
                    >
                      {PAYMENT_OPTIONS.map((opt) => (
                        <FormControlLabel
                          key={opt.value}
                          value={opt.value}
                          control={<Radio size="small" />}
                          label={t(opt.labelKey)}
                          disabled={!isAdmin || saving || deleted}
                        />
                      ))}
                    </RadioGroup>
                  </TableCell>
                </TableRow>
                <TableRow>
                  <TableCell sx={{ fontWeight: 700, pl: 0 }}>{t("extra_info")}</TableCell>
                  <TableCell sx={{ whiteSpace: "pre-wrap" }}>{booking.extra_info || "—"}</TableCell>
                </TableRow>
              </TableBody>
            </Table>

            <Stack direction="row" spacing={1.5} sx={{ flexWrap: "wrap", gap: 1 }}>
              {isAdmin && !deleted && (
                <Button
                  variant="contained"
                  startIcon={<SaveIcon />}
                  disabled={saving}
                  onClick={() => void handleSave()}
                >
                  {t("save")}
                </Button>
              )}
              {canCancelBooking() && (
                <Button
                  variant="contained"
                  color="error"
                  startIcon={<DeleteIcon />}
                  disabled={saving || deleting}
                  onClick={() => setConfirmOpen(true)}
                >
                  {t("delete_booking")}
                </Button>
              )}
              <Button variant="outlined" startIcon={<CloseIcon />} onClick={handleClose}>
                {t("close")}
              </Button>
            </Stack>
          </Stack>
        )}

        <ConfirmDialog
          open={confirmOpen}
          title={t("delete_booking")}
          message={t("delete_booking_confirm")}
          confirmLabel={t("delete_booking")}
          loading={deleting}
          onConfirm={() => void handleDelete()}
          onCancel={() => setConfirmOpen(false)}
        />
      </CardContent>
    </Card>
  );
}
