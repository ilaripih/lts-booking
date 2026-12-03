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
  Divider,
  FormControlLabel,
  Link as MuiLink,
  Radio,
  RadioGroup,
  Stack,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { useTheme } from "@mui/material/styles";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, useLocation, useNavigate, useParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { translateError, translatePaymentType, type TranslationKey } from "../i18n";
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

const PAYMENT_OPTIONS: PaymentType[] = [
  "not_paid",
  "cash",
  "bank_transfer",
  "mobilepay",
  "game_pass",
];

function DetailRow({
  label,
  labelId,
  children,
}: {
  label: string;
  labelId?: string;
  children: ReactNode;
}) {
  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: { xs: "1fr", sm: "170px minmax(0, 1fr)" },
        gap: { xs: 0.5, sm: 2 },
        py: 1.25,
        alignItems: "baseline",
      }}
    >
      <Typography
        component="dt"
        id={labelId}
        variant="body2"
        sx={{ fontWeight: 700, color: "text.secondary" }}
      >
        {label}
      </Typography>
      <Box component="dd" sx={{ m: 0, minWidth: 0, overflowWrap: "break-word" }}>
        {children}
      </Box>
    </Box>
  );
}

export function EditBookingPage() {
  const { courts, isAdmin } = useApp();
  const { t } = useTranslation();
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down("sm"));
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
  const [success, setSuccess] = useState<TranslationKey | "">("");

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
      setSuccess("booking.bookingInfoSuccess");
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
      setSuccess("booking.bookingDeletionSuccess");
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
          {t("booking.bookingInfo")}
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
        ) : !booking ? (
          <Button
            variant="outlined"
            startIcon={<CloseIcon aria-hidden="true" />}
            onClick={handleClose}
          >
            {t("common.close")}
          </Button>
        ) : (
          <Stack spacing={3}>
            <Box component="dl" sx={{ m: 0 }}>
              <DetailRow label={t("common.date")}>
                <Typography variant="body2">{formatBookingTimes(booking)}</Typography>
              </DetailRow>
              <Divider />

              {isRecurringBooking(booking) && (
                <>
                  <DetailRow label={t("booking.lastDay")}>
                    <DatePicker
                      label={t("booking.lastDay")}
                      value={expiresAtStr ? parseDateStr(expiresAtStr) : null}
                      onChange={handleExpiresChange}
                      format="DD.MM.YYYY"
                      disabled={!isAdmin || saving || deleted}
                      slotProps={{
                        field: { clearable: isAdmin && !saving && !deleted },
                        textField: { size: "small", sx: { width: { xs: "100%", sm: 220 } } },
                      }}
                    />
                  </DetailRow>
                  <Divider />
                </>
              )}

              <DetailRow label={t("common.createdAt")}>
                <Typography variant="body2">{formatDateTimeFi(booking.created_at)}</Typography>
              </DetailRow>
              <Divider />

              <DetailRow label={t("common.court")}>
                <Typography variant="body2">{courtName}</Typography>
              </DetailRow>
              <Divider />

              <DetailRow label={t("common.customer")}>
                <Typography variant="body2">
                  {booking.title} (
                  {booking.user_deleted ? (
                    <>
                      {t("booking.bookedByDeletedUser")} {booking.username ?? ""}
                    </>
                  ) : (
                    <>
                      {t("booking.bookedBy")}{" "}
                      {isAdmin && booking.username ? (
                        <MuiLink component={RouterLink} to={`/user/${booking.username}`}>
                          {booking.username}
                        </MuiLink>
                      ) : (
                        (booking.username ?? "")
                      )}
                    </>
                  )}
                  )
                </Typography>
              </DetailRow>
              <Divider />

              {booking.paid_at && (
                <>
                  <DetailRow label={t("common.paidAt")}>
                    <Typography variant="body2">{formatDateTimeFi(booking.paid_at)}</Typography>
                  </DetailRow>
                  <Divider />
                </>
              )}

              <DetailRow label={t("common.paymentType")} labelId="booking-payment-type-label">
                <RadioGroup
                  row={!isMobile}
                  aria-labelledby="booking-payment-type-label"
                  value={paymentType}
                  onChange={(e) => setPaymentType(e.target.value)}
                >
                  {PAYMENT_OPTIONS.map((opt) => (
                    <FormControlLabel
                      key={opt}
                      value={opt}
                      control={<Radio size="small" />}
                      label={translatePaymentType(t, opt)}
                      disabled={!isAdmin || saving || deleted}
                    />
                  ))}
                </RadioGroup>
              </DetailRow>
              <Divider />

              <DetailRow label={t("common.extraInfo")}>
                <Typography variant="body2" sx={{ whiteSpace: "pre-wrap" }}>
                  {booking.extra_info || "—"}
                </Typography>
              </DetailRow>
            </Box>

            <Stack direction="row" spacing={1.5} useFlexGap sx={{ flexWrap: "wrap" }}>
              {isAdmin && !deleted && (
                <Button
                  variant="contained"
                  startIcon={<SaveIcon aria-hidden="true" />}
                  disabled={saving}
                  onClick={() => void handleSave()}
                >
                  {t("common.save")}
                </Button>
              )}
              {canCancelBooking() && (
                <Button
                  variant="contained"
                  color="error"
                  startIcon={<DeleteIcon aria-hidden="true" />}
                  disabled={saving || deleting}
                  onClick={() => setConfirmOpen(true)}
                >
                  {t("booking.deleteBooking")}
                </Button>
              )}
              <Button
                variant="outlined"
                startIcon={<CloseIcon aria-hidden="true" />}
                onClick={handleClose}
              >
                {t("common.close")}
              </Button>
            </Stack>
          </Stack>
        )}

        <ConfirmDialog
          open={confirmOpen}
          title={t("booking.deleteBooking")}
          message={t("booking.deleteBookingConfirm")}
          confirmLabel={t("booking.deleteBooking")}
          loading={deleting}
          onConfirm={() => void handleDelete()}
          onCancel={() => setConfirmOpen(false)}
        />
      </CardContent>
    </Card>
  );
}
