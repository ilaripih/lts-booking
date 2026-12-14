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
  Radio,
  RadioGroup,
  Stack,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { useTheme } from "@mui/material/styles";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import { useCanGoBack, useNavigate, useParams, useRouter, useSearch } from "@tanstack/react-router";
import type { Dayjs } from "dayjs";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode } from "../api/client";
import {
  useBookingQuery,
  useCancelBookingMutation,
  useSetBookingPaymentMutation,
} from "../api/queries/bookings";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DatePickerLocalizationProvider } from "../components/DatePickerLocalizationProvider";
import { RouterMuiLink } from "../components/RouterLinks";
import { useApp } from "../context/AppContext";
import { translateError, translatePaymentType, type TranslationKey } from "../i18n";
import type { PaymentType } from "../types/api";
import {
  formatBookingTimes,
  formatDateStr,
  formatDateTimeFi,
  formatIsoToPickerDate,
  getHelsinkiTodayStr,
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
  const { bookingId } = useParams({ from: "/edit-booking/$bookingId" });
  return <EditBookingContent key={bookingId} bookingId={bookingId} />;
}

function EditBookingContent({ bookingId }: { bookingId: string }) {
  const { courts, isAdmin } = useApp();
  const { t } = useTranslation();
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down("sm"));
  const { returnTo } = useSearch({ from: "/edit-booking/$bookingId" });
  const canGoBack = useCanGoBack();
  const router = useRouter();
  const navigate = useNavigate();

  const [nowMs] = useState<number>(() => Date.now());
  const [draftPaymentType, setDraftPaymentType] = useState<string | null>(null);
  const [draftExpiresAtStr, setDraftExpiresAtStr] = useState<string | null>(null);
  const [deleted, setDeleted] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [actionError, setActionError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const bookingQuery = useBookingQuery(bookingId, Boolean(bookingId) && !deleted);
  const setBookingPaymentMutation = useSetBookingPaymentMutation();
  const cancelBookingMutation = useCancelBookingMutation();

  const booking = bookingQuery.data ?? null;
  const loading = Boolean(bookingId) && bookingQuery.isPending;
  const saving = setBookingPaymentMutation.isPending;
  const deleting = cancelBookingMutation.isPending;
  const paymentType = draftPaymentType ?? (booking?.payment_type || "not_paid");
  const expiresAtStr =
    draftExpiresAtStr ?? (booking ? formatIsoToPickerDate(booking.expires_at) : "");
  const displayedError =
    actionError || (bookingQuery.error ? getErrorCode(bookingQuery.error) : "");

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
    setActionError("");
    setSuccess("");
    try {
      await setBookingPaymentMutation.mutateAsync({
        _id: booking._id,
        payment_type: paymentType,
        expires_at: expiresAtStr,
      });
      setDraftPaymentType(null);
      setDraftExpiresAtStr(null);
      setSuccess("booking.bookingInfoSuccess");
    } catch (err) {
      setActionError(getErrorCode(err));
    }
  }

  async function handleDelete() {
    if (!booking) {
      return;
    }
    setActionError("");
    setSuccess("");
    try {
      await cancelBookingMutation.mutateAsync({ id: booking._id });
      setDeleted(true);
      setConfirmOpen(false);
      setSuccess("booking.bookingDeletionSuccess");
    } catch (err) {
      setActionError(getErrorCode(err));
      setConfirmOpen(false);
    }
  }

  function handleExpiresChange(value: Dayjs | null) {
    if (!value) {
      setDraftExpiresAtStr("");
      return;
    }
    if (value.isValid()) {
      setDraftExpiresAtStr(formatDateStr(value));
    }
  }

  function handleClose() {
    if (returnTo) {
      void navigate({ href: returnTo });
      return;
    }
    if (canGoBack) {
      router.history.back();
      return;
    }
    const fallbackDate =
      booking && !isRecurringBooking(booking) ? formatIsoToPickerDate(booking.begin) : undefined;
    const todayStr = getHelsinkiTodayStr();
    void navigate({
      to: "/calendar",
      search: fallbackDate && fallbackDate !== todayStr ? { date: fallbackDate } : {},
    });
  }

  return (
    <Card sx={{ maxWidth: 720, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("booking.bookingInfo")}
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
                    <DatePickerLocalizationProvider>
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
                    </DatePickerLocalizationProvider>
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
                        <RouterMuiLink to="/user/$username" params={{ username: booking.username }}>
                          {booking.username}
                        </RouterMuiLink>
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
                  onChange={(e) => setDraftPaymentType(e.target.value)}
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
