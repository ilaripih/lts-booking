import AdminPanelSettingsIcon from "@mui/icons-material/AdminPanelSettings";
import DeleteIcon from "@mui/icons-material/Delete";
import EditIcon from "@mui/icons-material/Edit";
import LockResetIcon from "@mui/icons-material/LockReset";
import MarkEmailReadIcon from "@mui/icons-material/MarkEmailRead";
import RemoveModeratorIcon from "@mui/icons-material/RemoveModerator";
import SecurityIcon from "@mui/icons-material/Security";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Divider,
  Stack,
  Typography,
} from "@mui/material";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, useParams } from "react-router";
import { api, getErrorCode } from "../api/client";
import { AdminResetTwoFactorDialog } from "../components/AdminResetTwoFactorDialog";
import { FULL_HEIGHT_PAGE_CARD_HEIGHT } from "../components/AppShell";
import { BookingsDataGrid } from "../components/BookingsDataGrid";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { isAdminLevel, isOwnerLevel, useApp } from "../context/AppContext";
import { normalizeLanguage, translateError } from "../i18n";
import type { User } from "../types/api";
import { generateRandomPassword } from "../utils/password";

type UserPageSuccess =
  | { kind: "passwordReset"; password: string }
  | { kind: "activationResent"; email: string }
  | { kind: "levelChanged"; level: "user" | "admin" }
  | { kind: "twoFactorReset"; username: string }
  | { kind: "deleted" }
  | null;

export function UserPage() {
  const { t, i18n } = useTranslation();
  const { user: currentUser, isOwner } = useApp();
  const params = useParams<{ username: string }>();
  const username = params.username ?? "";

  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [bookingsError, setBookingsError] = useState("");
  const [success, setSuccess] = useState<UserPageSuccess>(null);
  const [deleted, setDeleted] = useState(false);
  const [bookingsReloadToken, setBookingsReloadToken] = useState(0);

  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [resetTwoFactorOpen, setResetTwoFactorOpen] = useState(false);
  const [levelConfirmOpen, setLevelConfirmOpen] = useState(false);
  const [levelConfirmTarget, setLevelConfirmTarget] = useState<"user" | "admin">("admin");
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
      setBookingsError("");
      setSuccess(null);
      setDeleted(false);
      try {
        const userData = await api.getUser(username);
        if (active) {
          setUser(userData);
        }
      } catch (err) {
        if (active) {
          setUser(null);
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

  async function handleResetPassword() {
    if (!user) {
      return;
    }
    setBusy(true);
    setError("");
    setSuccess(null);
    const newPassword = generateRandomPassword(16);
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

  async function handleResendActivation() {
    if (!user) {
      return;
    }
    setBusy(true);
    setError("");
    setSuccess(null);
    try {
      await api.resendActivation(user.username, normalizeLanguage(i18n.language));
      setSuccess({ kind: "activationResent", email: user.email });
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setBusy(false);
    }
  }

  function handleOpenLevelConfirm() {
    if (!user || isOwnerLevel(user.level)) {
      return;
    }
    setLevelConfirmTarget(user.level === "admin" ? "user" : "admin");
    setLevelConfirmOpen(true);
  }

  async function handleUpdateLevel() {
    if (!user || !levelConfirmOpen || busy || isOwnerLevel(user.level)) {
      return;
    }
    const nextLevel = levelConfirmTarget;
    setBusy(true);
    setError("");
    setSuccess(null);
    try {
      await api.updateUserLevel(user.username, nextLevel);
      setUser({ ...user, level: nextLevel });
      setSuccess({ kind: "levelChanged", level: nextLevel });
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setBusy(false);
      setLevelConfirmOpen(false);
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
      setBookingsReloadToken((prev) => prev + 1);
      setSuccess({ kind: "deleted" });
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setBusy(false);
      setDeleteConfirmOpen(false);
    }
  }

  const isAdminUser = isAdminLevel(user?.level);
  const canManageUser = Boolean(user && (!isOwnerLevel(user.level) || isOwner));
  const canChangeLevel = Boolean(user && isOwner && !isOwnerLevel(user.level));
  const canResetTwoFactor = Boolean(
    user && canManageUser && user.two_factor_enabled && user.username !== currentUser?.username,
  );
  const isTargetAdmin = user?.level === "admin";
  const isDemoteConfirm = levelConfirmTarget === "user";
  const displayedError = error || bookingsError;
  const successMessage =
    success?.kind === "passwordReset"
      ? `${t("auth.newPassword")}: ${success.password}`
      : success?.kind === "activationResent"
        ? t("user.resendActivationSuccess", { email: success.email })
        : success?.kind === "levelChanged"
          ? success.level === "admin"
            ? t("user.promoteToAdminSuccess")
            : t("user.demoteToUserSuccess")
          : success?.kind === "twoFactorReset"
            ? t("twoFactor.adminResetSuccess", { username: success.username })
            : success?.kind === "deleted"
              ? t("user.deleteUserSuccess")
              : "";

  const accountStatusLabel = user
    ? user.disabled
      ? t("user.statusDisabled")
      : user.pending_activation
        ? t("user.statusPendingActivation")
        : t("user.statusActive")
    : "";

  const levelLabel = user
    ? user.level === "owner"
      ? t("user.levelOwner")
      : user.level === "admin"
        ? t("user.levelAdmin")
        : t("user.levelUser")
    : "";

  const detailItems = user
    ? [
        { label: t("common.username"), value: user.username },
        { label: t("user.accountStatus"), value: accountStatusLabel },
        { label: t("user.level"), value: levelLabel },
        {
          label: t("twoFactor.title"),
          value: user.two_factor_enabled
            ? t("twoFactor.statusEnabled")
            : t("twoFactor.statusDisabled"),
        },
        { label: t("common.name"), value: user.name || "—" },
        { label: t("common.email"), value: user.email || "—" },
        { label: t("user.streetAddress"), value: user.street_address || "—" },
        { label: t("user.postalCode"), value: user.postal_code || "—" },
        { label: t("user.phoneNumber"), value: user.phone_number || "—" },
        ...user.custom.map((item) => ({ label: item.name, value: item.value || "—" })),
      ]
    : [];

  return (
    <Card
      sx={{
        display: "flex",
        flexDirection: "column",
        minHeight: FULL_HEIGHT_PAGE_CARD_HEIGHT,
      }}
    >
      <CardContent
        sx={{
          p: { xs: 2, sm: 3.5 },
          "&:last-child": { pb: { xs: 2, sm: 3.5 } },
          display: "flex",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
        }}
      >
        {displayedError && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, displayedError)}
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
          <Stack spacing={4} sx={{ flex: 1, minHeight: 0 }}>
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

              {!deleted && canManageUser && (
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
                  {canChangeLevel && (
                    <Button
                      variant="outlined"
                      color={isTargetAdmin ? "warning" : "primary"}
                      startIcon={
                        isTargetAdmin ? (
                          <RemoveModeratorIcon aria-hidden="true" />
                        ) : (
                          <AdminPanelSettingsIcon aria-hidden="true" />
                        )
                      }
                      disabled={busy}
                      onClick={handleOpenLevelConfirm}
                    >
                      {isTargetAdmin ? t("user.demoteToUser") : t("user.promoteToAdmin")}
                    </Button>
                  )}
                  {user.pending_activation && !user.disabled ? (
                    <Button
                      variant="outlined"
                      startIcon={<MarkEmailReadIcon aria-hidden="true" />}
                      disabled={busy}
                      onClick={() => void handleResendActivation()}
                    >
                      {t("user.resendActivation")}
                    </Button>
                  ) : (
                    <Button
                      variant="outlined"
                      startIcon={<LockResetIcon aria-hidden="true" />}
                      disabled={busy}
                      onClick={() => setResetConfirmOpen(true)}
                    >
                      {t("user.resetPassword")}
                    </Button>
                  )}
                  {canResetTwoFactor && (
                    <Button
                      variant="outlined"
                      color="warning"
                      startIcon={<SecurityIcon aria-hidden="true" />}
                      disabled={busy}
                      onClick={() => {
                        setError("");
                        setSuccess(null);
                        setResetTwoFactorOpen(true);
                      }}
                    >
                      {t("twoFactor.adminResetButton")}
                    </Button>
                  )}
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

            <Box
              component="section"
              aria-labelledby="user-bookings-heading"
              sx={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}
            >
              <Typography id="user-bookings-heading" variant="h2" sx={{ mb: 2 }}>
                {t("booking.bookings")}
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
                      username: user.username,
                      exclude_children: true,
                    }}
                    reloadToken={bookingsReloadToken}
                    showCustomer={isAdminUser}
                    showPayment
                    paidAtFormat="dateTime"
                    ariaLabel={t("booking.bookings")}
                    onError={setBookingsError}
                  />
                </Box>
              </Box>
            </Box>
          </Stack>
        )}

        <ConfirmDialog
          open={levelConfirmOpen}
          title={isDemoteConfirm ? t("user.demoteToUser") : t("user.promoteToAdmin")}
          message={
            isDemoteConfirm ? t("user.confirmDemoteToUser") : t("user.confirmPromoteToAdmin")
          }
          confirmLabel={isDemoteConfirm ? t("user.demoteToUser") : t("user.promoteToAdmin")}
          confirmColor={isDemoteConfirm ? "warning" : "primary"}
          loading={busy}
          onConfirm={() => void handleUpdateLevel()}
          onCancel={() => setLevelConfirmOpen(false)}
        />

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

        <AdminResetTwoFactorDialog
          username={resetTwoFactorOpen && user ? user.username : null}
          onClose={() => setResetTwoFactorOpen(false)}
          onSuccess={(resetUsername) => {
            setResetTwoFactorOpen(false);
            setUser((prev) =>
              prev ? { ...prev, two_factor_enabled: false, two_factor_enabled_at: null } : prev,
            );
            setSuccess({ kind: "twoFactorReset", username: resetUsername });
          }}
        />
      </CardContent>
    </Card>
  );
}
