import ContentCopyIcon from "@mui/icons-material/ContentCopy";
import DownloadIcon from "@mui/icons-material/Download";
import KeyIcon from "@mui/icons-material/Key";
import SecurityIcon from "@mui/icons-material/Security";
import VerifiedUserIcon from "@mui/icons-material/VerifiedUser";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  IconButton,
  Paper,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import { useEffect, useId, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, getErrorCode } from "../api/client";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import type { TwoFactorSetupBeginResponse, TwoFactorStatus } from "../types/api";
import { QrCodeSvg } from "./QrCodeSvg";

type EnableStep = "password" | "verify" | "codes";
type RegenerateStep = "password" | "codes";

function formatSecretForDisplay(secret: string): string {
  const chunks: string[] = [];
  for (let i = 0; i < secret.length; i += 4) {
    chunks.push(secret.slice(i, i + 4));
  }
  return chunks.join(" ");
}

function downloadRecoveryCodesFile(codes: string[], username: string, appTitle: string): void {
  const lines = [
    `${appTitle} - Two-Factor Authentication Recovery Codes`,
    `Username: ${username}`,
    "",
    ...codes,
    "",
  ];
  const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `recovery-codes-${username}.txt`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

interface RecoveryCodesPanelProps {
  codes: string[];
  username: string;
  appTitle: string;
}

function RecoveryCodesPanel({ codes, username, appTitle }: RecoveryCodesPanelProps) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      setCopied(true);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  }

  return (
    <Stack spacing={2}>
      <Alert severity="warning">{t("twoFactor.recoveryCodesWarning")}</Alert>
      <Paper
        variant="outlined"
        sx={{
          p: 2,
          display: "grid",
          gridTemplateColumns: { xs: "1fr", sm: "1fr 1fr" },
          gap: 1,
          bgcolor: "action.hover",
        }}
      >
        {codes.map((code) => (
          <Typography
            key={code}
            variant="body2"
            sx={{ fontFamily: "monospace", fontWeight: 600, letterSpacing: "0.06em" }}
          >
            {code}
          </Typography>
        ))}
      </Paper>
      <Stack direction="row" spacing={1.25} useFlexGap sx={{ flexWrap: "wrap" }}>
        <Button
          type="button"
          variant="outlined"
          size="small"
          startIcon={<ContentCopyIcon aria-hidden="true" />}
          onClick={() => void handleCopy()}
        >
          {copied ? t("twoFactor.copied") : t("twoFactor.copyCodes")}
        </Button>
        <Button
          type="button"
          variant="outlined"
          size="small"
          startIcon={<DownloadIcon aria-hidden="true" />}
          onClick={() => downloadRecoveryCodesFile(codes, username, appTitle)}
        >
          {t("twoFactor.downloadCodes")}
        </Button>
      </Stack>
    </Stack>
  );
}

export function TwoFactorSection({ disabled = false }: { disabled?: boolean }) {
  const { user, setUser, customization } = useApp();
  const { t } = useTranslation();
  const enableTitleId = useId();
  const disableTitleId = useId();
  const disableDescId = useId();
  const regenTitleId = useId();
  const regenDescId = useId();

  const [status, setStatus] = useState<TwoFactorStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [sectionSuccess, setSectionSuccess] = useState<TranslationKey | "">("");

  // Enable dialog state
  const [enableOpen, setEnableOpen] = useState(false);
  const [enableStep, setEnableStep] = useState<EnableStep>("password");
  const [enablePassword, setEnablePassword] = useState("");
  const [setupData, setSetupData] = useState<TwoFactorSetupBeginResponse | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [enableRecoveryCodes, setEnableRecoveryCodes] = useState<string[]>([]);
  const [secretCopied, setSecretCopied] = useState(false);
  const [enableError, setEnableError] = useState("");
  const [enableBusy, setEnableBusy] = useState(false);

  // Disable dialog state
  const [disableOpen, setDisableOpen] = useState(false);
  const [disablePassword, setDisablePassword] = useState("");
  const [disableError, setDisableError] = useState("");
  const [disableBusy, setDisableBusy] = useState(false);

  // Regenerate recovery codes dialog state
  const [regenOpen, setRegenOpen] = useState(false);
  const [regenStep, setRegenStep] = useState<RegenerateStep>("password");
  const [regenPassword, setRegenPassword] = useState("");
  const [regenCodes, setRegenCodes] = useState<string[]>([]);
  const [regenError, setRegenError] = useState("");
  const [regenBusy, setRegenBusy] = useState(false);

  const appTitle = customization.system_name || t("nav.appTitle");

  useEffect(() => {
    let active = true;
    async function loadStatus() {
      setLoading(true);
      setLoadError("");
      try {
        const data = await api.getTwoFactorStatus();
        if (active) {
          setStatus(data);
        }
      } catch (err) {
        if (active) {
          setLoadError(getErrorCode(err));
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    void loadStatus();
    return () => {
      active = false;
    };
  }, []);

  function openEnableDialog() {
    setSectionSuccess("");
    setEnableStep("password");
    setEnablePassword("");
    setSetupData(null);
    setVerifyCode("");
    setEnableRecoveryCodes([]);
    setSecretCopied(false);
    setEnableError("");
    setEnableOpen(true);
  }

  function closeEnableDialog() {
    if (enableBusy) {
      return;
    }
    setEnableOpen(false);
    setEnablePassword("");
    setSetupData(null);
    setVerifyCode("");
    setEnableRecoveryCodes([]);
    setEnableError("");
  }

  async function handleBeginSetup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setEnableError("");
    if (!enablePassword) {
      setEnableError("missing_parameter");
      return;
    }

    setEnableBusy(true);
    try {
      const data = await api.beginTwoFactorSetup(enablePassword);
      setEnablePassword("");
      setSetupData(data);
      setVerifyCode("");
      setEnableStep("verify");
    } catch (err) {
      setEnableError(getErrorCode(err));
    } finally {
      setEnableBusy(false);
    }
  }

  async function handleConfirmSetup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!setupData) {
      return;
    }
    setEnableError("");
    const trimmedCode = verifyCode.trim();
    if (!trimmedCode) {
      setEnableError("missing_parameter");
      return;
    }

    setEnableBusy(true);
    try {
      const resp = await api.confirmTwoFactorSetup(setupData.setup_token, trimmedCode);
      setEnableRecoveryCodes(resp.recovery_codes);
      setStatus({
        enabled: true,
        enabled_at: new Date().toISOString(),
        recovery_codes_remaining: resp.recovery_codes.length,
      });
      if (user) {
        setUser({ ...user, two_factor_enabled: true });
      }
      setSectionSuccess("twoFactor.enabledSuccess");
      setEnableStep("codes");
    } catch (err) {
      const code = getErrorCode(err);
      setEnableError(code);
      if (code === "invalid_or_expired_token") {
        setSetupData(null);
        setVerifyCode("");
        setEnableStep("password");
      }
    } finally {
      setEnableBusy(false);
    }
  }

  async function handleCopySecret() {
    if (!setupData) {
      return;
    }
    try {
      await navigator.clipboard.writeText(setupData.secret);
      setSecretCopied(true);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  }

  function openDisableDialog() {
    setSectionSuccess("");
    setDisablePassword("");
    setDisableError("");
    setDisableOpen(true);
  }

  function closeDisableDialog() {
    if (disableBusy) {
      return;
    }
    setDisableOpen(false);
    setDisablePassword("");
    setDisableError("");
  }

  async function handleDisable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDisableError("");
    if (!disablePassword) {
      setDisableError("missing_parameter");
      return;
    }

    setDisableBusy(true);
    try {
      await api.disableTwoFactor(disablePassword);
      setStatus({ enabled: false, enabled_at: null, recovery_codes_remaining: 0 });
      if (user) {
        setUser({ ...user, two_factor_enabled: false });
      }
      setDisableOpen(false);
      setDisablePassword("");
      setSectionSuccess("twoFactor.disabledSuccess");
    } catch (err) {
      setDisableError(getErrorCode(err));
    } finally {
      setDisableBusy(false);
    }
  }

  function openRegenDialog() {
    setSectionSuccess("");
    setRegenStep("password");
    setRegenPassword("");
    setRegenCodes([]);
    setRegenError("");
    setRegenOpen(true);
  }

  function closeRegenDialog() {
    if (regenBusy) {
      return;
    }
    setRegenOpen(false);
    setRegenPassword("");
    setRegenCodes([]);
    setRegenError("");
  }

  async function handleRegenerate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setRegenError("");
    if (!regenPassword) {
      setRegenError("missing_parameter");
      return;
    }

    setRegenBusy(true);
    try {
      const resp = await api.regenerateRecoveryCodes(regenPassword);
      setRegenPassword("");
      setRegenCodes(resp.recovery_codes);
      setStatus((prev) => ({
        enabled: true,
        enabled_at: prev?.enabled_at ?? null,
        recovery_codes_remaining: resp.recovery_codes.length,
      }));
      setSectionSuccess("twoFactor.regeneratedSuccess");
      setRegenStep("codes");
    } catch (err) {
      setRegenError(getErrorCode(err));
    } finally {
      setRegenBusy(false);
    }
  }

  const isEnabled = status?.enabled ?? false;
  const remainingCodes = status?.recovery_codes_remaining ?? 0;

  return (
    <Box component="section" aria-labelledby="two-factor-heading">
      <Stack
        direction="row"
        spacing={1.25}
        useFlexGap
        sx={{ alignItems: "center", flexWrap: "wrap", mb: 1 }}
      >
        <Typography id="two-factor-heading" variant="h2">
          {t("twoFactor.title")}
        </Typography>
        {!loading && status && (
          <Chip
            size="small"
            icon={isEnabled ? <VerifiedUserIcon aria-hidden="true" /> : undefined}
            color={isEnabled ? "success" : "default"}
            variant={isEnabled ? "filled" : "outlined"}
            label={isEnabled ? t("twoFactor.statusEnabled") : t("twoFactor.statusDisabled")}
          />
        )}
      </Stack>

      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {t("twoFactor.description")}
      </Typography>

      {loadError && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {translateError(t, loadError)}
        </Alert>
      )}
      {sectionSuccess && (
        <Alert severity="success" sx={{ mb: 2 }}>
          {t(sectionSuccess)}
        </Alert>
      )}

      {loading ? (
        <Box component="output" sx={{ display: "flex", py: 1 }}>
          <CircularProgress size={24} aria-label={t("common.loading")} />
        </Box>
      ) : isEnabled ? (
        <Stack spacing={2}>
          <Typography variant="body2" color="text.secondary">
            {t("twoFactor.recoveryCodesRemaining", { count: remainingCodes })}
          </Typography>
          {remainingCodes <= 2 && (
            <Alert severity="warning">{t("twoFactor.lowRecoveryCodesWarning")}</Alert>
          )}
          <Stack direction="row" spacing={1.25} useFlexGap sx={{ flexWrap: "wrap" }}>
            <Button
              type="button"
              variant="outlined"
              startIcon={<KeyIcon aria-hidden="true" />}
              disabled={disabled}
              onClick={openRegenDialog}
            >
              {t("twoFactor.regenerateCodesButton")}
            </Button>
            <Button
              type="button"
              variant="outlined"
              color="error"
              startIcon={<SecurityIcon aria-hidden="true" />}
              disabled={disabled}
              onClick={openDisableDialog}
            >
              {t("twoFactor.disableButton")}
            </Button>
          </Stack>
        </Stack>
      ) : (
        <Button
          type="button"
          variant="outlined"
          startIcon={<SecurityIcon aria-hidden="true" />}
          disabled={disabled || Boolean(loadError)}
          onClick={openEnableDialog}
        >
          {t("twoFactor.enableButton")}
        </Button>
      )}

      {/* Enable 2FA Dialog */}
      <Dialog
        open={enableOpen}
        onClose={closeEnableDialog}
        maxWidth="sm"
        fullWidth
        aria-labelledby={enableTitleId}
      >
        {enableStep === "password" && (
          <Box component="form" onSubmit={(e) => void handleBeginSetup(e)} noValidate>
            <DialogTitle id={enableTitleId}>{t("twoFactor.enableDialogTitle")}</DialogTitle>
            <DialogContent>
              <DialogContentText sx={{ mb: 2 }}>
                {t("twoFactor.enablePasswordPrompt")}
              </DialogContentText>
              {enableError && (
                <Alert severity="error" sx={{ mb: 2 }}>
                  {translateError(t, enableError)}
                </Alert>
              )}
              <TextField
                id="enable-2fa-password"
                type="password"
                label={t("auth.currentPassword")}
                value={enablePassword}
                onChange={(e) => setEnablePassword(e.target.value)}
                autoComplete="current-password"
                required
                fullWidth
                disabled={enableBusy}
              />
            </DialogContent>
            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button onClick={closeEnableDialog} disabled={enableBusy}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" variant="contained" disabled={enableBusy}>
                {t("twoFactor.continueButton")}
              </Button>
            </DialogActions>
          </Box>
        )}

        {enableStep === "verify" && setupData && (
          <Box component="form" onSubmit={(e) => void handleConfirmSetup(e)} noValidate>
            <DialogTitle id={enableTitleId}>{t("twoFactor.enableDialogTitle")}</DialogTitle>
            <DialogContent>
              <Stack spacing={2.5}>
                <DialogContentText>{t("twoFactor.scanQrInstructions")}</DialogContentText>
                <Box sx={{ display: "flex", justifyContent: "center" }}>
                  <QrCodeSvg value={setupData.otpauth_uri} label={t("twoFactor.qrCodeAriaLabel")} />
                </Box>
                <Box>
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ display: "block", mb: 0.5 }}
                  >
                    {t("twoFactor.manualKeyLabel")}
                  </Typography>
                  <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                    <Paper
                      variant="outlined"
                      sx={{
                        px: 1.5,
                        py: 1,
                        flex: 1,
                        bgcolor: "action.hover",
                        overflowX: "auto",
                      }}
                    >
                      <Typography
                        variant="body2"
                        sx={{ fontFamily: "monospace", fontWeight: 600, letterSpacing: "0.08em" }}
                      >
                        {formatSecretForDisplay(setupData.secret)}
                      </Typography>
                    </Paper>
                    <Tooltip title={secretCopied ? t("twoFactor.copied") : t("twoFactor.copyKey")}>
                      <IconButton
                        aria-label={t("twoFactor.copyKey")}
                        onClick={() => void handleCopySecret()}
                      >
                        <ContentCopyIcon fontSize="small" aria-hidden="true" />
                      </IconButton>
                    </Tooltip>
                  </Stack>
                </Box>

                {enableError && <Alert severity="error">{translateError(t, enableError)}</Alert>}

                <TextField
                  id="enable-2fa-code"
                  label={t("twoFactor.verificationCodeLabel")}
                  value={verifyCode}
                  onChange={(e) => setVerifyCode(e.target.value)}
                  autoComplete="one-time-code"
                  slotProps={{
                    htmlInput: {
                      inputMode: "numeric",
                      maxLength: 10,
                    },
                  }}
                  required
                  fullWidth
                  disabled={enableBusy}
                />
              </Stack>
            </DialogContent>
            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button onClick={closeEnableDialog} disabled={enableBusy}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" variant="contained" disabled={enableBusy}>
                {t("twoFactor.verifyAndEnable")}
              </Button>
            </DialogActions>
          </Box>
        )}

        {enableStep === "codes" && (
          <>
            <DialogTitle id={enableTitleId}>{t("twoFactor.recoveryCodesTitle")}</DialogTitle>
            <DialogContent>
              <RecoveryCodesPanel
                codes={enableRecoveryCodes}
                username={user?.username ?? "user"}
                appTitle={appTitle}
              />
            </DialogContent>
            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button variant="contained" onClick={closeEnableDialog}>
                {t("twoFactor.done")}
              </Button>
            </DialogActions>
          </>
        )}
      </Dialog>

      {/* Disable 2FA Dialog */}
      <Dialog
        open={disableOpen}
        onClose={closeDisableDialog}
        maxWidth="xs"
        fullWidth
        aria-labelledby={disableTitleId}
        aria-describedby={disableDescId}
      >
        <Box component="form" onSubmit={(e) => void handleDisable(e)} noValidate>
          <DialogTitle id={disableTitleId}>{t("twoFactor.disableDialogTitle")}</DialogTitle>
          <DialogContent>
            <DialogContentText id={disableDescId} sx={{ mb: 2 }}>
              {t("twoFactor.disableConfirmPrompt")}
            </DialogContentText>
            {disableError && (
              <Alert severity="error" sx={{ mb: 2 }}>
                {translateError(t, disableError)}
              </Alert>
            )}
            <TextField
              id="disable-2fa-password"
              type="password"
              label={t("auth.currentPassword")}
              value={disablePassword}
              onChange={(e) => setDisablePassword(e.target.value)}
              autoComplete="current-password"
              required
              fullWidth
              disabled={disableBusy}
            />
          </DialogContent>
          <DialogActions sx={{ px: 3, pb: 2 }}>
            <Button onClick={closeDisableDialog} disabled={disableBusy}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" color="error" variant="contained" disabled={disableBusy}>
              {t("twoFactor.disableButton")}
            </Button>
          </DialogActions>
        </Box>
      </Dialog>

      {/* Regenerate Recovery Codes Dialog */}
      <Dialog
        open={regenOpen}
        onClose={closeRegenDialog}
        maxWidth="sm"
        fullWidth
        aria-labelledby={regenTitleId}
        aria-describedby={regenStep === "password" ? regenDescId : undefined}
      >
        {regenStep === "password" ? (
          <Box component="form" onSubmit={(e) => void handleRegenerate(e)} noValidate>
            <DialogTitle id={regenTitleId}>{t("twoFactor.regenerateDialogTitle")}</DialogTitle>
            <DialogContent>
              <DialogContentText id={regenDescId} sx={{ mb: 2 }}>
                {t("twoFactor.regenerateConfirmPrompt")}
              </DialogContentText>
              {regenError && (
                <Alert severity="error" sx={{ mb: 2 }}>
                  {translateError(t, regenError)}
                </Alert>
              )}
              <TextField
                id="regenerate-2fa-password"
                type="password"
                label={t("auth.currentPassword")}
                value={regenPassword}
                onChange={(e) => setRegenPassword(e.target.value)}
                autoComplete="current-password"
                required
                fullWidth
                disabled={regenBusy}
              />
            </DialogContent>
            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button onClick={closeRegenDialog} disabled={regenBusy}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" variant="contained" disabled={regenBusy}>
                {t("twoFactor.regenerateCodesButton")}
              </Button>
            </DialogActions>
          </Box>
        ) : (
          <>
            <DialogTitle id={regenTitleId}>{t("twoFactor.recoveryCodesTitle")}</DialogTitle>
            <DialogContent>
              <RecoveryCodesPanel
                codes={regenCodes}
                username={user?.username ?? "user"}
                appTitle={appTitle}
              />
            </DialogContent>
            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button variant="contained" onClick={closeRegenDialog}>
                {t("twoFactor.done")}
              </Button>
            </DialogActions>
          </>
        )}
      </Dialog>
    </Box>
  );
}
