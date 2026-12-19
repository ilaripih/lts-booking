import ContentCopyIcon from "@mui/icons-material/ContentCopy";
import RestartAltIcon from "@mui/icons-material/RestartAlt";
import SaveIcon from "@mui/icons-material/Save";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Divider,
  Stack,
  Tab,
  Tabs,
  TextField,
  Typography,
} from "@mui/material";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode } from "../api/client";
import { useSettingsQuery, useUpdateSettingsMutation } from "../api/queries/core";
import { useApp } from "../context/AppContext";
import {
  i18n as appI18n,
  LANGUAGE_LABELS,
  normalizeLanguage,
  SUPPORTED_LANGUAGES,
  translateError,
  type AppLanguage,
  type TranslationKey,
} from "../i18n";

const MAX_PRIVACY_POLICY_LENGTH = 50000;

function getSystemNameForLang(customSystemName: string, lang: AppLanguage): string {
  if (customSystemName.trim()) {
    return customSystemName.trim();
  }
  return appI18n.getFixedT(lang)("nav.appTitle");
}

export function formatDefaultPrivacyPolicyText(
  lang: AppLanguage,
  customSystemName: string,
): string {
  const tLang = appI18n.getFixedT(lang);
  const systemName = getSystemNameForLang(customSystemName, lang);

  return [
    tLang("privacy.intro", { systemName }),
    "",
    tLang("privacy.sections.controller.heading"),
    tLang("privacy.sections.controller.body", { systemName }),
    "",
    tLang("privacy.sections.dataCollected.heading"),
    tLang("privacy.sections.dataCollected.intro"),
    `- ${tLang("privacy.sections.dataCollected.items.profile")}`,
    `- ${tLang("privacy.sections.dataCollected.items.auth")}`,
    `- ${tLang("privacy.sections.dataCollected.items.bookings")}`,
    `- ${tLang("privacy.sections.dataCollected.items.auditLogs")}`,
    "",
    tLang("privacy.sections.legalBasis.heading"),
    tLang("privacy.sections.legalBasis.intro"),
    `- ${tLang("privacy.sections.legalBasis.items.contract")}`,
    `- ${tLang("privacy.sections.legalBasis.items.legalObligation")}`,
    `- ${tLang("privacy.sections.legalBasis.items.legitimateInterest")}`,
    "",
    tLang("privacy.sections.cookies.heading"),
    tLang("privacy.sections.cookies.intro"),
    `- ${tLang("privacy.sections.cookies.items.sessionCookie")}`,
    `- ${tLang("privacy.sections.cookies.items.twoFactorStorage")}`,
    `- ${tLang("privacy.sections.cookies.items.preferencesStorage")}`,
    tLang("privacy.sections.cookies.noTracking"),
    "",
    tLang("privacy.sections.sharing.heading"),
    tLang("privacy.sections.sharing.body"),
    tLang("privacy.sections.sharing.visibility"),
    tLang("privacy.sections.sharing.processors"),
    "",
    tLang("privacy.sections.retention.heading"),
    tLang("privacy.sections.retention.intro"),
    `- ${tLang("privacy.sections.retention.items.sessions")}`,
    `- ${tLang("privacy.sections.retention.items.tokens")}`,
    `- ${tLang("privacy.sections.retention.items.auditLogs")}`,
    `- ${tLang("privacy.sections.retention.items.accountAndBookings")}`,
    "",
    tLang("privacy.sections.rights.heading"),
    tLang("privacy.sections.rights.intro"),
    `- ${tLang("privacy.sections.rights.items.accessAndRectification")}`,
    `- ${tLang("privacy.sections.rights.items.erasureAndClosure")}`,
    `- ${tLang("privacy.sections.rights.items.restrictionAndObjection")}`,
    `- ${tLang("privacy.sections.rights.items.complaint")}`,
  ].join("\n");
}

function DefaultPrivacyPolicyContent({
  lang,
  customSystemName,
  headingVariant = "h2",
}: {
  lang: AppLanguage;
  customSystemName: string;
  headingVariant?: "h2" | "h3";
}) {
  const tLang = appI18n.getFixedT(lang);
  const systemName = getSystemNameForLang(customSystemName, lang);

  return (
    <Stack spacing={3} lang={lang}>
      <Typography variant="body1" sx={{ lineHeight: 1.7 }}>
        {tLang("privacy.intro", { systemName })}
      </Typography>

      <Box component="section">
        <Typography variant={headingVariant} sx={{ mb: 1 }}>
          {tLang("privacy.sections.controller.heading")}
        </Typography>
        <Typography variant="body1" sx={{ lineHeight: 1.7 }}>
          {tLang("privacy.sections.controller.body", { systemName })}
        </Typography>
      </Box>

      <Box component="section">
        <Typography variant={headingVariant} sx={{ mb: 1 }}>
          {tLang("privacy.sections.dataCollected.heading")}
        </Typography>
        <Typography variant="body1" sx={{ lineHeight: 1.7, mb: 1 }}>
          {tLang("privacy.sections.dataCollected.intro")}
        </Typography>
        <Box component="ul" sx={{ m: 0, pl: 3, "& li": { mb: 0.75, lineHeight: 1.7 } }}>
          <li>{tLang("privacy.sections.dataCollected.items.profile")}</li>
          <li>{tLang("privacy.sections.dataCollected.items.auth")}</li>
          <li>{tLang("privacy.sections.dataCollected.items.bookings")}</li>
          <li>{tLang("privacy.sections.dataCollected.items.auditLogs")}</li>
        </Box>
      </Box>

      <Box component="section">
        <Typography variant={headingVariant} sx={{ mb: 1 }}>
          {tLang("privacy.sections.legalBasis.heading")}
        </Typography>
        <Typography variant="body1" sx={{ lineHeight: 1.7, mb: 1 }}>
          {tLang("privacy.sections.legalBasis.intro")}
        </Typography>
        <Box component="ul" sx={{ m: 0, pl: 3, "& li": { mb: 0.75, lineHeight: 1.7 } }}>
          <li>{tLang("privacy.sections.legalBasis.items.contract")}</li>
          <li>{tLang("privacy.sections.legalBasis.items.legalObligation")}</li>
          <li>{tLang("privacy.sections.legalBasis.items.legitimateInterest")}</li>
        </Box>
      </Box>

      <Box component="section">
        <Typography variant={headingVariant} sx={{ mb: 1 }}>
          {tLang("privacy.sections.cookies.heading")}
        </Typography>
        <Typography variant="body1" sx={{ lineHeight: 1.7, mb: 1 }}>
          {tLang("privacy.sections.cookies.intro")}
        </Typography>
        <Box component="ul" sx={{ m: 0, pl: 3, mb: 1, "& li": { mb: 0.75, lineHeight: 1.7 } }}>
          <li>{tLang("privacy.sections.cookies.items.sessionCookie")}</li>
          <li>{tLang("privacy.sections.cookies.items.twoFactorStorage")}</li>
          <li>{tLang("privacy.sections.cookies.items.preferencesStorage")}</li>
        </Box>
        <Typography variant="body1" sx={{ lineHeight: 1.7 }}>
          {tLang("privacy.sections.cookies.noTracking")}
        </Typography>
      </Box>

      <Box component="section">
        <Typography variant={headingVariant} sx={{ mb: 1 }}>
          {tLang("privacy.sections.sharing.heading")}
        </Typography>
        <Stack spacing={1}>
          <Typography variant="body1" sx={{ lineHeight: 1.7 }}>
            {tLang("privacy.sections.sharing.body")}
          </Typography>
          <Typography variant="body1" sx={{ lineHeight: 1.7 }}>
            {tLang("privacy.sections.sharing.visibility")}
          </Typography>
          <Typography variant="body1" sx={{ lineHeight: 1.7 }}>
            {tLang("privacy.sections.sharing.processors")}
          </Typography>
        </Stack>
      </Box>

      <Box component="section">
        <Typography variant={headingVariant} sx={{ mb: 1 }}>
          {tLang("privacy.sections.retention.heading")}
        </Typography>
        <Typography variant="body1" sx={{ lineHeight: 1.7, mb: 1 }}>
          {tLang("privacy.sections.retention.intro")}
        </Typography>
        <Box component="ul" sx={{ m: 0, pl: 3, "& li": { mb: 0.75, lineHeight: 1.7 } }}>
          <li>{tLang("privacy.sections.retention.items.sessions")}</li>
          <li>{tLang("privacy.sections.retention.items.tokens")}</li>
          <li>{tLang("privacy.sections.retention.items.auditLogs")}</li>
          <li>{tLang("privacy.sections.retention.items.accountAndBookings")}</li>
        </Box>
      </Box>

      <Box component="section">
        <Typography variant={headingVariant} sx={{ mb: 1 }}>
          {tLang("privacy.sections.rights.heading")}
        </Typography>
        <Typography variant="body1" sx={{ lineHeight: 1.7, mb: 1 }}>
          {tLang("privacy.sections.rights.intro")}
        </Typography>
        <Box component="ul" sx={{ m: 0, pl: 3, "& li": { mb: 0.75, lineHeight: 1.7 } }}>
          <li>{tLang("privacy.sections.rights.items.accessAndRectification")}</li>
          <li>{tLang("privacy.sections.rights.items.erasureAndClosure")}</li>
          <li>{tLang("privacy.sections.rights.items.restrictionAndObjection")}</li>
          <li>{tLang("privacy.sections.rights.items.complaint")}</li>
        </Box>
      </Box>
    </Stack>
  );
}

export function PrivacyPolicyPage() {
  const { isAdmin, customization } = useApp();
  const { t, i18n } = useTranslation();
  const settingsQuery = useSettingsQuery();
  const updateSettingsMutation = useUpdateSettingsMutation();

  const currentLang = normalizeLanguage(i18n.language);
  const [selectedAdminLang, setSelectedAdminLang] = useState<AppLanguage | null>(null);
  const [draftByLang, setDraftByLang] = useState<Partial<Record<AppLanguage, string>>>({});
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const activeAdminLang = selectedAdminLang ?? currentLang;
  const serverPolicy = settingsQuery.data?.privacy_policy ?? {};
  const customSystemName = settingsQuery.data?.system_name ?? customization.system_name;
  const loading = settingsQuery.isPending;
  const saving = updateSettingsMutation.isPending;
  const displayedError = error || (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");

  function getPolicyValue(lang: AppLanguage): string {
    const draft = draftByLang[lang];
    if (draft !== undefined) {
      return draft;
    }
    return serverPolicy[lang] ?? "";
  }

  function handleDraftChange(lang: AppLanguage, value: string) {
    setError("");
    setSuccess("");
    setDraftByLang((prev) => ({ ...prev, [lang]: value }));
  }

  function handleLoadDefault(lang: AppLanguage) {
    const template = formatDefaultPrivacyPolicyText(lang, customSystemName);
    handleDraftChange(lang, template);
  }

  function handleClearCustom(lang: AppLanguage) {
    handleDraftChange(lang, "");
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSuccess("");

    const payload: Record<string, string> = {};
    for (const lang of SUPPORTED_LANGUAGES) {
      const trimmed = getPolicyValue(lang).trim();
      if (trimmed.length > MAX_PRIVACY_POLICY_LENGTH) {
        setError("invalid_privacy_policy");
        return;
      }
      if (trimmed.length > 0) {
        payload[lang] = trimmed;
      }
    }

    try {
      await updateSettingsMutation.mutateAsync({ privacy_policy: payload });
      setDraftByLang({});
      setSuccess("privacy.admin.saved");
    } catch (err) {
      setError(getErrorCode(err));
    }
  }

  const visitorCustomText = (serverPolicy[currentLang] ?? "").trim();
  const activeAdminText = getPolicyValue(activeAdminLang);
  const activeAdminTrimmed = activeAdminText.trim();
  const activeAdminIsCustom = activeAdminTrimmed.length > 0;

  return (
    <Card sx={{ maxWidth: 860, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("privacy.title")}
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
        ) : isAdmin ? (
          <Stack spacing={3}>
            <Box component="form" onSubmit={(e) => void handleSubmit(e)}>
              <Stack spacing={2.5}>
                <Box>
                  <Typography variant="h2" sx={{ mb: 1 }}>
                    {t("privacy.admin.customizeTitle")}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    {t("privacy.admin.customizeHelp")}
                  </Typography>
                </Box>

                <Tabs
                  value={activeAdminLang}
                  onChange={(_e, next: AppLanguage) => setSelectedAdminLang(next)}
                  aria-label={t("privacy.admin.languageTabsLabel")}
                  sx={{ borderBottom: 1, borderColor: "divider" }}
                >
                  {SUPPORTED_LANGUAGES.map((lang) => (
                    <Tab key={lang} value={lang} label={LANGUAGE_LABELS[lang]} lang={lang} />
                  ))}
                </Tabs>

                <Stack
                  direction="row"
                  spacing={1.5}
                  useFlexGap
                  sx={{ flexWrap: "wrap", alignItems: "center", justifyContent: "space-between" }}
                >
                  <Chip
                    size="small"
                    color={activeAdminIsCustom ? "primary" : "default"}
                    variant={activeAdminIsCustom ? "filled" : "outlined"}
                    label={
                      activeAdminIsCustom
                        ? t("privacy.admin.usingCustomBadge")
                        : t("privacy.admin.usingDefaultBadge")
                    }
                  />
                  <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: "wrap" }}>
                    <Button
                      type="button"
                      variant="outlined"
                      size="small"
                      startIcon={<ContentCopyIcon aria-hidden="true" />}
                      disabled={saving}
                      onClick={() => handleLoadDefault(activeAdminLang)}
                    >
                      {t("privacy.admin.loadDefaultTemplate")}
                    </Button>
                    <Button
                      type="button"
                      variant="outlined"
                      size="small"
                      startIcon={<RestartAltIcon aria-hidden="true" />}
                      disabled={saving || !activeAdminIsCustom}
                      onClick={() => handleClearCustom(activeAdminLang)}
                    >
                      {t("privacy.admin.clearCustomText")}
                    </Button>
                  </Stack>
                </Stack>

                <TextField
                  id={`privacy-policy-${activeAdminLang}`}
                  label={t("privacy.admin.customTextLabel", {
                    language: LANGUAGE_LABELS[activeAdminLang],
                  })}
                  placeholder={t("privacy.admin.customTextPlaceholder", {
                    language: LANGUAGE_LABELS[activeAdminLang],
                  })}
                  value={activeAdminText}
                  onChange={(e) => handleDraftChange(activeAdminLang, e.target.value)}
                  multiline
                  minRows={10}
                  fullWidth
                  disabled={saving}
                />

                <Box>
                  <Button
                    type="submit"
                    variant="contained"
                    startIcon={<SaveIcon aria-hidden="true" />}
                    disabled={saving}
                  >
                    {t("common.save")}
                  </Button>
                </Box>
              </Stack>
            </Box>

            <Divider />

            <Box component="section" aria-labelledby="privacy-preview-heading">
              <Typography id="privacy-preview-heading" variant="h2" sx={{ mb: 2 }}>
                {t("privacy.admin.previewHeading", {
                  language: LANGUAGE_LABELS[activeAdminLang],
                })}
              </Typography>
              {activeAdminIsCustom ? (
                <Typography
                  component="div"
                  variant="body1"
                  lang={activeAdminLang}
                  sx={{ whiteSpace: "pre-wrap", lineHeight: 1.7, color: "text.primary" }}
                >
                  {activeAdminTrimmed}
                </Typography>
              ) : (
                <DefaultPrivacyPolicyContent
                  lang={activeAdminLang}
                  customSystemName={customSystemName}
                  headingVariant="h3"
                />
              )}
            </Box>
          </Stack>
        ) : visitorCustomText ? (
          <Typography
            component="div"
            variant="body1"
            lang={currentLang}
            sx={{ whiteSpace: "pre-wrap", lineHeight: 1.7, color: "text.primary" }}
          >
            {visitorCustomText}
          </Typography>
        ) : (
          <DefaultPrivacyPolicyContent lang={currentLang} customSystemName={customSystemName} />
        )}
      </CardContent>
    </Card>
  );
}
