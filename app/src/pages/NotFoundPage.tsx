import { Card, CardContent, Typography } from "@mui/material";
import { useTranslation } from "react-i18next";
import { RouterButton } from "../components/RouterLinks";
import { useApp } from "../context/AppContext";

export function NotFoundPage() {
  const { user, publicCalendar } = useApp();
  const { t } = useTranslation();
  const canViewCalendar = Boolean(user || publicCalendar);

  return (
    <Card sx={{ maxWidth: 540, mx: "auto", mt: 4 }}>
      <CardContent sx={{ p: 3 }}>
        <Typography variant="h1" sx={{ mb: 1.5 }}>
          404 – {t("notFound.pageNotFound")}
        </Typography>
        <RouterButton to={canViewCalendar ? "/calendar" : "/login"} variant="contained">
          {canViewCalendar ? t("notFound.backToHome") : t("auth.backToLogin")}
        </RouterButton>
      </CardContent>
    </Card>
  );
}
