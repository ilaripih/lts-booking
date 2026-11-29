import { Button, Card, CardContent, Typography } from "@mui/material";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";

export function NotFoundPage() {
  const { t } = useTranslation();

  return (
    <Card sx={{ maxWidth: 540, mx: "auto", mt: 4 }}>
      <CardContent sx={{ p: 3 }}>
        <Typography variant="h1" sx={{ mb: 1.5 }}>
          404 – {t("notFound.pageNotFound")}
        </Typography>
        <Button component={RouterLink} to="/calendar" variant="contained">
          {t("notFound.backToHome")}
        </Button>
      </CardContent>
    </Card>
  );
}
