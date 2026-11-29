import { Button, Card, CardContent, Typography } from "@mui/material";
import { Link as RouterLink } from "react-router";
import { t } from "../i18n/localize";

export function NotFoundPage() {
  return (
    <Card sx={{ maxWidth: 540, mx: "auto", mt: 4 }}>
      <CardContent sx={{ p: 3 }}>
        <Typography variant="h1" sx={{ mb: 1.5 }}>
          404 – {t("page_not_found")}
        </Typography>
        <Button component={RouterLink} to="/calendar" variant="contained">
          {t("back_to_home")}
        </Button>
      </CardContent>
    </Card>
  );
}
