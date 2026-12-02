import ExpandLessIcon from "@mui/icons-material/ExpandLess";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import { Box, Button, Collapse, Stack, Typography, useMediaQuery } from "@mui/material";
import { alpha, useTheme } from "@mui/material/styles";
import { useId, useState, type ReactNode } from "react";

export interface MobileCollapsiblePanelProps {
  /** Label shown on the mobile toggle button, e.g. "Filters" or "Options". */
  label: string;
  /** Optional leading icon on the mobile toggle button. */
  icon?: ReactNode;
  /** Count of active non-default filters/options shown as a compact indicator on mobile. */
  activeCount?: number;
  /** Optional concise summary (such as an active date range) shown while collapsed on mobile. */
  summary?: string;
  /** Optional primary/secondary action buttons kept visible alongside the toggle on mobile. */
  actions?: ReactNode;
  /** Forces the panel open on mobile (e.g., when a validation error requires editing inputs). */
  forceExpanded?: boolean;
  /** Bottom margin applied to the mobile panel container. */
  mb?: number;
  /** Controls rendered directly on sm+ and inside the collapsible surface on xs. */
  children: ReactNode;
}

export function MobileCollapsiblePanel({
  label,
  icon,
  activeCount = 0,
  summary,
  actions,
  forceExpanded = false,
  mb = 1.5,
  children,
}: MobileCollapsiblePanelProps) {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down("sm"));
  const panelId = useId();
  const [manualOpen, setManualOpen] = useState(false);

  if (!isMobile) {
    return <>{children}</>;
  }

  const isOpen = forceExpanded || manualOpen;
  const hasActive = activeCount > 0;
  const buttonLabel = hasActive ? `${label} (${activeCount})` : label;

  return (
    <Box sx={{ mb }}>
      <Stack
        direction="row"
        spacing={1}
        useFlexGap
        sx={{
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
        }}
      >
        <Button
          type="button"
          variant="outlined"
          color={hasActive ? "primary" : "inherit"}
          size="small"
          startIcon={icon}
          endIcon={
            isOpen ? <ExpandLessIcon aria-hidden="true" /> : <ExpandMoreIcon aria-hidden="true" />
          }
          aria-expanded={isOpen}
          aria-controls={panelId}
          onClick={() => setManualOpen((prev) => !prev)}
          sx={(t) => ({
            minHeight: 38,
            ...(hasActive
              ? {
                  bgcolor: alpha(t.palette.primary.main, t.palette.mode === "dark" ? 0.16 : 0.08),
                }
              : {
                  borderColor: t.palette.divider,
                  color: t.palette.text.primary,
                }),
          })}
        >
          {buttonLabel}
        </Button>

        {actions}

        {!actions && summary && !isOpen && (
          <Typography variant="caption" color="text.secondary" sx={{ fontWeight: 500 }}>
            {summary}
          </Typography>
        )}
      </Stack>

      {actions && summary && !isOpen && (
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: "block", mt: 0.75, fontWeight: 500 }}
        >
          {summary}
        </Typography>
      )}

      <Collapse in={isOpen}>
        <Box
          id={panelId}
          sx={(t) => ({
            mt: 1.25,
            p: 1.5,
            border: "1px solid",
            borderColor: "divider",
            borderRadius: 1.5,
            bgcolor:
              t.palette.mode === "dark"
                ? alpha(t.palette.common.white, 0.03)
                : alpha(t.palette.common.black, 0.02),
          })}
        >
          {children}
        </Box>
      </Collapse>
    </Box>
  );
}
