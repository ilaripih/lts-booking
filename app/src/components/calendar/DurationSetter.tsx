import AddIcon from "@mui/icons-material/Add";
import RemoveIcon from "@mui/icons-material/Remove";
import { Box, Button, IconButton, Stack, Typography } from "@mui/material";
import { alpha } from "@mui/material/styles";
import { useTranslation } from "react-i18next";

export const FILTER_DURATION_OPTIONS = [30, 60, 90, 120, 150, 180, 210, 240];

export interface DurationSetterProps {
  value: number;
  allowedDurations: number[];
  hourOnly?: boolean;
  compact?: boolean;
  accentColor?: "primary" | "secondary";
  disabled?: boolean;
  onChange: (nextDuration: number) => void;
}

export function DurationSetter({
  value,
  allowedDurations,
  hourOnly = false,
  compact = false,
  accentColor = "primary",
  disabled = false,
  onChange,
}: DurationSetterProps) {
  const { t } = useTranslation();

  const validSet = new Set(allowedDurations);
  const hours = Math.floor(value / 60);
  const mins = value % 60;

  let decrementTarget: number | null = null;
  if (hours > 0) {
    if (validSet.has((hours - 1) * 60 + mins)) {
      decrementTarget = (hours - 1) * 60 + mins;
    } else if (!hourOnly && validSet.has((hours - 1) * 60 + 30)) {
      decrementTarget = (hours - 1) * 60 + 30;
    } else {
      const lower = allowedDurations.filter((d) => d < hours * 60);
      decrementTarget = lower.length > 0 ? lower[lower.length - 1] : null;
    }
  }

  let incrementTarget: number | null = null;
  if (validSet.has((hours + 1) * 60 + mins)) {
    incrementTarget = (hours + 1) * 60 + mins;
  } else if (validSet.has((hours + 1) * 60)) {
    incrementTarget = (hours + 1) * 60;
  }

  const zeroTarget = hours * 60;
  const thirtyTarget = hours * 60 + 30;
  const canSelectZero = validSet.has(zeroTarget);
  const canSelectThirty = !hourOnly && validSet.has(thirtyTarget);

  const btnSize = compact ? 30 : 38;

  return (
    <Stack
      direction="row"
      spacing={compact ? 0.75 : 1.25}
      sx={{ alignItems: "stretch", width: "100%" }}
    >
      {/* Hours Stepper */}
      <Box
        sx={(theme) => ({
          flex: 1,
          minWidth: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          p: compact ? 0.35 : 0.6,
          borderRadius: compact ? 1.25 : 1.75,
          border: "1px solid",
          borderColor: "divider",
          bgcolor: theme.palette.mode === "dark" ? "#20252c" : theme.palette.grey[50],
        })}
      >
        <IconButton
          type="button"
          size="small"
          aria-label={t("calendar.decreaseHours")}
          disabled={disabled || decrementTarget === null}
          onClick={() => {
            if (decrementTarget !== null) {
              onChange(decrementTarget);
            }
          }}
          sx={{
            width: btnSize,
            height: btnSize,
            border: "1px solid",
            borderColor: "divider",
            borderRadius: compact ? 1 : 1.25,
            bgcolor: "background.paper",
          }}
        >
          <RemoveIcon fontSize="small" />
        </IconButton>

        <Box sx={{ textAlign: "center", px: 0.75, minWidth: compact ? 36 : 52 }}>
          <Typography
            component="span"
            sx={{
              display: "block",
              fontSize: compact ? "0.82rem" : "0.95rem",
              fontWeight: 700,
              lineHeight: 1.15,
              fontVariantNumeric: "tabular-nums",
            }}
          >
            {hours} h
          </Typography>
          {!compact && (
            <Typography
              component="span"
              sx={{
                display: "block",
                fontSize: "0.68rem",
                color: "text.secondary",
                lineHeight: 1.15,
              }}
            >
              {t("calendar.hours")}
            </Typography>
          )}
        </Box>

        <IconButton
          type="button"
          size="small"
          aria-label={t("calendar.increaseHours")}
          disabled={disabled || incrementTarget === null}
          onClick={() => {
            if (incrementTarget !== null) {
              onChange(incrementTarget);
            }
          }}
          sx={{
            width: btnSize,
            height: btnSize,
            border: "1px solid",
            borderColor: "divider",
            borderRadius: compact ? 1 : 1.25,
            bgcolor: "background.paper",
          }}
        >
          <AddIcon fontSize="small" />
        </IconButton>
      </Box>

      {/* Minutes Toggle (hidden when court only allows full hours) */}
      {!hourOnly && (
        <Box
          component="fieldset"
          aria-label={t("calendar.minutes")}
          sx={(theme) => ({
            m: 0,
            flexShrink: 0,
            display: "flex",
            alignItems: "center",
            gap: compact ? 0.35 : 0.6,
            p: compact ? 0.35 : 0.6,
            borderRadius: compact ? 1.25 : 1.75,
            border: "1px solid",
            borderColor: "divider",
            bgcolor: theme.palette.mode === "dark" ? "#20252c" : theme.palette.grey[50],
          })}
        >
          {[
            { minutes: 0, target: zeroTarget, enabled: canSelectZero },
            { minutes: 30, target: thirtyTarget, enabled: canSelectThirty },
          ].map((opt) => {
            const selected = mins === opt.minutes;
            const label = compact
              ? `:${String(opt.minutes).padStart(2, "0")}`
              : `${String(opt.minutes).padStart(2, "0")} min`;
            return (
              <Button
                key={opt.minutes}
                type="button"
                size="small"
                variant={selected ? "contained" : "outlined"}
                color={selected ? accentColor : "inherit"}
                aria-pressed={selected}
                disabled={disabled || !opt.enabled}
                onClick={() => onChange(opt.target)}
                sx={(theme) => ({
                  minWidth: compact ? 42 : 64,
                  minHeight: btnSize,
                  px: compact ? 0.75 : 1.25,
                  py: 0,
                  fontSize: compact ? "0.75rem" : "0.82rem",
                  fontWeight: 700,
                  fontVariantNumeric: "tabular-nums",
                  borderRadius: compact ? 1 : 1.25,
                  borderColor: selected ? undefined : "divider",
                  bgcolor: selected ? undefined : "background.paper",
                  ...(!selected
                    ? {
                        "&:hover": {
                          bgcolor: alpha(
                            theme.palette[accentColor].main,
                            theme.palette.mode === "dark" ? 0.16 : 0.08,
                          ),
                        },
                      }
                    : {}),
                })}
              >
                {label}
              </Button>
            );
          })}
        </Box>
      )}
    </Stack>
  );
}
