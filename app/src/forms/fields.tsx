import {
  FormControl,
  FormControlLabel,
  FormHelperText,
  InputLabel,
  Select,
  Switch,
  TextField,
  type FormControlProps,
  type SelectProps,
  type SwitchProps,
  type TextFieldProps,
} from "@mui/material";
import type { SxProps, Theme } from "@mui/material/styles";
import { useId, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { getFieldErrorMessage } from "./errors";
import { useFieldContext } from "./formContext";

export type FormTextFieldProps = Omit<
  TextFieldProps,
  "name" | "value" | "onChange" | "onBlur" | "error"
>;

export function FormTextField({ helperText, slotProps, ...props }: FormTextFieldProps) {
  const field = useFieldContext<string>();
  const { t } = useTranslation();
  const errorMessage = getFieldErrorMessage(t, field.state.meta);
  const existingHelperProps = slotProps?.formHelperText;

  return (
    <TextField
      {...props}
      name={field.name}
      value={field.state.value}
      onChange={(event) => field.handleChange(event.target.value)}
      onBlur={field.handleBlur}
      error={Boolean(errorMessage)}
      helperText={errorMessage ?? helperText}
      slotProps={{
        ...slotProps,
        ...(errorMessage
          ? {
              formHelperText:
                typeof existingHelperProps === "function"
                  ? (ownerState) => ({
                      role: "alert",
                      ...existingHelperProps(ownerState),
                    })
                  : {
                      role: "alert",
                      ...existingHelperProps,
                    },
            }
          : {}),
      }}
    />
  );
}

export interface FormSelectProps {
  label: string;
  labelId?: string;
  children: ReactNode;
  helperText?: ReactNode;
  disabled?: boolean;
  required?: boolean;
  fullWidth?: boolean;
  size?: FormControlProps["size"];
  sx?: SxProps<Theme>;
  /**
   * Optional display value sanitizer (e.g. mapping stale/unknown values to `""`)
   * so MUI Select does not warn on out-of-range option values.
   */
  normalizeDisplayValue?: (value: string) => string;
  selectProps?: Omit<
    SelectProps<string>,
    "label" | "labelId" | "name" | "value" | "onChange" | "onBlur" | "multiple" | "children"
  >;
}

export function FormSelect({
  label,
  labelId,
  children,
  helperText,
  disabled,
  required,
  fullWidth = true,
  size,
  sx,
  normalizeDisplayValue,
  selectProps,
}: FormSelectProps) {
  const field = useFieldContext<string>();
  const { t } = useTranslation();
  const generatedLabelId = useId();
  const resolvedLabelId = labelId ?? generatedLabelId;
  const errorMessage = getFieldErrorMessage(t, field.state.meta);
  const displayedHelper = errorMessage ?? helperText;
  const displayValue = normalizeDisplayValue
    ? normalizeDisplayValue(field.state.value)
    : field.state.value;

  return (
    <FormControl
      fullWidth={fullWidth}
      size={size}
      required={required}
      disabled={disabled}
      error={Boolean(errorMessage)}
      sx={sx}
    >
      <InputLabel id={resolvedLabelId}>{label}</InputLabel>
      <Select<string>
        {...selectProps}
        labelId={resolvedLabelId}
        label={label}
        name={field.name}
        value={displayValue}
        onChange={(event) => field.handleChange(event.target.value)}
        onBlur={field.handleBlur}
      >
        {children}
      </Select>
      {displayedHelper && (
        <FormHelperText role={errorMessage ? "alert" : undefined}>{displayedHelper}</FormHelperText>
      )}
    </FormControl>
  );
}

export interface FormMultiSelectProps {
  label: string;
  labelId?: string;
  children: ReactNode;
  helperText?: ReactNode;
  disabled?: boolean;
  required?: boolean;
  fullWidth?: boolean;
  size?: FormControlProps["size"];
  sx?: SxProps<Theme>;
  renderValue?: SelectProps<string[]>["renderValue"];
  selectProps?: Omit<
    SelectProps<string[]>,
    | "label"
    | "labelId"
    | "name"
    | "value"
    | "onChange"
    | "onBlur"
    | "multiple"
    | "renderValue"
    | "children"
  >;
}

export function FormMultiSelect({
  label,
  labelId,
  children,
  helperText,
  disabled,
  required,
  fullWidth = true,
  size,
  sx,
  renderValue,
  selectProps,
}: FormMultiSelectProps) {
  const field = useFieldContext<string[]>();
  const { t } = useTranslation();
  const generatedLabelId = useId();
  const resolvedLabelId = labelId ?? generatedLabelId;
  const errorMessage = getFieldErrorMessage(t, field.state.meta);
  const displayedHelper = errorMessage ?? helperText;

  return (
    <FormControl
      fullWidth={fullWidth}
      size={size}
      required={required}
      disabled={disabled}
      error={Boolean(errorMessage)}
      sx={sx}
    >
      <InputLabel id={resolvedLabelId}>{label}</InputLabel>
      <Select<string[]>
        {...selectProps}
        multiple
        labelId={resolvedLabelId}
        label={label}
        name={field.name}
        value={field.state.value}
        onChange={(event) => {
          const raw = event.target.value;
          field.handleChange(typeof raw === "string" ? raw.split(",") : raw);
        }}
        onBlur={field.handleBlur}
        renderValue={renderValue}
      >
        {children}
      </Select>
      {displayedHelper && (
        <FormHelperText role={errorMessage ? "alert" : undefined}>{displayedHelper}</FormHelperText>
      )}
    </FormControl>
  );
}

export interface FormSwitchProps {
  label: ReactNode;
  disabled?: boolean;
  sx?: SxProps<Theme>;
  switchProps?: Omit<SwitchProps, "checked" | "onChange" | "onBlur" | "name" | "disabled">;
}

export function FormSwitch({ label, disabled, sx, switchProps }: FormSwitchProps) {
  const field = useFieldContext<boolean>();

  return (
    <FormControlLabel
      sx={sx}
      control={
        <Switch
          {...switchProps}
          name={field.name}
          checked={field.state.value}
          onChange={(event) => field.handleChange(event.target.checked)}
          onBlur={field.handleBlur}
          disabled={disabled}
        />
      }
      label={label}
    />
  );
}
