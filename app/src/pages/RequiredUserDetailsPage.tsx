import AddIcon from "@mui/icons-material/Add";
import DeleteIcon from "@mui/icons-material/Delete";
import SaveIcon from "@mui/icons-material/Save";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  MenuItem,
  Paper,
  Stack,
  Typography,
} from "@mui/material";
import { DataGrid, type GridColDef } from "@mui/x-data-grid";
import { enUS as dataGridEnUS, fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { revalidateLogic, useStore } from "@tanstack/react-form";
import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { z } from "zod";
import { getErrorCode } from "../api/client";
import { useSettingsQuery, useUpdateSettingsMutation } from "../api/queries/core";
import { FULL_HEIGHT_PAGE_CARD_HEIGHT } from "../components/AppShell";
import { useAppForm, useSyncQueryForm } from "../forms";
import { normalizeLanguage, translateError, type TranslationKey } from "../i18n";
import type { CustomUserDetail } from "../types/api";

const EMPTY_FIELDS: CustomUserDetail[] = [];

interface NewFieldFormValues {
  name: string;
  type: "0" | "1";
  options: string;
  depFieldName: string;
  depOptionValue: string;
  unique: boolean;
  restricted: boolean;
}

const DEFAULT_NEW_FIELD_VALUES: NewFieldFormValues = {
  name: "",
  type: "0",
  options: "",
  depFieldName: "",
  depOptionValue: "",
  unique: false,
  restricted: false,
};

const customUserDetailSchema = z.object({
  name: z.string().min(1, { message: "missing_parameter" }),
  type: z.union([z.literal(0), z.literal(1)]),
  options: z.array(z.string()),
  dependency: z
    .object({
      name: z.string(),
      value: z.string(),
    })
    .nullable()
    .optional(),
  unique: z.boolean(),
  restricted: z.boolean(),
});

const detailsListFormSchema = z.object({
  fields: z.array(customUserDetailSchema),
});

function parseCommaOptions(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function createNewFieldSchema(existingFields: readonly CustomUserDetail[]) {
  return z
    .object({
      name: z.string(),
      type: z.enum(["0", "1"]),
      options: z.string(),
      depFieldName: z.string(),
      depOptionValue: z.string(),
      unique: z.boolean(),
      restricted: z.boolean(),
    })
    .superRefine((data, ctx) => {
      const trimmedName = data.name.trim();
      if (trimmedName.length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["name"],
          message: "missing_parameter",
        });
      } else if (existingFields.some((f) => f.name === trimmedName)) {
        ctx.addIssue({
          code: "custom",
          path: ["name"],
          message: "already_exists",
        });
      }

      if (data.type === "1" && parseCommaOptions(data.options).length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["options"],
          message: "missing_parameter",
        });
      }
    });
}

export function RequiredUserDetailsPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const settingsQuery = useSettingsQuery();
  const updateSettingsMutation = useUpdateSettingsMutation();

  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const serverFields = settingsQuery.data?.user_details ?? EMPTY_FIELDS;
  const loading = settingsQuery.isPending;
  const saving = updateSettingsMutation.isPending;
  const displayedError = error || (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");

  async function handleSave(fields: CustomUserDetail[]): Promise<boolean> {
    setError("");
    setSuccess("");
    try {
      await updateSettingsMutation.mutateAsync({ user_details: fields });
      setSuccess("user.requiredUserDetailsUpdated");
      return true;
    } catch (err) {
      setError(getErrorCode(err));
      return false;
    }
  }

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
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("user.requiredUserDetails")}
        </Typography>

        {displayedError && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {translateError(t, displayedError)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2 }}>
            {t(success)}
          </Alert>
        )}

        {loading ? (
          <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress aria-label={t("common.loading")} />
          </Box>
        ) : (
          <RequiredUserDetailsEditor
            serverFields={serverFields}
            saving={saving}
            onClearSuccess={() => setSuccess("")}
            onSave={handleSave}
            onCancel={() => void navigate({ to: "/users" })}
          />
        )}
      </CardContent>
    </Card>
  );
}

interface RequiredUserDetailsEditorProps {
  serverFields: CustomUserDetail[];
  saving: boolean;
  onClearSuccess: () => void;
  onSave: (fields: CustomUserDetail[]) => Promise<boolean>;
  onCancel: () => void;
}

function RequiredUserDetailsEditor({
  serverFields,
  saving,
  onClearSuccess,
  onSave,
  onCancel,
}: RequiredUserDetailsEditorProps) {
  const { t, i18n } = useTranslation();

  const detailsForm = useAppForm({
    defaultValues: { fields: serverFields },
    validators: {
      onSubmit: detailsListFormSchema,
    },
    onSubmit: async ({ value }) => {
      const ok = await onSave(value.fields);
      if (ok) {
        detailsForm.reset({ fields: value.fields });
      }
    },
  });

  useSyncQueryForm(detailsForm, { fields: serverFields });

  const fields = useStore(detailsForm.store, (state) => state.values.fields);
  const dropdownFields = fields.filter((f) => f.type === 1);
  const newFieldSchema = createNewFieldSchema(fields);

  const newFieldForm = useAppForm({
    defaultValues: DEFAULT_NEW_FIELD_VALUES,
    validationLogic: revalidateLogic({ mode: "submit", modeAfterSubmission: "change" }),
    validators: {
      onDynamic: newFieldSchema,
    },
    onSubmit: ({ value }) => {
      const trimmedName = value.name.trim();
      const fieldType: 0 | 1 = value.type === "1" ? 1 : 0;
      const parsedOptions = parseCommaOptions(value.options);
      const selectedDepField = dropdownFields.find((f) => f.name === value.depFieldName) ?? null;
      const depOptions = selectedDepField?.options ?? [];

      const nextField: CustomUserDetail = {
        name: trimmedName,
        type: fieldType,
        options: fieldType === 1 ? parsedOptions : [],
        unique: value.unique,
        restricted: value.restricted,
        ...(selectedDepField && value.depOptionValue && depOptions.includes(value.depOptionValue)
          ? {
              dependency: {
                name: selectedDepField.name,
                value: value.depOptionValue,
              },
            }
          : {}),
      };

      detailsForm.pushFieldValue("fields", nextField);
      newFieldForm.reset(DEFAULT_NEW_FIELD_VALUES);
      onClearSuccess();
    },
  });

  function handleDeleteField(name: string) {
    const index = fields.findIndex((f) => f.name === name);
    if (index === -1) {
      return;
    }
    void detailsForm.removeFieldValue("fields", index);
    if (newFieldForm.getFieldValue("depFieldName") === name) {
      newFieldForm.setFieldValue("depFieldName", "");
      newFieldForm.setFieldValue("depOptionValue", "");
    }
    onClearSuccess();
  }

  const columns: GridColDef<CustomUserDetail>[] = [
    {
      field: "name",
      headerName: t("common.name"),
      flex: 1,
      minWidth: 140,
    },
    {
      field: "type",
      headerName: t("user.type"),
      width: 140,
      valueFormatter: (value: 0 | 1) => (value === 0 ? t("user.text") : t("user.dropdownMenu")),
    },
    {
      field: "unique",
      headerName: t("user.unique"),
      width: 95,
      valueFormatter: (value: boolean) => (value ? t("common.yes") : t("common.no")),
    },
    {
      field: "restricted",
      headerName: t("user.adminRestricted"),
      width: 145,
      valueFormatter: (value: boolean) => (value ? t("common.yes") : t("common.no")),
    },
    {
      field: "options",
      headerName: t("user.options"),
      flex: 1.4,
      minWidth: 160,
      valueGetter: (_value, row) => row.options.join(", "),
    },
    {
      field: "dependency",
      headerName: t("user.dependency"),
      flex: 1.4,
      minWidth: 160,
      valueGetter: (_value, row) =>
        row.dependency?.name && row.dependency.value
          ? `${row.dependency.name} = ${row.dependency.value}`
          : "",
    },
    {
      field: "actions",
      headerName: t("common.actions"),
      width: 120,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Button
          size="small"
          color="error"
          variant="outlined"
          startIcon={<DeleteIcon aria-hidden="true" />}
          aria-label={`${t("common.delete")} ${params.row.name}`}
          onClick={() => handleDeleteField(params.row.name)}
        >
          {t("common.delete")}
        </Button>
      ),
    },
  ];

  return (
    <Stack spacing={3} sx={{ flex: 1, minHeight: 0 }}>
      <Paper variant="outlined" sx={{ p: 2.5, bgcolor: "action.hover" }}>
        <Typography variant="h2" sx={{ mb: 2, fontSize: "1.1rem" }}>
          {t("user.newField")}
        </Typography>
        <Box
          component="form"
          onSubmit={(e) => {
            e.preventDefault();
            void newFieldForm.handleSubmit();
          }}
          noValidate
        >
          <Stack spacing={2}>
            <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
              <newFieldForm.AppField name="name">
                {(field) => <field.TextField size="small" label={t("common.name")} fullWidth />}
              </newFieldForm.AppField>

              <newFieldForm.AppField name="type">
                {(field) => (
                  <field.Select
                    size="small"
                    fullWidth={false}
                    sx={{ minWidth: { xs: "100%", sm: 200 } }}
                    label={t("user.type")}
                    labelId="new-field-type-label"
                  >
                    <MenuItem value="0">{t("user.text")}</MenuItem>
                    <MenuItem value="1">{t("user.dropdownMenu")}</MenuItem>
                  </field.Select>
                )}
              </newFieldForm.AppField>
            </Stack>

            <newFieldForm.Subscribe selector={(state) => state.values.type}>
              {(fieldType) =>
                fieldType === "1" ? (
                  <newFieldForm.AppField name="options">
                    {(field) => (
                      <field.TextField
                        size="small"
                        label={t("user.optionsCommaSeparated")}
                        fullWidth
                      />
                    )}
                  </newFieldForm.AppField>
                ) : null
              }
            </newFieldForm.Subscribe>

            {dropdownFields.length > 0 && (
              <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
                <newFieldForm.AppField
                  name="depFieldName"
                  listeners={{
                    onChange: () => {
                      newFieldForm.setFieldValue("depOptionValue", "");
                    },
                  }}
                >
                  {(field) => (
                    <field.Select
                      size="small"
                      label={t("user.dependencyField")}
                      labelId="dep-field-label"
                      normalizeDisplayValue={(value) =>
                        dropdownFields.some((f) => f.name === value) ? value : ""
                      }
                    >
                      <MenuItem value="">
                        <em>—</em>
                      </MenuItem>
                      {dropdownFields.map((dropdownField) => (
                        <MenuItem key={dropdownField.name} value={dropdownField.name}>
                          {dropdownField.name}
                        </MenuItem>
                      ))}
                    </field.Select>
                  )}
                </newFieldForm.AppField>

                <newFieldForm.Subscribe selector={(state) => state.values.depFieldName}>
                  {(depFieldName) => {
                    const selectedDepField =
                      dropdownFields.find((f) => f.name === depFieldName) ?? null;
                    const depOptions = selectedDepField?.options ?? [];
                    return (
                      <newFieldForm.AppField name="depOptionValue">
                        {(field) => (
                          <field.Select
                            size="small"
                            label={t("user.dependencyOption")}
                            labelId="dep-option-label"
                            disabled={depOptions.length === 0}
                            normalizeDisplayValue={(value) =>
                              depOptions.includes(value) ? value : ""
                            }
                          >
                            {depOptions.map((opt) => (
                              <MenuItem key={opt} value={opt}>
                                {opt}
                              </MenuItem>
                            ))}
                          </field.Select>
                        )}
                      </newFieldForm.AppField>
                    );
                  }}
                </newFieldForm.Subscribe>
              </Stack>
            )}

            <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
              <newFieldForm.AppField name="unique">
                {(field) => <field.Switch label={t("user.uniqueValue")} />}
              </newFieldForm.AppField>
              <newFieldForm.AppField name="restricted">
                {(field) => <field.Switch label={t("user.adminRestricted")} />}
              </newFieldForm.AppField>
            </Stack>

            <Box>
              <Button
                type="submit"
                variant="contained"
                color="secondary"
                size="small"
                startIcon={<AddIcon />}
                disabled={saving}
              >
                {t("common.add")}
              </Button>
            </Box>
          </Stack>
        </Box>
      </Paper>

      <Box
        sx={{
          flex: 1,
          minHeight: 300,
          width: "100%",
          display: "flex",
          flexDirection: "column",
        }}
      >
        <DataGrid
          rows={fields}
          columns={columns}
          getRowId={(row) => row.name}
          disableRowSelectionOnClick
          hideFooterPagination
          localeText={
            (normalizeLanguage(i18n.language) === "en" ? dataGridEnUS : dataGridFiFI).components
              .MuiDataGrid.defaultProps.localeText
          }
        />
      </Box>

      <Stack direction="row" spacing={1.5}>
        <Button
          variant="contained"
          startIcon={<SaveIcon />}
          disabled={saving}
          onClick={() => void detailsForm.handleSubmit()}
        >
          {t("common.save")}
        </Button>
        <Button variant="text" color="inherit" disabled={saving} onClick={onCancel}>
          {t("common.cancel")}
        </Button>
      </Stack>
    </Stack>
  );
}
