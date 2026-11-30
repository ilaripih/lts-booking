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
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  Switch,
  TextField,
  Typography,
} from "@mui/material";
import { DataGrid, type GridColDef } from "@mui/x-data-grid";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";
import { api, getErrorCode } from "../api/client";
import { FULL_HEIGHT_PAGE_CARD_HEIGHT } from "../components/AppShell";
import { translateError, type TranslationKey } from "../i18n";
import type { CustomUserDetail } from "../types/api";

export function RequiredUserDetailsPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();

  const [fields, setFields] = useState<CustomUserDetail[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const [newFieldName, setNewFieldName] = useState("");
  const [newFieldType, setNewFieldType] = useState<0 | 1>(0);
  const [newFieldOptions, setNewFieldOptions] = useState("");
  const [depFieldName, setDepFieldName] = useState("");
  const [depOptionValue, setDepOptionValue] = useState("");
  const [unique, setUnique] = useState(false);
  const [restricted, setRestricted] = useState(false);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const settings = await api.getSettings();
        if (active) {
          setFields(settings.user_details);
        }
      } catch (err) {
        if (active) {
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
  }, []);

  const dropdownFields = fields.filter((f) => f.type === 1);
  const selectedDepField = dropdownFields.find((f) => f.name === depFieldName) ?? null;
  const depOptions = selectedDepField?.options ?? [];

  const trimmedName = newFieldName.trim();
  const parsedOptions = newFieldOptions
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  const addDisabled =
    trimmedName.length === 0 ||
    fields.some((f) => f.name === trimmedName) ||
    (newFieldType === 1 && parsedOptions.length === 0);

  function handleAddField() {
    if (addDisabled) {
      return;
    }

    const nextField: CustomUserDetail = {
      name: trimmedName,
      type: newFieldType,
      options: newFieldType === 1 ? parsedOptions : [],
      unique,
      restricted,
      ...(selectedDepField && depOptionValue && depOptions.includes(depOptionValue)
        ? {
            dependency: {
              name: selectedDepField.name,
              value: depOptionValue,
            },
          }
        : {}),
    };

    setFields((prev) => [...prev, nextField]);
    setNewFieldName("");
    setNewFieldType(0);
    setNewFieldOptions("");
    setDepFieldName("");
    setDepOptionValue("");
    setUnique(false);
    setRestricted(false);
    setSuccess("");
  }

  function handleDeleteField(name: string) {
    setFields((prev) => prev.filter((f) => f.name !== name));
    if (depFieldName === name) {
      setDepFieldName("");
      setDepOptionValue("");
    }
    setSuccess("");
  }

  async function handleSave() {
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      await api.updateSettings({ user_details: fields });
      setSuccess("user.requiredUserDetailsUpdated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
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

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {translateError(t, error)}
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
          <Stack spacing={3} sx={{ flex: 1, minHeight: 0 }}>
            <Paper variant="outlined" sx={{ p: 2.5, bgcolor: "action.hover" }}>
              <Typography variant="h2" sx={{ mb: 2, fontSize: "1.1rem" }}>
                {t("user.newField")}
              </Typography>
              <Stack spacing={2}>
                <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
                  <TextField
                    size="small"
                    label={t("common.name")}
                    value={newFieldName}
                    onChange={(e) => setNewFieldName(e.target.value)}
                    fullWidth
                  />
                  <FormControl size="small" sx={{ minWidth: { xs: "100%", sm: 200 } }}>
                    <InputLabel id="new-field-type-label">{t("user.type")}</InputLabel>
                    <Select
                      labelId="new-field-type-label"
                      label={t("user.type")}
                      value={String(newFieldType)}
                      onChange={(e) => setNewFieldType(e.target.value === "1" ? 1 : 0)}
                    >
                      <MenuItem value="0">{t("user.text")}</MenuItem>
                      <MenuItem value="1">{t("user.dropdownMenu")}</MenuItem>
                    </Select>
                  </FormControl>
                </Stack>

                {newFieldType === 1 && (
                  <TextField
                    size="small"
                    label={t("user.optionsCommaSeparated")}
                    value={newFieldOptions}
                    onChange={(e) => setNewFieldOptions(e.target.value)}
                    fullWidth
                  />
                )}

                {dropdownFields.length > 0 && (
                  <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
                    <FormControl size="small" fullWidth>
                      <InputLabel id="dep-field-label">{t("user.dependencyField")}</InputLabel>
                      <Select
                        labelId="dep-field-label"
                        label={t("user.dependencyField")}
                        value={depFieldName}
                        onChange={(e) => {
                          setDepFieldName(e.target.value);
                          setDepOptionValue("");
                        }}
                      >
                        <MenuItem value="">
                          <em>—</em>
                        </MenuItem>
                        {dropdownFields.map((field) => (
                          <MenuItem key={field.name} value={field.name}>
                            {field.name}
                          </MenuItem>
                        ))}
                      </Select>
                    </FormControl>

                    <FormControl size="small" fullWidth disabled={depOptions.length === 0}>
                      <InputLabel id="dep-option-label">{t("user.dependencyOption")}</InputLabel>
                      <Select
                        labelId="dep-option-label"
                        label={t("user.dependencyOption")}
                        value={depOptionValue}
                        onChange={(e) => setDepOptionValue(e.target.value)}
                      >
                        {depOptions.map((opt) => (
                          <MenuItem key={opt} value={opt}>
                            {opt}
                          </MenuItem>
                        ))}
                      </Select>
                    </FormControl>
                  </Stack>
                )}

                <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
                  <FormControlLabel
                    control={
                      <Switch checked={unique} onChange={(e) => setUnique(e.target.checked)} />
                    }
                    label={t("user.uniqueValue")}
                  />
                  <FormControlLabel
                    control={
                      <Switch
                        checked={restricted}
                        onChange={(e) => setRestricted(e.target.checked)}
                      />
                    }
                    label={t("user.adminRestricted")}
                  />
                </Stack>

                <Box>
                  <Button
                    variant="contained"
                    color="secondary"
                    size="small"
                    startIcon={<AddIcon />}
                    disabled={addDisabled}
                    onClick={handleAddField}
                  >
                    {t("common.add")}
                  </Button>
                </Box>
              </Stack>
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
              />
            </Box>

            <Stack direction="row" spacing={1.5}>
              <Button
                variant="contained"
                startIcon={<SaveIcon />}
                disabled={saving}
                onClick={() => void handleSave()}
              >
                {t("common.save")}
              </Button>
              <Button
                variant="text"
                color="inherit"
                disabled={saving}
                onClick={() => void navigate("/users")}
              >
                {t("common.cancel")}
              </Button>
            </Stack>
          </Stack>
        )}
      </CardContent>
    </Card>
  );
}
