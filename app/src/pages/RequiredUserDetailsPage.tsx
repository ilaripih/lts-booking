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
import { useNavigate } from "react-router";
import { api, getErrorCode } from "../api/client";
import { t } from "../i18n/localize";
import type { CustomUserDetail } from "../types/api";

export function RequiredUserDetailsPage() {
  const navigate = useNavigate();

  const [fields, setFields] = useState<CustomUserDetail[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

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
      setSuccess("required_user_details_updated");
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSaving(false);
    }
  }

  const columns: GridColDef<CustomUserDetail>[] = [
    {
      field: "name",
      headerName: t("name"),
      flex: 1,
      minWidth: 140,
    },
    {
      field: "type",
      headerName: t("type"),
      width: 140,
      valueFormatter: (value: 0 | 1) => (value === 0 ? t("text") : t("dropdown_menu")),
    },
    {
      field: "unique",
      headerName: t("unique"),
      width: 95,
      valueFormatter: (value: boolean) => (value ? t("true") : t("false")),
    },
    {
      field: "restricted",
      headerName: t("admin_restricted"),
      width: 145,
      valueFormatter: (value: boolean) => (value ? t("true") : t("false")),
    },
    {
      field: "options",
      headerName: t("options"),
      flex: 1.4,
      minWidth: 160,
      valueGetter: (_value, row) => row.options.join(", "),
    },
    {
      field: "dependency",
      headerName: t("dependency"),
      flex: 1.4,
      minWidth: 160,
      valueGetter: (_value, row) =>
        row.dependency?.name && row.dependency.value
          ? `${row.dependency.name} = ${row.dependency.value}`
          : "",
    },
    {
      field: "actions",
      headerName: "",
      width: 110,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Button
          size="small"
          color="error"
          variant="outlined"
          startIcon={<DeleteIcon />}
          onClick={() => handleDeleteField(params.row.name)}
        >
          {t("delete")}
        </Button>
      ),
    },
  ];

  return (
    <Card>
      <CardContent sx={{ p: { xs: 2, sm: 3.5 } }}>
        <Typography variant="h1" sx={{ mb: 2.5 }}>
          {t("required_user_details")}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {t(error)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2 }}>
            {t(success)}
          </Alert>
        )}

        {loading ? (
          <Box sx={{ display: "flex", justifyContent: "center", py: 6 }}>
            <CircularProgress />
          </Box>
        ) : (
          <Stack spacing={3}>
            <Paper variant="outlined" sx={{ p: 2.5, bgcolor: "action.hover" }}>
              <Typography variant="h3" sx={{ mb: 2 }}>
                {t("new_field")}
              </Typography>
              <Stack spacing={2}>
                <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
                  <TextField
                    size="small"
                    label={t("name")}
                    value={newFieldName}
                    onChange={(e) => setNewFieldName(e.target.value)}
                    fullWidth
                  />
                  <FormControl size="small" sx={{ minWidth: 200 }}>
                    <InputLabel id="new-field-type-label">{t("type")}</InputLabel>
                    <Select
                      labelId="new-field-type-label"
                      label={t("type")}
                      value={String(newFieldType)}
                      onChange={(e) => setNewFieldType(e.target.value === "1" ? 1 : 0)}
                    >
                      <MenuItem value="0">{t("text")}</MenuItem>
                      <MenuItem value="1">{t("dropdown_menu")}</MenuItem>
                    </Select>
                  </FormControl>
                </Stack>

                {newFieldType === 1 && (
                  <TextField
                    size="small"
                    label={t("options_comma_separated")}
                    value={newFieldOptions}
                    onChange={(e) => setNewFieldOptions(e.target.value)}
                    fullWidth
                  />
                )}

                {dropdownFields.length > 0 && (
                  <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
                    <FormControl size="small" fullWidth>
                      <InputLabel id="dep-field-label">{t("dependency_field")}</InputLabel>
                      <Select
                        labelId="dep-field-label"
                        label={t("dependency_field")}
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
                      <InputLabel id="dep-option-label">{t("dependency_option")}</InputLabel>
                      <Select
                        labelId="dep-option-label"
                        label={t("dependency_option")}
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
                    label={t("unique_value")}
                  />
                  <FormControlLabel
                    control={
                      <Switch
                        checked={restricted}
                        onChange={(e) => setRestricted(e.target.checked)}
                      />
                    }
                    label={t("admin_restricted")}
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
                    {t("add")}
                  </Button>
                </Box>
              </Stack>
            </Paper>

            <Box sx={{ height: 360, width: "100%" }}>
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
                {t("save")}
              </Button>
              <Button
                variant="text"
                color="inherit"
                disabled={saving}
                onClick={() => void navigate("/users")}
              >
                {t("cancel")}
              </Button>
            </Stack>
          </Stack>
        )}
      </CardContent>
    </Card>
  );
}
