import AddIcon from "@mui/icons-material/Add";
import DownloadIcon from "@mui/icons-material/Download";
import TuneIcon from "@mui/icons-material/Tune";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Fab,
  FormControlLabel,
  Link as MuiLink,
  Stack,
  Switch,
  Tooltip,
  Typography,
} from "@mui/material";
import { DataGrid, type GridColDef } from "@mui/x-data-grid";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";
import { api, getErrorCode } from "../api/client";
import { FULL_HEIGHT_PAGE_CARD_HEIGHT } from "../components/AppShell";
import { translateError } from "../i18n";
import type { User } from "../types/api";
import { formatDateTimeFi } from "../utils/dateTime";

export function UsersPage() {
  const { t } = useTranslation();
  const [users, setUsers] = useState<User[]>([]);
  const [openRegistration, setOpenRegistration] = useState(false);
  const [disabledUsersVisible, setDisabledUsersVisible] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError("");
      try {
        const [usersData, settingsData] = await Promise.all([api.getUsers(), api.getSettings()]);
        if (active) {
          setUsers(usersData);
          setOpenRegistration(settingsData.open_registration);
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

  async function handleToggleOpenRegistration(checked: boolean) {
    setError("");
    const prev = openRegistration;
    setOpenRegistration(checked);
    try {
      await api.updateSettings({ open_registration: checked });
    } catch (err) {
      setOpenRegistration(prev);
      setError(getErrorCode(err));
    }
  }

  async function handleToggleUserEnabled(username: string, enabled: boolean) {
    setError("");
    const disabled = !enabled;
    setUsers((prev) => prev.map((u) => (u.username === username ? { ...u, disabled } : u)));
    try {
      await api.updateUserDisabled(username, disabled);
    } catch (err) {
      setUsers((prev) =>
        prev.map((u) => (u.username === username ? { ...u, disabled: !disabled } : u)),
      );
      setError(getErrorCode(err));
    }
  }

  const visibleUsers = disabledUsersVisible ? users : users.filter((u) => !u.disabled);

  const columns: GridColDef<User>[] = [
    {
      field: "username",
      headerName: t("common.username"),
      flex: 1,
      minWidth: 140,
      renderCell: (params) => (
        <MuiLink component={RouterLink} to={`/user/${params.row.username}`} underline="hover">
          {params.row.username}
        </MuiLink>
      ),
    },
    {
      field: "name",
      headerName: t("common.name"),
      flex: 1.3,
      minWidth: 170,
    },
    {
      field: "created_at",
      headerName: t("common.createdAt"),
      width: 170,
      valueFormatter: (value: string) => formatDateTimeFi(value),
    },
    {
      field: "disabled",
      headerName: t("user.enabled"),
      width: 120,
      type: "boolean",
      valueGetter: (_value, row) => !row.disabled,
      renderCell: (params) => (
        <Switch
          size="small"
          checked={!params.row.disabled}
          slotProps={{ input: { "aria-label": `${t("user.enabled")} ${params.row.username}` } }}
          onChange={(e) => void handleToggleUserEnabled(params.row.username, e.target.checked)}
        />
      ),
    },
  ];

  return (
    <>
      <Card
        sx={{
          display: "flex",
          flexDirection: "column",
          height: FULL_HEIGHT_PAGE_CARD_HEIGHT,
          minHeight: 560,
        }}
      >
        <CardContent
          sx={{
            p: { xs: 2, sm: 3 },
            "&:last-child": { pb: { xs: 2, sm: 3 } },
            display: "flex",
            flexDirection: "column",
            flex: 1,
            minHeight: 0,
          }}
        >
          <Typography variant="h1" sx={{ mb: 2 }}>
            {t("user.users")}
          </Typography>

          {error && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {translateError(t, error)}
            </Alert>
          )}

          <Stack spacing={1} sx={{ mb: 2.5 }}>
            <FormControlLabel
              control={
                <Switch
                  checked={openRegistration}
                  onChange={(e) => void handleToggleOpenRegistration(e.target.checked)}
                />
              }
              label={t("user.openRegistrationToggle")}
            />
            <FormControlLabel
              control={
                <Switch
                  checked={disabledUsersVisible}
                  onChange={(e) => setDisabledUsersVisible(e.target.checked)}
                />
              }
              label={t("user.disabledUsersVisibleToggle")}
            />
          </Stack>

          <Stack direction="row" spacing={1.5} sx={{ mb: 2.5, flexWrap: "wrap", gap: 1 }}>
            <Button
              component={RouterLink}
              to="/required-user-details"
              variant="outlined"
              size="small"
              startIcon={<TuneIcon />}
            >
              {t("user.requiredUserDetails")}
            </Button>
            <Button
              component="a"
              href="/api/users_csv"
              target="_blank"
              rel="noopener noreferrer"
              download
              variant="outlined"
              size="small"
              startIcon={<DownloadIcon />}
            >
              {t("user.csvExport")}
            </Button>
            <Button
              component={RouterLink}
              to="/create-user"
              variant="contained"
              size="small"
              startIcon={<AddIcon />}
            >
              {t("user.createUser")}
            </Button>
          </Stack>

          <Box
            sx={{ flex: 1, minHeight: 0, width: "100%", display: "flex", flexDirection: "column" }}
          >
            <DataGrid
              rows={visibleUsers}
              columns={columns}
              getRowId={(row) => row.username}
              loading={loading}
              disableRowSelectionOnClick
              pageSizeOptions={[25, 50, 100]}
              initialState={{
                pagination: { paginationModel: { pageSize: 25, page: 0 } },
              }}
              sx={{ "& .MuiDataGrid-footerContainer": { pr: 8 } }}
            />
          </Box>
        </CardContent>
      </Card>

      <Tooltip title={t("user.createUser")}>
        <Fab
          component={RouterLink}
          to="/create-user"
          color="primary"
          aria-label={t("user.createUser")}
          sx={{ position: "fixed", right: 24, bottom: 24 }}
        >
          <AddIcon />
        </Fab>
      </Tooltip>
    </>
  );
}
