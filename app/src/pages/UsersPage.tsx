import AddIcon from "@mui/icons-material/Add";
import CloseIcon from "@mui/icons-material/Close";
import DownloadIcon from "@mui/icons-material/Download";
import LockResetIcon from "@mui/icons-material/LockReset";
import SearchIcon from "@mui/icons-material/Search";
import TuneIcon from "@mui/icons-material/Tune";
import VerifiedUserIcon from "@mui/icons-material/VerifiedUser";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  FormControlLabel,
  IconButton,
  InputAdornment,
  Link as MuiLink,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
  useMediaQuery,
} from "@mui/material";
import { useTheme } from "@mui/material/styles";
import type { GridColDef, GridSortDirection, GridSortModel } from "@mui/x-data-grid";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink } from "react-router";
import { api, getErrorCode } from "../api/client";
import { useSettingsQuery, useUpdateSettingsMutation } from "../api/queries/core";
import { AdminResetTwoFactorDialog } from "../components/AdminResetTwoFactorDialog";
import {
  RESPONSIVE_DATAGRID_CARD_HEIGHT,
  RESPONSIVE_DATAGRID_CONTAINER_SX,
} from "../components/AppShell";
import { CursorPaginatedDataGrid } from "../components/CursorPaginatedDataGrid";
import { MobileCollapsiblePanel } from "../components/MobileCollapsiblePanel";
import { isOwnerLevel, useApp } from "../context/AppContext";
import { translateError } from "../i18n";
import type { CursorPage, User, UserSortField, UsersPageResponse } from "../types/api";
import { formatDateTimeFi } from "../utils/dateTime";

const USER_SORTING_ORDER: GridSortDirection[] = ["asc", "desc"];
const DEFAULT_USER_SORT_MODEL: GridSortModel = [{ field: "username", sort: "asc" }];
const MAX_USER_SEARCH_LENGTH = 200;

function toCursorPage(resp: UsersPageResponse): CursorPage<User> {
  return {
    items: resp.users,
    limit: resp.limit,
    has_next: resp.has_next,
    has_prev: resp.has_prev,
    next_cursor: resp.next_cursor,
    prev_cursor: resp.prev_cursor,
    links: resp.links,
  };
}

async function fetchUsersPageLink(link: string): Promise<CursorPage<User>> {
  const data = await api.getUsersPageLink(link);
  return toCursorPage(data);
}

function resolveUserSortField(field: string | undefined): UserSortField {
  if (field === "name" || field === "created_at") {
    return field;
  }
  return "username";
}

export function UsersPage() {
  const { t } = useTranslation();
  const { user: currentUser, isOwner } = useApp();
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down("sm"));
  const settingsQuery = useSettingsQuery();
  const updateSettingsMutation = useUpdateSettingsMutation();
  const [optimisticOpenRegistration, setOptimisticOpenRegistration] = useState<boolean | null>(
    null,
  );
  const [disabledUsersVisible, setDisabledUsersVisible] = useState(true);
  const [searchInput, setSearchInput] = useState("");
  const [searchFilter, setSearchFilter] = useState("");
  const [disabledOverrides, setDisabledOverrides] = useState<Record<string, boolean>>({});
  const [twoFactorOverrides, setTwoFactorOverrides] = useState<Record<string, boolean>>({});
  const [resetTwoFactorUser, setResetTwoFactorUser] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState("");
  const [usersReloadToken, setUsersReloadToken] = useState(0);
  const [actionError, setActionError] = useState("");
  const [gridError, setGridError] = useState("");

  const openRegistration =
    optimisticOpenRegistration ?? settingsQuery.data?.open_registration ?? false;

  useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === searchFilter) {
      return undefined;
    }
    const timer = window.setTimeout(() => {
      setSearchFilter(trimmed);
    }, 250);
    return () => {
      window.clearTimeout(timer);
    };
  }, [searchInput, searchFilter]);

  async function handleToggleOpenRegistration(checked: boolean) {
    setActionError("");
    setOptimisticOpenRegistration(checked);
    try {
      await updateSettingsMutation.mutateAsync({ open_registration: checked });
    } catch (err) {
      setActionError(getErrorCode(err));
    } finally {
      setOptimisticOpenRegistration(null);
    }
  }

  async function handleToggleUserEnabled(username: string, enabled: boolean) {
    setActionError("");
    setActionSuccess("");
    const disabled = !enabled;
    setDisabledOverrides((prev) => ({ ...prev, [username]: disabled }));
    try {
      await api.updateUserDisabled(username, disabled);
      if (!disabledUsersVisible && disabled) {
        setUsersReloadToken((prev) => prev + 1);
      }
    } catch (err) {
      setDisabledOverrides((prev) => ({ ...prev, [username]: !disabled }));
      setActionError(getErrorCode(err));
    }
  }

  function handleResetTwoFactorSuccess(username: string) {
    setResetTwoFactorUser(null);
    setTwoFactorOverrides((prev) => ({ ...prev, [username]: false }));
    setActionError("");
    setActionSuccess(t("twoFactor.adminResetSuccess", { username }));
  }

  function handleClearSearch() {
    setSearchInput("");
    setSearchFilter("");
  }

  async function fetchFirstPage(limit: number, sortModel: GridSortModel) {
    const primarySort = sortModel[0];
    const data = await api.getUsersPage({
      limit,
      include_disabled: disabledUsersVisible,
      ...(searchFilter ? { search: searchFilter } : {}),
      sort_by: resolveUserSortField(primarySort?.field),
      sort_desc: primarySort?.sort === "desc",
    });
    return toCursorPage(data);
  }

  function mapRows(users: User[]): User[] {
    return users.map((user) => {
      const disabledOverride = disabledOverrides[user.username];
      const twoFactorOverride = twoFactorOverrides[user.username];
      if (disabledOverride === undefined && twoFactorOverride === undefined) {
        return user;
      }
      return {
        ...user,
        ...(disabledOverride !== undefined ? { disabled: disabledOverride } : {}),
        ...(twoFactorOverride !== undefined ? { two_factor_enabled: twoFactorOverride } : {}),
      };
    });
  }

  const columns: GridColDef<User>[] = [
    {
      field: "username",
      headerName: t("common.username"),
      flex: 1,
      minWidth: 140,
      sortable: true,
      renderCell: (params) => (
        <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
          <MuiLink component={RouterLink} to={`/user/${params.row.username}`} underline="hover">
            {params.row.username}
          </MuiLink>
          {params.row.pending_activation && (
            <Chip
              label={t("user.statusPendingActivation")}
              size="small"
              color="warning"
              variant="outlined"
            />
          )}
        </Stack>
      ),
    },
    {
      field: "name",
      headerName: t("common.name"),
      flex: 1.3,
      minWidth: 170,
      sortable: true,
    },
    {
      field: "level",
      headerName: t("user.level"),
      width: 130,
      sortable: false,
      renderCell: (params) => {
        if (params.row.level === "owner") {
          return <Chip label={t("user.levelOwner")} size="small" color="primary" />;
        }
        if (params.row.level === "admin") {
          return (
            <Chip label={t("user.levelAdmin")} size="small" color="secondary" variant="outlined" />
          );
        }
        return t("user.levelUser");
      },
    },
    {
      field: "two_factor_enabled",
      headerName: t("twoFactor.shortLabel"),
      width: 150,
      sortable: false,
      renderCell: (params) => {
        const enabled = Boolean(params.row.two_factor_enabled);
        if (!enabled) {
          return (
            <Typography variant="body2" color="text.secondary">
              —
            </Typography>
          );
        }
        const canReset =
          (!isOwnerLevel(params.row.level) || isOwner) &&
          params.row.username !== currentUser?.username;
        return (
          <Stack direction="row" spacing={0.5} sx={{ alignItems: "center" }}>
            <Chip
              size="small"
              color="success"
              variant="outlined"
              icon={<VerifiedUserIcon aria-hidden="true" />}
              label={t("twoFactor.statusEnabled")}
            />
            {canReset && (
              <Tooltip title={t("twoFactor.adminResetButton")}>
                <IconButton
                  size="small"
                  color="warning"
                  aria-label={t("twoFactor.adminResetAria", { username: params.row.username })}
                  onClick={() => {
                    setActionError("");
                    setActionSuccess("");
                    setResetTwoFactorUser(params.row.username);
                  }}
                >
                  <LockResetIcon fontSize="small" aria-hidden="true" />
                </IconButton>
              </Tooltip>
            )}
          </Stack>
        );
      },
    },
    {
      field: "created_at",
      headerName: t("common.createdAt"),
      width: 170,
      sortable: true,
      valueFormatter: (value: string) => formatDateTimeFi(value),
    },
    {
      field: "disabled",
      headerName: t("user.enabled"),
      width: 120,
      type: "boolean",
      sortable: false,
      valueGetter: (_value, row) => !row.disabled,
      renderCell: (params) => (
        <Switch
          size="small"
          checked={!params.row.disabled}
          disabled={isOwnerLevel(params.row.level) && !isOwner}
          slotProps={{ input: { "aria-label": `${t("user.enabled")} ${params.row.username}` } }}
          onChange={(e) => void handleToggleUserEnabled(params.row.username, e.target.checked)}
        />
      ),
    },
  ];

  const settingsError = settingsQuery.error ? getErrorCode(settingsQuery.error) : "";
  const displayedError = actionError || gridError || settingsError;
  const createUserButton = (
    <Button
      component={RouterLink}
      to="/create-user"
      variant="contained"
      size="small"
      startIcon={<AddIcon aria-hidden="true" />}
    >
      {t("user.createUser")}
    </Button>
  );

  return (
    <Card
      sx={{
        display: "flex",
        flexDirection: "column",
        height: RESPONSIVE_DATAGRID_CARD_HEIGHT,
        minHeight: { sm: 560 },
      }}
    >
      <CardContent
        sx={{
          p: { xs: 1.5, sm: 3 },
          "&:last-child": { pb: { xs: 1.5, sm: 3 } },
          display: "flex",
          flexDirection: "column",
          flex: 1,
          minHeight: 0,
        }}
      >
        <Typography variant="h1" sx={{ mb: { xs: 1.5, sm: 2 } }}>
          {t("user.users")}
        </Typography>

        {displayedError && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {translateError(t, displayedError)}
          </Alert>
        )}
        {actionSuccess && (
          <Alert severity="success" sx={{ mb: 2 }}>
            {actionSuccess}
          </Alert>
        )}

        <MobileCollapsiblePanel
          label={t("common.options")}
          icon={<TuneIcon aria-hidden="true" />}
          activeCount={disabledUsersVisible ? 0 : 1}
          actions={createUserButton}
        >
          <Stack spacing={1} sx={{ mb: { xs: 1.5, sm: 2.5 } }}>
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

          <Stack
            direction="row"
            spacing={1.25}
            useFlexGap
            sx={{ mb: { xs: 0, sm: 2.5 }, flexWrap: "wrap" }}
          >
            <Button
              component={RouterLink}
              to="/required-user-details"
              variant="outlined"
              size="small"
              startIcon={<TuneIcon aria-hidden="true" />}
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
              startIcon={<DownloadIcon aria-hidden="true" />}
            >
              {t("user.csvExport")}
            </Button>
            {!isMobile && createUserButton}
          </Stack>
        </MobileCollapsiblePanel>

        <TextField
          label={t("user.searchUsers")}
          placeholder={t("user.searchPlaceholder")}
          size="small"
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              setSearchFilter(searchInput.trim());
            } else if (e.key === "Escape" && searchInput) {
              handleClearSearch();
            }
          }}
          slotProps={{
            htmlInput: { maxLength: MAX_USER_SEARCH_LENGTH },
            input: {
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon fontSize="small" color="action" aria-hidden="true" />
                </InputAdornment>
              ),
              endAdornment: searchInput ? (
                <InputAdornment position="end">
                  <IconButton
                    size="small"
                    edge="end"
                    aria-label={t("user.clearSearch")}
                    onClick={handleClearSearch}
                  >
                    <CloseIcon fontSize="small" aria-hidden="true" />
                  </IconButton>
                </InputAdornment>
              ) : undefined,
            },
          }}
          sx={{ mb: { xs: 1.5, sm: 2 }, width: "100%", maxWidth: { sm: 420 } }}
        />

        <Box sx={RESPONSIVE_DATAGRID_CONTAINER_SX}>
          <CursorPaginatedDataGrid<User, User>
            columns={columns}
            getRowId={(row) => row.username}
            queryKey={`${disabledUsersVisible ? "all" : "enabled"}|${searchFilter}`}
            reloadToken={usersReloadToken}
            fetchFirstPage={fetchFirstPage}
            fetchPageLink={fetchUsersPageLink}
            mapRows={mapRows}
            defaultSortModel={DEFAULT_USER_SORT_MODEL}
            sortingOrder={USER_SORTING_ORDER}
            noRowsLabel={searchFilter ? t("user.noMatchingUsers") : undefined}
            onError={setGridError}
            onPageLoaded={() => {
              setDisabledOverrides({});
              setTwoFactorOverrides({});
            }}
          />
        </Box>

        <AdminResetTwoFactorDialog
          username={resetTwoFactorUser}
          onClose={() => setResetTwoFactorUser(null)}
          onSuccess={handleResetTwoFactorSuccess}
        />
      </CardContent>
    </Card>
  );
}
