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
import { api, getErrorCode } from "../api/client";
import { useSettingsQuery, useUpdateSettingsMutation } from "../api/queries/core";
import { useUpdateUserDisabledMutation } from "../api/queries/users";
import { queryKeys } from "../api/queryKeys";
import { AdminResetTwoFactorDialog } from "../components/AdminResetTwoFactorDialog";
import {
  RESPONSIVE_DATAGRID_CARD_HEIGHT,
  RESPONSIVE_DATAGRID_CONTAINER_SX,
} from "../components/AppShell";
import { CursorPaginatedDataGrid } from "../components/CursorPaginatedDataGrid";
import { MobileCollapsiblePanel } from "../components/MobileCollapsiblePanel";
import { RouterButton, RouterMuiLink } from "../components/RouterLinks";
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

async function fetchUsersPageLink(link: string, signal?: AbortSignal): Promise<CursorPage<User>> {
  const data = await api.getUsersPageLink(link, signal);
  return toCursorPage(data);
}

function identityMapRows(users: User[]): User[] {
  return users;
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
  const updateUserDisabledMutation = useUpdateUserDisabledMutation();
  const [optimisticOpenRegistration, setOptimisticOpenRegistration] = useState<boolean | null>(
    null,
  );
  const [disabledUsersVisible, setDisabledUsersVisible] = useState(true);
  const [searchInput, setSearchInput] = useState("");
  const [searchFilter, setSearchFilter] = useState("");
  const [resetTwoFactorUser, setResetTwoFactorUser] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState("");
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
    try {
      await updateUserDisabledMutation.mutateAsync({ username, disabled });
    } catch (err) {
      setActionError(getErrorCode(err));
    }
  }

  function handleResetTwoFactorSuccess(username: string) {
    setResetTwoFactorUser(null);
    setActionError("");
    setActionSuccess(t("twoFactor.adminResetSuccess", { username }));
  }

  function handleClearSearch() {
    setSearchInput("");
    setSearchFilter("");
  }

  async function fetchFirstPage(limit: number, sortModel: GridSortModel, signal?: AbortSignal) {
    const primarySort = sortModel[0];
    const data = await api.getUsersPage(
      {
        limit,
        include_disabled: disabledUsersVisible,
        ...(searchFilter ? { search: searchFilter } : {}),
        sort_by: resolveUserSortField(primarySort?.field),
        sort_desc: primarySort?.sort === "desc",
      },
      signal,
    );
    return toCursorPage(data);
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
          <RouterMuiLink
            to="/user/$username"
            params={{ username: params.row.username }}
            underline="hover"
          >
            {params.row.username}
          </RouterMuiLink>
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
    <RouterButton
      to="/create-user"
      variant="contained"
      size="small"
      startIcon={<AddIcon aria-hidden="true" />}
    >
      {t("user.createUser")}
    </RouterButton>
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
            <RouterButton
              to="/required-user-details"
              variant="outlined"
              size="small"
              startIcon={<TuneIcon aria-hidden="true" />}
            >
              {t("user.requiredUserDetails")}
            </RouterButton>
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
            getQueryKey={queryKeys.usersPage.page}
            fetchFirstPage={fetchFirstPage}
            fetchPageLink={fetchUsersPageLink}
            mapRows={identityMapRows}
            defaultSortModel={DEFAULT_USER_SORT_MODEL}
            sortingOrder={USER_SORTING_ORDER}
            noRowsLabel={searchFilter ? t("user.noMatchingUsers") : undefined}
            onError={setGridError}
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
