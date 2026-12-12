import AddIcon from "@mui/icons-material/Add";
import DeleteIcon from "@mui/icons-material/Delete";
import EditIcon from "@mui/icons-material/Edit";
import EventBusyIcon from "@mui/icons-material/EventBusy";
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  FormControlLabel,
  IconButton,
  Link as MuiLink,
  List,
  ListItem,
  ListItemText,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import { useEffect, useId, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, useNavigate } from "react-router";
import { api, getErrorCode } from "../api/client";
import {
  useDeleteCourtMutation,
  useSettingsQuery,
  useUpdateSettingsMutation,
} from "../api/queries/core";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { CourtClosureDialog } from "../components/CourtClosureDialog";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import type { Court, CourtClosure } from "../types/api";
import { formatClosureDateRange, getClosedCourtIdsForDate } from "../utils/courtClosures";
import { getHelsinkiTodayStr } from "../utils/dateTime";

const EMPTY_GROUPS: string[] = [];

export function CourtsPage() {
  const { courts, courtsLoading } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const addGroupTitleId = useId();
  const settingsQuery = useSettingsQuery();
  const updateSettingsMutation = useUpdateSettingsMutation();
  const deleteCourtMutation = useDeleteCourtMutation();

  const groups = settingsQuery.data?.groups ?? EMPTY_GROUPS;
  const loadingGroups = settingsQuery.isPending;

  const [closures, setClosures] = useState<CourtClosure[]>([]);
  const [loadingClosures, setLoadingClosures] = useState(true);
  const [showPastClosures, setShowPastClosures] = useState(false);

  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const [addGroupOpen, setAddGroupOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");
  const [savingGroup, setSavingGroup] = useState(false);

  const [closureDialogOpen, setClosureDialogOpen] = useState(false);
  const [editingClosure, setEditingClosure] = useState<CourtClosure | null>(null);
  const [closureToDelete, setClosureToDelete] = useState<CourtClosure | null>(null);

  const [groupToDelete, setGroupToDelete] = useState<string | null>(null);
  const [courtToDelete, setCourtToDelete] = useState<Court | null>(null);
  const [deleting, setDeleting] = useState(false);

  async function refreshClosures() {
    try {
      const list = await api.getCourtClosures();
      setClosures(list);
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setLoadingClosures(false);
    }
  }

  useEffect(() => {
    let active = true;
    async function loadInitial() {
      setLoadingClosures(true);
      try {
        const closureList = await api.getCourtClosures();
        if (active) {
          setClosures(closureList);
        }
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
        }
      } finally {
        if (active) {
          setLoadingClosures(false);
        }
      }
    }
    void loadInitial();
    return () => {
      active = false;
    };
  }, []);

  async function handleAddGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = newGroupName.trim();
    if (!trimmed) {
      setError("empty_value");
      return;
    }
    if (groups.includes(trimmed)) {
      setError("already_exists");
      return;
    }

    setSavingGroup(true);
    setError("");
    setSuccess("");
    const nextGroups = [...groups, trimmed];
    try {
      await updateSettingsMutation.mutateAsync({ groups: nextGroups });
      setNewGroupName("");
      setAddGroupOpen(false);
    } catch (err) {
      setError(getErrorCode(err));
    } finally {
      setSavingGroup(false);
    }
  }

  async function handleDeleteGroup() {
    if (groupToDelete === null) {
      return;
    }
    setDeleting(true);
    setError("");
    setSuccess("");
    const nextGroups = groups.filter((g) => g !== groupToDelete);
    try {
      await updateSettingsMutation.mutateAsync({ groups: nextGroups });
      setGroupToDelete(null);
    } catch (err) {
      setError(getErrorCode(err));
      setGroupToDelete(null);
    } finally {
      setDeleting(false);
    }
  }

  async function handleDeleteCourt() {
    if (!courtToDelete) {
      return;
    }
    setDeleting(true);
    setError("");
    setSuccess("");
    try {
      await deleteCourtMutation.mutateAsync(courtToDelete._id);
      await refreshClosures();
      setCourtToDelete(null);
      setSuccess("court.courtDeleted");
    } catch (err) {
      setError(getErrorCode(err));
      setCourtToDelete(null);
    } finally {
      setDeleting(false);
    }
  }

  async function handleDeleteClosure() {
    if (!closureToDelete) {
      return;
    }
    setDeleting(true);
    setError("");
    setSuccess("");
    try {
      await api.deleteCourtClosure(closureToDelete._id);
      await refreshClosures();
      setClosureToDelete(null);
      setSuccess("court.closureDeleted");
    } catch (err) {
      setError(getErrorCode(err));
      setClosureToDelete(null);
    } finally {
      setDeleting(false);
    }
  }

  function handleOpenCreateClosure() {
    setError("");
    setSuccess("");
    setEditingClosure(null);
    setClosureDialogOpen(true);
  }

  function handleOpenEditClosure(closure: CourtClosure) {
    setError("");
    setSuccess("");
    setEditingClosure(closure);
    setClosureDialogOpen(true);
  }

  async function handleClosureSaved() {
    setClosureDialogOpen(false);
    setEditingClosure(null);
    setError("");
    await refreshClosures();
    setSuccess("court.closureSaved");
  }

  async function handleClosureDeletedFromDialog() {
    setClosureDialogOpen(false);
    setEditingClosure(null);
    setError("");
    await refreshClosures();
    setSuccess("court.closureDeleted");
  }

  const todayStr = getHelsinkiTodayStr();
  const closedTodayIds = getClosedCourtIdsForDate(courts, closures, todayStr);
  const courtNameById = new Map(courts.map((c) => [c._id, c.name]));

  const pastClosuresCount = closures.filter(
    (c) => c.end_date !== null && c.end_date < todayStr,
  ).length;
  const visibleClosures = showPastClosures
    ? closures
    : closures.filter((c) => c.end_date === null || c.end_date >= todayStr);

  const displayedError = error || (settingsQuery.error ? getErrorCode(settingsQuery.error) : "");

  return (
    <Card sx={{ maxWidth: 800, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2, sm: 3.5 } }}>
        {displayedError && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, displayedError)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t(success)}
          </Alert>
        )}

        <Stack spacing={4}>
          <Box component="section" aria-labelledby="courts-section-heading">
            <Stack
              direction="row"
              spacing={1.5}
              useFlexGap
              sx={{
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                mb: 1.5,
              }}
            >
              <Typography id="courts-section-heading" variant="h1">
                {t("court.courts")}
              </Typography>
              <Stack direction="row" spacing={1}>
                <Button
                  variant="outlined"
                  color="warning"
                  size="small"
                  startIcon={<EventBusyIcon aria-hidden="true" />}
                  disabled={courts.length === 0}
                  onClick={handleOpenCreateClosure}
                >
                  {t("court.closeCourts")}
                </Button>
                <Button
                  variant="contained"
                  color="secondary"
                  size="small"
                  startIcon={<AddIcon aria-hidden="true" />}
                  onClick={() => void navigate("/court/new")}
                >
                  {t("common.add")}
                </Button>
              </Stack>
            </Stack>

            {courtsLoading ? (
              <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 3 }}>
                <CircularProgress size={28} aria-label={t("common.loading")} />
              </Box>
            ) : courts.length === 0 ? (
              <Typography color="text.secondary">{t("court.noCourts")}</Typography>
            ) : (
              <List sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5, py: 0 }}>
                {courts.map((court, idx) => (
                  <Box key={court._id}>
                    {idx > 0 && <Divider />}
                    <ListItem
                      sx={{ py: 1, pr: 7 }}
                      secondaryAction={
                        <IconButton
                          edge="end"
                          aria-label={`${t("common.delete")} ${court.name}`}
                          color="error"
                          onClick={() => setCourtToDelete(court)}
                          sx={{ width: 44, height: 44 }}
                        >
                          <DeleteIcon />
                        </IconButton>
                      }
                    >
                      <ListItemText
                        primary={
                          <Stack
                            direction="row"
                            spacing={1}
                            useFlexGap
                            sx={{ alignItems: "center", flexWrap: "wrap" }}
                          >
                            <MuiLink
                              component={RouterLink}
                              to={`/court/${court._id}`}
                              underline="hover"
                              sx={{ fontWeight: 600, py: 0.5 }}
                            >
                              {court.name}
                            </MuiLink>
                            {court.group && (
                              <Chip label={court.group} size="small" variant="outlined" />
                            )}
                            {closedTodayIds.has(court._id) && (
                              <Chip
                                label={t("court.closureStatusActive")}
                                size="small"
                                color="warning"
                              />
                            )}
                          </Stack>
                        }
                      />
                    </ListItem>
                  </Box>
                ))}
              </List>
            )}
          </Box>

          <Box component="section" aria-labelledby="closures-section-heading">
            <Stack
              direction="row"
              spacing={2}
              useFlexGap
              sx={{
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                mb: 1.5,
              }}
            >
              <Typography id="closures-section-heading" variant="h2">
                {t("court.closures")}
              </Typography>
              {pastClosuresCount > 0 && (
                <FormControlLabel
                  control={
                    <Switch
                      size="small"
                      checked={showPastClosures}
                      onChange={(e) => setShowPastClosures(e.target.checked)}
                    />
                  }
                  label={t("court.showPastClosures")}
                  sx={{ mr: 0 }}
                />
              )}
            </Stack>

            {loadingClosures ? (
              <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 3 }}>
                <CircularProgress size={28} aria-label={t("common.loading")} />
              </Box>
            ) : visibleClosures.length === 0 ? (
              <Typography color="text.secondary">{t("court.noClosures")}</Typography>
            ) : (
              <List sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5, py: 0 }}>
                {visibleClosures.map((closure, idx) => {
                  const isEnded = closure.end_date !== null && closure.end_date < todayStr;
                  const isScheduled = closure.start_date > todayStr;
                  const statusLabel = isEnded
                    ? t("court.closureStatusEnded")
                    : isScheduled
                      ? t("court.closureStatusScheduled")
                      : t("court.closureStatusActive");
                  const statusColor: "default" | "info" | "warning" = isEnded
                    ? "default"
                    : isScheduled
                      ? "info"
                      : "warning";
                  const dateRangeLabel = formatClosureDateRange(closure);

                  return (
                    <Box key={closure._id}>
                      {idx > 0 && <Divider />}
                      <ListItem
                        sx={{ py: 1.25, pr: 13 }}
                        secondaryAction={
                          <Stack direction="row" spacing={0.5}>
                            <Tooltip title={t("court.editClosureAction")}>
                              <IconButton
                                aria-label={`${t("court.editClosureAction")} ${dateRangeLabel}`}
                                onClick={() => handleOpenEditClosure(closure)}
                                sx={{ width: 44, height: 44 }}
                              >
                                <EditIcon />
                              </IconButton>
                            </Tooltip>
                            <Tooltip title={t("court.removeClosure")}>
                              <IconButton
                                edge="end"
                                aria-label={`${t("court.removeClosure")} ${dateRangeLabel}`}
                                color="error"
                                onClick={() => setClosureToDelete(closure)}
                                sx={{ width: 44, height: 44 }}
                              >
                                <DeleteIcon />
                              </IconButton>
                            </Tooltip>
                          </Stack>
                        }
                      >
                        <ListItemText
                          primary={
                            <Stack
                              direction="row"
                              spacing={1}
                              useFlexGap
                              sx={{ alignItems: "center", flexWrap: "wrap", mb: 0.5 }}
                            >
                              <Typography variant="body1" sx={{ fontWeight: 600 }}>
                                {dateRangeLabel}
                              </Typography>
                              <Chip label={statusLabel} size="small" color={statusColor} />
                            </Stack>
                          }
                          secondary={
                            <Stack
                              direction="row"
                              spacing={0.5}
                              useFlexGap
                              sx={{ flexWrap: "wrap", mt: 0.25 }}
                            >
                              {closure.court_ids.map((id) => (
                                <Chip
                                  key={id}
                                  label={courtNameById.get(id) ?? id}
                                  size="small"
                                  variant="outlined"
                                />
                              ))}
                            </Stack>
                          }
                          slotProps={{ secondary: { component: "div" } }}
                        />
                      </ListItem>
                    </Box>
                  );
                })}
              </List>
            )}
          </Box>

          <Box component="section" aria-labelledby="groups-section-heading">
            <Stack
              direction="row"
              spacing={2}
              sx={{ justifyContent: "space-between", alignItems: "center", mb: 1.5 }}
            >
              <Typography id="groups-section-heading" variant="h2">
                {t("court.groups")}
              </Typography>
              <Button
                variant="contained"
                color="secondary"
                size="small"
                startIcon={<AddIcon aria-hidden="true" />}
                onClick={() => {
                  setError("");
                  setNewGroupName("");
                  setAddGroupOpen(true);
                }}
              >
                {t("common.add")}
              </Button>
            </Stack>

            {loadingGroups ? (
              <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 3 }}>
                <CircularProgress size={28} aria-label={t("common.loading")} />
              </Box>
            ) : groups.length === 0 ? (
              <Typography color="text.secondary">{t("court.noGroups")}</Typography>
            ) : (
              <List sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5, py: 0 }}>
                {groups.map((group, idx) => (
                  <Box key={group}>
                    {idx > 0 && <Divider />}
                    <ListItem
                      sx={{ py: 1, pr: 7 }}
                      secondaryAction={
                        <IconButton
                          edge="end"
                          aria-label={`${t("common.delete")} ${group}`}
                          color="error"
                          onClick={() => setGroupToDelete(group)}
                          sx={{ width: 44, height: 44 }}
                        >
                          <DeleteIcon />
                        </IconButton>
                      }
                    >
                      <ListItemText primary={group} />
                    </ListItem>
                  </Box>
                ))}
              </List>
            )}
          </Box>
        </Stack>

        <CourtClosureDialog
          open={closureDialogOpen}
          courts={courts}
          closure={editingClosure}
          onClose={() => {
            setClosureDialogOpen(false);
            setEditingClosure(null);
          }}
          onSaved={() => void handleClosureSaved()}
          onDeleted={() => void handleClosureDeletedFromDialog()}
        />

        <Dialog
          open={addGroupOpen}
          onClose={savingGroup ? undefined : () => setAddGroupOpen(false)}
          maxWidth="xs"
          fullWidth
          aria-labelledby={addGroupTitleId}
        >
          <Box component="form" onSubmit={(e) => void handleAddGroup(e)}>
            <DialogTitle id={addGroupTitleId}>{t("court.addGroup")}</DialogTitle>
            <DialogContent>
              <TextField
                label={t("court.enterGroupName")}
                value={newGroupName}
                onChange={(e) => setNewGroupName(e.target.value)}
                fullWidth
                margin="dense"
                disabled={savingGroup}
              />
            </DialogContent>
            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button onClick={() => setAddGroupOpen(false)} disabled={savingGroup}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" variant="contained" disabled={savingGroup}>
                {t("common.add")}
              </Button>
            </DialogActions>
          </Box>
        </Dialog>

        <ConfirmDialog
          open={groupToDelete !== null}
          title={t("common.delete")}
          message={t("court.groupDeleteConfirm")}
          confirmLabel={t("common.delete")}
          loading={deleting}
          onConfirm={() => void handleDeleteGroup()}
          onCancel={() => setGroupToDelete(null)}
        />

        <ConfirmDialog
          open={courtToDelete !== null}
          title={t("common.delete")}
          message={t("court.courtDeleteConfirm")}
          confirmLabel={t("common.delete")}
          loading={deleting}
          onConfirm={() => void handleDeleteCourt()}
          onCancel={() => setCourtToDelete(null)}
        />

        <ConfirmDialog
          open={closureToDelete !== null}
          title={t("court.removeClosure")}
          message={t("court.closureDeleteConfirm")}
          confirmLabel={t("court.removeClosure")}
          loading={deleting}
          onConfirm={() => void handleDeleteClosure()}
          onCancel={() => setClosureToDelete(null)}
        />
      </CardContent>
    </Card>
  );
}
