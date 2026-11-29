import AddIcon from "@mui/icons-material/Add";
import DeleteIcon from "@mui/icons-material/Delete";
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
  IconButton,
  Link as MuiLink,
  List,
  ListItem,
  ListItemText,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link as RouterLink, useNavigate } from "react-router";
import { api, getErrorCode } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useApp } from "../context/AppContext";
import { translateError, type TranslationKey } from "../i18n";
import type { Court } from "../types/api";

export function CourtsPage() {
  const { courts, courtsLoading, refreshCourts } = useApp();
  const { t } = useTranslation();
  const navigate = useNavigate();

  const [groups, setGroups] = useState<string[]>([]);
  const [loadingGroups, setLoadingGroups] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState<TranslationKey | "">("");

  const [addGroupOpen, setAddGroupOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");
  const [savingGroup, setSavingGroup] = useState(false);

  const [groupToDelete, setGroupToDelete] = useState<string | null>(null);
  const [courtToDelete, setCourtToDelete] = useState<Court | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    let active = true;
    async function loadSettings() {
      setLoadingGroups(true);
      try {
        const settings = await api.getSettings();
        if (active) {
          setGroups(settings.groups);
        }
      } catch (err) {
        if (active) {
          setError(getErrorCode(err));
        }
      } finally {
        if (active) {
          setLoadingGroups(false);
        }
      }
    }
    void loadSettings();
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
      await api.updateSettings({ groups: nextGroups });
      setGroups(nextGroups);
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
      await api.updateSettings({ groups: nextGroups });
      setGroups(nextGroups);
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
      await api.deleteCourt(courtToDelete._id);
      await refreshCourts();
      setCourtToDelete(null);
      setSuccess("court.courtDeleted");
    } catch (err) {
      setError(getErrorCode(err));
      setCourtToDelete(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <Card sx={{ maxWidth: 800, mx: "auto" }}>
      <CardContent sx={{ p: { xs: 2.5, sm: 4 } }}>
        {error && (
          <Alert severity="error" sx={{ mb: 2.5 }}>
            {translateError(t, error)}
          </Alert>
        )}
        {success && (
          <Alert severity="success" sx={{ mb: 2.5 }}>
            {t(success)}
          </Alert>
        )}

        <Stack spacing={4}>
          <Box>
            <Stack
              direction="row"
              spacing={2}
              sx={{ justifyContent: "space-between", alignItems: "center", mb: 1.5 }}
            >
              <Typography variant="h1">{t("court.groups")}</Typography>
              <Button
                variant="contained"
                color="secondary"
                size="small"
                startIcon={<AddIcon />}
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
              <Box sx={{ display: "flex", justifyContent: "center", py: 3 }}>
                <CircularProgress size={28} />
              </Box>
            ) : groups.length === 0 ? (
              <Typography color="text.secondary">{t("court.noGroups")}</Typography>
            ) : (
              <List dense sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5 }}>
                {groups.map((group, idx) => (
                  <Box key={group}>
                    {idx > 0 && <Divider />}
                    <ListItem
                      secondaryAction={
                        <IconButton
                          edge="end"
                          aria-label={t("common.delete")}
                          color="error"
                          onClick={() => setGroupToDelete(group)}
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

          <Box>
            <Stack
              direction="row"
              spacing={2}
              sx={{ justifyContent: "space-between", alignItems: "center", mb: 1.5 }}
            >
              <Typography variant="h1">{t("court.courts")}</Typography>
              <Button
                variant="contained"
                color="secondary"
                size="small"
                startIcon={<AddIcon />}
                onClick={() => void navigate("/court/new")}
              >
                {t("common.add")}
              </Button>
            </Stack>

            {courtsLoading ? (
              <Box sx={{ display: "flex", justifyContent: "center", py: 3 }}>
                <CircularProgress size={28} />
              </Box>
            ) : courts.length === 0 ? (
              <Typography color="text.secondary">{t("court.noCourts")}</Typography>
            ) : (
              <List dense sx={{ border: "1px solid", borderColor: "divider", borderRadius: 1.5 }}>
                {courts.map((court, idx) => (
                  <Box key={court._id}>
                    {idx > 0 && <Divider />}
                    <ListItem
                      secondaryAction={
                        <IconButton
                          edge="end"
                          aria-label={t("common.delete")}
                          color="error"
                          onClick={() => setCourtToDelete(court)}
                        >
                          <DeleteIcon />
                        </IconButton>
                      }
                    >
                      <ListItemText
                        primary={
                          <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                            <MuiLink
                              component={RouterLink}
                              to={`/court/${court._id}`}
                              underline="hover"
                              sx={{ fontWeight: 600 }}
                            >
                              {court.name}
                            </MuiLink>
                            {court.group && (
                              <Chip label={court.group} size="small" variant="outlined" />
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
        </Stack>

        <Dialog
          open={addGroupOpen}
          onClose={savingGroup ? undefined : () => setAddGroupOpen(false)}
          maxWidth="xs"
          fullWidth
        >
          <Box component="form" onSubmit={(e) => void handleAddGroup(e)}>
            <DialogTitle>{t("court.addGroup")}</DialogTitle>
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
      </CardContent>
    </Card>
  );
}
