import DeleteIcon from "@mui/icons-material/Delete";
import SaveIcon from "@mui/icons-material/Save";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  FormControl,
  InputLabel,
  ListItemText,
  MenuItem,
  Select,
  Stack,
  Typography,
  type SelectChangeEvent,
} from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridRowId,
  type GridRowSelectionModel,
} from "@mui/x-data-grid";
import { enUS as dataGridEnUS, fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { DatePicker } from "@mui/x-date-pickers/DatePicker";
import type { Dayjs } from "dayjs";
import { useEffect, useId, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { api, getErrorCode } from "../api/client";
import { normalizeLanguage, translateError, translatePaymentType } from "../i18n";
import type { Booking, Court, CourtClosure } from "../types/api";
import {
  formatBookingTimes,
  formatDateStr,
  getHelsinkiTodayStr,
  isRecurringBooking,
  parseDateStr,
} from "../utils/dateTime";
import { ConfirmDialog } from "./ConfirmDialog";

const SELECT_ALL_COURTS_VALUE = "__select_all__";

const EMPTY_SELECTION: GridRowSelectionModel = {
  type: "include",
  ids: new Set<GridRowId>(),
};

interface ConflictRow {
  id: string;
  timeDisplay: string;
  courtName: string;
  title: string;
  paymentTypeDisplay: string;
  recurring: boolean;
}

function resolveSelectedBookingIds(
  selectionModel: GridRowSelectionModel,
  bookings: Booking[],
): string[] {
  if (selectionModel.type === "exclude") {
    return bookings.map((b) => b._id).filter((id) => !selectionModel.ids.has(id));
  }
  const availableIds = new Set(bookings.map((b) => b._id));
  return Array.from(selectionModel.ids)
    .map(String)
    .filter((id) => availableIds.has(id));
}

export interface CourtClosureDialogProps {
  open: boolean;
  courts: Court[];
  closure: CourtClosure | null;
  onClose: () => void;
  onSaved: () => void;
  onDeleted?: () => void;
}

interface CourtClosureDialogContentProps {
  courts: Court[];
  closure: CourtClosure | null;
  titleId: string;
  onClose: () => void;
  onSaved: () => void;
  onDeleted?: () => void;
}

function CourtClosureDialogContent({
  courts,
  closure,
  titleId,
  onClose,
  onSaved,
  onDeleted,
}: CourtClosureDialogContentProps) {
  const { t, i18n } = useTranslation();
  const todayStr = getHelsinkiTodayStr();
  const isEdit = closure !== null;
  const startDateLocked = isEdit && closure.start_date <= todayStr;

  const validCourtIdSet = new Set(courts.map((c) => c._id));
  const [selectedCourtIds, setSelectedCourtIds] = useState<string[]>(() =>
    closure ? closure.court_ids.filter((id) => validCourtIdSet.has(id)) : [],
  );
  const [startDateStr, setStartDateStr] = useState<string>(() =>
    closure ? closure.start_date : todayStr,
  );
  const [endDateStr, setEndDateStr] = useState<string>(() => closure?.end_date ?? "");
  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  const [conflictsState, setConflictsState] = useState<{
    key: string;
    bookings: Booking[];
    error: string;
  } | null>(null);
  const [selectionState, setSelectionState] = useState<{
    key: string;
    model: GridRowSelectionModel;
  }>({ key: "", model: EMPTY_SELECTION });

  const isDateRangeValid =
    startDateStr.length === 10 && (endDateStr.length === 0 || endDateStr >= startDateStr);
  const selectedCourtIdsKey = selectedCourtIds.join(",");
  const shouldFetchConflicts = selectedCourtIds.length > 0 && isDateRangeValid;
  const conflictsQueryKey = `${selectedCourtIdsKey}|${startDateStr}|${endDateStr}`;

  useEffect(() => {
    if (!shouldFetchConflicts) {
      return undefined;
    }

    const courtIds = selectedCourtIdsKey.split(",");
    let active = true;

    async function loadConflicts() {
      try {
        const data = await api.getCourtClosureConflicts({
          court_ids: courtIds,
          start_date: startDateStr,
          end_date: endDateStr || null,
        });
        if (active) {
          setConflictsState({ key: conflictsQueryKey, bookings: data, error: "" });
        }
      } catch (err) {
        if (active) {
          setConflictsState({
            key: conflictsQueryKey,
            bookings: [],
            error: getErrorCode(err),
          });
        }
      }
    }

    void loadConflicts();
    return () => {
      active = false;
    };
  }, [shouldFetchConflicts, selectedCourtIdsKey, startDateStr, endDateStr, conflictsQueryKey]);

  const loadingConflicts = shouldFetchConflicts && conflictsState?.key !== conflictsQueryKey;
  const conflicts =
    shouldFetchConflicts && conflictsState?.key === conflictsQueryKey
      ? conflictsState.bookings
      : [];
  const conflictsError =
    shouldFetchConflicts && conflictsState?.key === conflictsQueryKey ? conflictsState.error : "";

  const activeSelectionModel =
    selectionState.key === conflictsQueryKey ? selectionState.model : EMPTY_SELECTION;
  const selectedBookingIds = resolveSelectedBookingIds(activeSelectionModel, conflicts);

  const courtNameById = new Map(courts.map((c) => [c._id, c.name]));
  const groups = Array.from(
    new Set(courts.map((c) => c.group).filter((g) => g.trim().length > 0)),
  ).toSorted();

  const allCourtsSelected = courts.length > 0 && selectedCourtIds.length === courts.length;
  const someCourtsSelected = selectedCourtIds.length > 0 && selectedCourtIds.length < courts.length;

  function handleCourtsChange(event: SelectChangeEvent<string[]>) {
    const raw = event.target.value;
    const nextValues = typeof raw === "string" ? raw.split(",") : raw;
    if (nextValues.includes(SELECT_ALL_COURTS_VALUE)) {
      setSelectedCourtIds(allCourtsSelected ? [] : courts.map((c) => c._id));
      return;
    }
    setSelectedCourtIds(nextValues.filter((id) => validCourtIdSet.has(id)));
  }

  function toggleGroupCourts(group: string) {
    const groupCourtIds = courts.filter((c) => c.group === group).map((c) => c._id);
    const allInGroupSelected =
      groupCourtIds.length > 0 && groupCourtIds.every((id) => selectedCourtIds.includes(id));
    if (allInGroupSelected) {
      const removeSet = new Set(groupCourtIds);
      setSelectedCourtIds((prev) => prev.filter((id) => !removeSet.has(id)));
    } else {
      const next = new Set(selectedCourtIds);
      for (const id of groupCourtIds) {
        next.add(id);
      }
      setSelectedCourtIds(courts.map((c) => c._id).filter((id) => next.has(id)));
    }
  }

  function handleStartDateChange(value: Dayjs | null) {
    if (!value) {
      setStartDateStr("");
      return;
    }
    if (value.isValid()) {
      setStartDateStr(formatDateStr(value));
    }
  }

  function handleEndDateChange(value: Dayjs | null) {
    if (!value) {
      setEndDateStr("");
      return;
    }
    if (value.isValid()) {
      setEndDateStr(formatDateStr(value));
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");

    if (selectedCourtIds.length === 0) {
      setFormError(t("court.selectAtLeastOneCourt"));
      return;
    }
    if (!startDateStr) {
      setFormError(translateError(t, "missing_parameter"));
      return;
    }
    if (!startDateLocked && startDateStr < todayStr) {
      setFormError(translateError(t, "invalid_closure_start_date"));
      return;
    }
    if (endDateStr && endDateStr < startDateStr) {
      setFormError(translateError(t, "invalid_date_range"));
      return;
    }

    setSaving(true);
    try {
      await api.saveCourtClosure({
        ...(closure ? { _id: closure._id } : {}),
        court_ids: selectedCourtIds,
        start_date: startDateStr,
        end_date: endDateStr || null,
        ...(selectedBookingIds.length > 0 ? { cancel_booking_ids: selectedBookingIds } : {}),
      });
      onSaved();
    } catch (err) {
      setFormError(translateError(t, getErrorCode(err)));
    } finally {
      setSaving(false);
    }
  }

  async function handleDeleteClosure() {
    if (!closure) {
      return;
    }
    setDeleting(true);
    setFormError("");
    try {
      await api.deleteCourtClosure(closure._id);
      setConfirmDeleteOpen(false);
      onDeleted?.();
    } catch (err) {
      setFormError(translateError(t, getErrorCode(err)));
      setConfirmDeleteOpen(false);
    } finally {
      setDeleting(false);
    }
  }

  const conflictRows: ConflictRow[] = conflicts.map((booking) => ({
    id: booking._id,
    timeDisplay: formatBookingTimes(booking),
    courtName: courtNameById.get(booking.court_id) ?? "?",
    title: booking.title,
    paymentTypeDisplay: translatePaymentType(t, booking.payment_type),
    recurring: isRecurringBooking(booking),
  }));

  const conflictColumns: GridColDef<ConflictRow>[] = [
    {
      field: "timeDisplay",
      headerName: t("common.time"),
      flex: 1.3,
      minWidth: 185,
      renderCell: (params) => (
        <Stack direction="row" spacing={0.75} sx={{ alignItems: "center", height: "100%" }}>
          <Typography variant="body2" noWrap>
            {params.row.timeDisplay}
          </Typography>
          {params.row.recurring && (
            <Chip label={t("booking.myWeeklyBookings")} size="small" variant="outlined" />
          )}
        </Stack>
      ),
    },
    {
      field: "courtName",
      headerName: t("common.court"),
      flex: 0.9,
      minWidth: 120,
    },
    {
      field: "title",
      headerName: t("common.customer"),
      flex: 1,
      minWidth: 130,
    },
    {
      field: "paymentTypeDisplay",
      headerName: t("common.paymentType"),
      width: 125,
    },
  ];

  const dataGridLocaleText =
    normalizeLanguage(i18n.language) === "en"
      ? dataGridEnUS.components.MuiDataGrid.defaultProps.localeText
      : dataGridFiFI.components.MuiDataGrid.defaultProps.localeText;

  const busy = saving || deleting;

  return (
    <>
      <Box component="form" onSubmit={(e) => void handleSubmit(e)} noValidate>
        <DialogTitle id={titleId}>
          {isEdit ? t("court.editClosure") : t("court.closeCourts")}
        </DialogTitle>
        <DialogContent>
          <Stack spacing={2.5} sx={{ pt: 1 }}>
            {formError && <Alert severity="error">{formError}</Alert>}

            <Box>
              <FormControl fullWidth size="small" disabled={busy}>
                <InputLabel id="closure-courts-label">{t("court.selectCourtsToClose")}</InputLabel>
                <Select<string[]>
                  labelId="closure-courts-label"
                  label={t("court.selectCourtsToClose")}
                  multiple
                  value={selectedCourtIds}
                  onChange={handleCourtsChange}
                  renderValue={(selected) => (
                    <Box sx={{ display: "flex", flexWrap: "wrap", gap: 0.5 }}>
                      {selected.map((id) => (
                        <Chip key={id} label={courtNameById.get(id) ?? id} size="small" />
                      ))}
                    </Box>
                  )}
                >
                  <MenuItem value={SELECT_ALL_COURTS_VALUE}>
                    <Checkbox
                      size="small"
                      checked={allCourtsSelected}
                      indeterminate={someCourtsSelected}
                    />
                    <ListItemText
                      primary={t("statistics.selectAllCourts")}
                      slotProps={{ primary: { sx: { fontWeight: 600 } } }}
                    />
                  </MenuItem>
                  <Divider />
                  {courts.map((court) => (
                    <MenuItem key={court._id} value={court._id}>
                      <Checkbox size="small" checked={selectedCourtIds.includes(court._id)} />
                      <ListItemText primary={court.name} secondary={court.group || undefined} />
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>

              {groups.length > 0 && (
                <Stack
                  direction="row"
                  spacing={0.75}
                  useFlexGap
                  sx={{ mt: 1, flexWrap: "wrap", alignItems: "center" }}
                >
                  {groups.map((group) => {
                    const groupIds = courts.filter((c) => c.group === group).map((c) => c._id);
                    const allSelected =
                      groupIds.length > 0 && groupIds.every((id) => selectedCourtIds.includes(id));
                    return (
                      <Chip
                        key={group}
                        label={group}
                        size="small"
                        color={allSelected ? "primary" : "default"}
                        variant={allSelected ? "filled" : "outlined"}
                        disabled={busy}
                        onClick={() => toggleGroupCourts(group)}
                      />
                    );
                  })}
                </Stack>
              )}
            </Box>

            <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
              <DatePicker
                label={t("booking.beginDate")}
                value={startDateStr ? parseDateStr(startDateStr) : null}
                onChange={handleStartDateChange}
                format="DD.MM.YYYY"
                disabled={busy || startDateLocked}
                minDate={startDateLocked ? undefined : parseDateStr(todayStr)}
                slotProps={{
                  textField: {
                    size: "small",
                    required: true,
                    fullWidth: true,
                    helperText: startDateLocked ? t("court.startDateLockedHelp") : undefined,
                  },
                }}
              />
              <DatePicker
                label={t("booking.endDate")}
                value={endDateStr ? parseDateStr(endDateStr) : null}
                onChange={handleEndDateChange}
                format="DD.MM.YYYY"
                disabled={busy}
                minDate={startDateStr ? parseDateStr(startDateStr) : parseDateStr(todayStr)}
                slotProps={{
                  field: { clearable: !busy },
                  textField: {
                    size: "small",
                    fullWidth: true,
                    helperText: t("court.endDateOptionalHelp"),
                  },
                }}
              />
            </Stack>

            {shouldFetchConflicts && (
              <Box>
                {loadingConflicts ? (
                  <Box component="output" sx={{ display: "flex", justifyContent: "center", py: 2 }}>
                    <CircularProgress size={24} aria-label={t("common.loading")} />
                  </Box>
                ) : conflictsError ? (
                  <Alert severity="error">{translateError(t, conflictsError)}</Alert>
                ) : conflicts.length === 0 ? (
                  <Typography variant="body2" color="text.secondary">
                    {t("court.noConflictingBookings")}
                  </Typography>
                ) : (
                  <Stack spacing={1.25}>
                    <Alert severity="warning">
                      <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 0.25 }}>
                        {t("court.conflictingBookingsTitle", { count: conflicts.length })}
                      </Typography>
                      <Typography variant="body2">{t("court.conflictingBookingsHelp")}</Typography>
                    </Alert>

                    <Box sx={{ height: Math.min(340, 110 + conflicts.length * 46), width: "100%" }}>
                      <DataGrid
                        rows={conflictRows}
                        columns={conflictColumns}
                        checkboxSelection
                        disableRowSelectionOnClick
                        rowSelectionModel={activeSelectionModel}
                        onRowSelectionModelChange={(next) =>
                          setSelectionState({ key: conflictsQueryKey, model: next })
                        }
                        density="compact"
                        pageSizeOptions={[5, 10, 25]}
                        initialState={{
                          pagination: { paginationModel: { page: 0, pageSize: 10 } },
                        }}
                        localeText={dataGridLocaleText}
                        aria-label={t("court.conflictingBookingsTitle", {
                          count: conflicts.length,
                        })}
                      />
                    </Box>

                    {selectedBookingIds.length > 0 && (
                      <Typography variant="body2" color="warning.main" sx={{ fontWeight: 600 }}>
                        {t("court.conflictingBookingsSelected", {
                          count: selectedBookingIds.length,
                        })}
                      </Typography>
                    )}
                  </Stack>
                )}
              </Box>
            )}
          </Stack>
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2, gap: 1, flexWrap: "wrap" }}>
          {isEdit && (
            <Button
              type="button"
              color="error"
              variant="outlined"
              startIcon={<DeleteIcon aria-hidden="true" />}
              disabled={busy}
              onClick={() => setConfirmDeleteOpen(true)}
              sx={{ mr: "auto" }}
            >
              {t("court.removeClosure")}
            </Button>
          )}
          <Button type="button" onClick={onClose} disabled={busy}>
            {t("common.cancel")}
          </Button>
          <Button
            type="submit"
            variant="contained"
            startIcon={<SaveIcon aria-hidden="true" />}
            disabled={busy}
          >
            {t("common.save")}
          </Button>
        </DialogActions>
      </Box>

      <ConfirmDialog
        open={confirmDeleteOpen}
        title={t("court.removeClosure")}
        message={t("court.closureDeleteConfirm")}
        confirmLabel={t("court.removeClosure")}
        loading={deleting}
        onConfirm={() => void handleDeleteClosure()}
        onCancel={() => setConfirmDeleteOpen(false)}
      />
    </>
  );
}

export function CourtClosureDialog({
  open,
  courts,
  closure,
  onClose,
  onSaved,
  onDeleted,
}: CourtClosureDialogProps) {
  const titleId = useId();

  return (
    <Dialog open={open} onClose={onClose} maxWidth="md" fullWidth aria-labelledby={titleId}>
      {open && (
        <CourtClosureDialogContent
          key={closure?._id ?? "new"}
          courts={courts}
          closure={closure}
          titleId={titleId}
          onClose={onClose}
          onSaved={onSaved}
          onDeleted={onDeleted}
        />
      )}
    </Dialog>
  );
}
