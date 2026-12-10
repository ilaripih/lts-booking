import { Alert } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationMeta,
  type GridPaginationModel,
  type GridRowId,
  type GridSortDirection,
  type GridSortModel,
  type GridValidRowModel,
} from "@mui/x-data-grid";
import { enUS as dataGridEnUS, fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { useEffect, useEffectEvent, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode } from "../api/client";
import { translateError } from "../i18n";
import type { CursorPage, PaginationLinks } from "../types/api";

export const DEFAULT_PAGE_SIZE = 25;
export const DEFAULT_PAGE_SIZE_OPTIONS = [25, 50, 100];
const DEFAULT_SORTING_ORDER: GridSortDirection[] = ["desc", "asc"];
const PAGINATION_META_HAS_NEXT: GridPaginationMeta = { hasNextPage: true };
const PAGINATION_META_NO_NEXT: GridPaginationMeta = { hasNextPage: false };

interface PageState<TItem> {
  items: TItem[];
  links: PaginationLinks;
  hasNext: boolean;
  hasPrev: boolean;
  page: number;
  pageSize: number;
}

type NavState =
  | {
      kind: "first";
      queryKey: string;
      pageSize: number;
    }
  | {
      kind: "link";
      queryKey: string;
      url: string;
      targetPage: number;
      pageSize: number;
    };

function serializeSortModel(model: GridSortModel): string {
  return model.map((entry) => `${entry.field}:${entry.sort ?? ""}`).join(",");
}

export interface CursorPaginatedDataGridProps<TItem, TRow extends GridValidRowModel> {
  columns: GridColDef<TRow>[];
  queryKey: string;
  fetchFirstPage: (limit: number, sortModel: GridSortModel) => Promise<CursorPage<TItem>>;
  fetchPageLink: (link: string) => Promise<CursorPage<TItem>>;
  mapRows: (items: TItem[]) => TRow[];
  defaultSortModel: GridSortModel;
  sortingOrder?: GridSortDirection[];
  defaultPageSize?: number;
  pageSizeOptions?: number[];
  getRowId?: (row: TRow) => GridRowId;
  disabled?: boolean;
  reloadToken?: number;
  noRowsLabel?: string;
  ariaLabel?: string;
  onError?: (errorCode: string) => void;
  onPageLoaded?: (items: TItem[]) => void;
}

export function CursorPaginatedDataGrid<TItem, TRow extends GridValidRowModel>({
  columns,
  queryKey,
  fetchFirstPage,
  fetchPageLink,
  mapRows,
  defaultSortModel,
  sortingOrder = DEFAULT_SORTING_ORDER,
  defaultPageSize = DEFAULT_PAGE_SIZE,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  getRowId,
  disabled = false,
  reloadToken = 0,
  noRowsLabel,
  ariaLabel,
  onError,
  onPageLoaded,
}: CursorPaginatedDataGridProps<TItem, TRow>) {
  const { t, i18n } = useTranslation();

  const [sortModel, setSortModel] = useState<GridSortModel>(defaultSortModel);
  const [paginationModel, setPaginationModel] = useState<GridPaginationModel>({
    page: 0,
    pageSize: defaultPageSize,
  });
  const [nav, setNav] = useState<NavState>(() => ({
    kind: "first",
    queryKey,
    pageSize: defaultPageSize,
  }));
  const [pageData, setPageData] = useState<PageState<TItem>>({
    items: [],
    links: {},
    hasNext: false,
    hasPrev: false,
    page: 0,
    pageSize: defaultPageSize,
  });
  const lastLoadedRef = useRef<{ page: number; pageSize: number }>({
    page: 0,
    pageSize: defaultPageSize,
  });
  const [loading, setLoading] = useState(!disabled);
  const [localError, setLocalError] = useState("");

  if (nav.queryKey !== queryKey) {
    setNav({ kind: "first", queryKey, pageSize: nav.pageSize });
    setPaginationModel({ page: 0, pageSize: nav.pageSize });
  }

  const effectiveNav: NavState =
    nav.queryKey === queryKey ? nav : { kind: "first", queryKey, pageSize: nav.pageSize };
  const effectiveNavUrl = effectiveNav.kind === "link" ? effectiveNav.url : "";
  const effectiveNavTargetPage = effectiveNav.kind === "link" ? effectiveNav.targetPage : 0;
  const sortKey = serializeSortModel(sortModel);

  const runFetchFirst = useEffectEvent((limit: number, model: GridSortModel) =>
    fetchFirstPage(limit, model),
  );
  const runFetchLink = useEffectEvent((url: string) => fetchPageLink(url));
  const reportError = useEffectEvent((code: string) => {
    setLocalError(code);
    onError?.(code);
  });
  const notifyLoaded = useEffectEvent((items: TItem[]) => {
    onPageLoaded?.(items);
  });

  useEffect(() => {
    if (disabled || reloadToken < 0) {
      return undefined;
    }

    let active = true;
    async function load() {
      setLoading(true);
      reportError("");
      let fallbackToFirst = false;
      try {
        const data =
          effectiveNav.kind === "link"
            ? await runFetchLink(effectiveNavUrl)
            : await runFetchFirst(effectiveNav.pageSize, sortModel);

        // If a reload after deletion/filtering leaves a non-first cursor page empty,
        // transition cleanly back to the first page (which triggers a single page-0 fetch).
        if (effectiveNav.kind === "link" && data.items.length === 0 && effectiveNavTargetPage > 0) {
          fallbackToFirst = true;
          if (active) {
            setPaginationModel({ page: 0, pageSize: effectiveNav.pageSize });
            setNav({
              kind: "first",
              queryKey: effectiveNav.queryKey,
              pageSize: effectiveNav.pageSize,
            });
          }
          return;
        }

        const resolvedPage =
          effectiveNav.kind === "first"
            ? 0
            : effectiveNavTargetPage === 0 && data.has_prev
              ? 1
              : effectiveNavTargetPage;

        if (active) {
          lastLoadedRef.current = { page: resolvedPage, pageSize: effectiveNav.pageSize };
          setPageData({
            items: data.items,
            links: data.links,
            hasNext: data.has_next,
            hasPrev: data.has_prev,
            page: resolvedPage,
            pageSize: effectiveNav.pageSize,
          });
          setPaginationModel({ page: resolvedPage, pageSize: effectiveNav.pageSize });
          notifyLoaded(data.items);
        }
      } catch (err) {
        if (active) {
          reportError(getErrorCode(err));
          setPaginationModel({
            page: lastLoadedRef.current.page,
            pageSize: lastLoadedRef.current.pageSize,
          });
        }
      } finally {
        if (active && !fallbackToFirst) {
          setLoading(false);
        }
      }
    }

    void load();
    return () => {
      active = false;
    };
  }, [
    disabled,
    effectiveNav.kind,
    effectiveNav.queryKey,
    effectiveNav.pageSize,
    effectiveNavUrl,
    effectiveNavTargetPage,
    sortModel,
    reloadToken,
  ]);

  const rows: TRow[] = disabled ? [] : mapRows(pageData.items);

  const displayedPaginationModel: GridPaginationModel =
    nav.queryKey === queryKey ? paginationModel : { page: 0, pageSize: paginationModel.pageSize };

  const rowCount = disabled
    ? 0
    : pageData.hasNext
      ? -1
      : pageData.page * pageData.pageSize + pageData.items.length;
  const paginationMeta =
    !disabled && pageData.hasNext ? PAGINATION_META_HAS_NEXT : PAGINATION_META_NO_NEXT;

  function handleSortModelChange(nextModel: GridSortModel) {
    const normalized = nextModel.length > 0 ? nextModel : defaultSortModel;
    if (serializeSortModel(normalized) === sortKey) {
      return;
    }
    setSortModel(normalized);
    setPaginationModel({ page: 0, pageSize: displayedPaginationModel.pageSize });
    setNav({ kind: "first", queryKey, pageSize: displayedPaginationModel.pageSize });
  }

  function handlePaginationModelChange(nextModel: GridPaginationModel) {
    if (loading) {
      return;
    }
    if (nextModel.pageSize !== displayedPaginationModel.pageSize) {
      setPaginationModel({ page: 0, pageSize: nextModel.pageSize });
      setNav({ kind: "first", queryKey, pageSize: nextModel.pageSize });
      return;
    }
    if (nextModel.page === displayedPaginationModel.page + 1 && pageData.links.next) {
      setPaginationModel(nextModel);
      setNav({
        kind: "link",
        queryKey,
        url: pageData.links.next,
        targetPage: nextModel.page,
        pageSize: nextModel.pageSize,
      });
      return;
    }
    if (nextModel.page === displayedPaginationModel.page - 1 && pageData.links.prev) {
      setPaginationModel(nextModel);
      setNav({
        kind: "link",
        queryKey,
        url: pageData.links.prev,
        targetPage: nextModel.page,
        pageSize: nextModel.pageSize,
      });
      return;
    }
    if (nextModel.page === 0 && displayedPaginationModel.page !== 0) {
      setPaginationModel({ page: 0, pageSize: nextModel.pageSize });
      setNav({ kind: "first", queryKey, pageSize: nextModel.pageSize });
    }
  }

  const baseLocaleText = (i18n.language === "en" ? dataGridEnUS : dataGridFiFI).components
    .MuiDataGrid.defaultProps.localeText;

  return (
    <>
      {!onError && localError && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {translateError(t, localError)}
        </Alert>
      )}
      <DataGrid
        aria-label={ariaLabel}
        rows={rows}
        columns={columns}
        getRowId={getRowId}
        loading={!disabled && loading}
        disableRowSelectionOnClick
        disableColumnFilter
        paginationMode="server"
        sortingMode="server"
        sortModel={sortModel}
        onSortModelChange={handleSortModelChange}
        sortingOrder={sortingOrder}
        paginationModel={displayedPaginationModel}
        onPaginationModelChange={handlePaginationModelChange}
        paginationMeta={paginationMeta}
        rowCount={rowCount}
        pageSizeOptions={pageSizeOptions}
        localeText={{
          ...baseLocaleText,
          ...(noRowsLabel ? { noRowsLabel } : {}),
          paginationDisplayedRows: ({ from, to, count }) =>
            count === -1
              ? t("common.paginationDisplayedRowsMore", { from, to })
              : t("common.paginationDisplayedRows", { from, to, count }),
        }}
      />
    </>
  );
}
