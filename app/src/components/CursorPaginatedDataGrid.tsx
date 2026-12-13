import { Alert } from "@mui/material";
import {
  DataGrid,
  type GridColDef,
  type GridPaginationModel,
  type GridRowId,
  type GridSortDirection,
  type GridSortModel,
  type GridValidRowModel,
} from "@mui/x-data-grid";
import { enUS as dataGridEnUS, fiFI as dataGridFiFI } from "@mui/x-data-grid/locales";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useEffectEvent, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { getErrorCode } from "../api/client";
import type { CursorPageNavTarget } from "../api/queryKeys";
import { translateError } from "../i18n";
import type { CursorPage, PaginationLinks } from "../types/api";

export const DEFAULT_PAGE_SIZE = 25;
export const DEFAULT_PAGE_SIZE_OPTIONS = [25, 50, 100];
const DEFAULT_SORTING_ORDER: GridSortDirection[] = ["desc", "asc"];

interface PageState<TItem> {
  queryKey: string;
  sortKey: string;
  rawData: CursorPage<TItem> | null;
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
  getQueryKey?: (params: {
    queryKey: string;
    sortKey: string;
    nav: CursorPageNavTarget;
  }) => readonly unknown[];
  fetchFirstPage: (
    limit: number,
    sortModel: GridSortModel,
    signal?: AbortSignal,
  ) => Promise<CursorPage<TItem>>;
  fetchPageLink: (link: string, signal?: AbortSignal) => Promise<CursorPage<TItem>>;
  mapRows: (items: TItem[]) => TRow[];
  defaultSortModel: GridSortModel;
  sortingOrder?: GridSortDirection[];
  defaultPageSize?: number;
  pageSizeOptions?: number[];
  getRowId?: (row: TRow) => GridRowId;
  disabled?: boolean;
  noRowsLabel?: string;
  ariaLabel?: string;
  onError?: (errorCode: string) => void;
  onPageLoaded?: (items: TItem[]) => void;
  onSortModelChange?: (sortModel: GridSortModel) => void;
}

export function CursorPaginatedDataGrid<TItem, TRow extends GridValidRowModel>({
  columns,
  queryKey,
  getQueryKey,
  fetchFirstPage,
  fetchPageLink,
  mapRows,
  defaultSortModel,
  sortingOrder = DEFAULT_SORTING_ORDER,
  defaultPageSize = DEFAULT_PAGE_SIZE,
  pageSizeOptions = DEFAULT_PAGE_SIZE_OPTIONS,
  getRowId,
  disabled = false,
  noRowsLabel,
  ariaLabel,
  onError,
  onPageLoaded,
  onSortModelChange,
}: CursorPaginatedDataGridProps<TItem, TRow>) {
  const { t, i18n } = useTranslation();

  const [sortModel, setSortModel] = useState<GridSortModel>(defaultSortModel);
  const [nav, setNav] = useState<NavState>(() => ({
    kind: "first",
    queryKey,
    pageSize: defaultPageSize,
  }));
  const [lastLoadedPage, setLastLoadedPage] = useState<PageState<TItem>>(() => ({
    queryKey,
    sortKey: serializeSortModel(defaultSortModel),
    rawData: null,
    items: [],
    links: {},
    hasNext: false,
    hasPrev: false,
    page: 0,
    pageSize: defaultPageSize,
  }));

  if (nav.queryKey !== queryKey) {
    setNav({ kind: "first", queryKey, pageSize: nav.pageSize });
  }

  const effectiveNav: NavState =
    nav.queryKey === queryKey ? nav : { kind: "first", queryKey, pageSize: nav.pageSize };
  const effectiveNavTargetPage = effectiveNav.kind === "link" ? effectiveNav.targetPage : 0;
  const sortKey = serializeSortModel(sortModel);

  const navTarget: CursorPageNavTarget =
    effectiveNav.kind === "link"
      ? { kind: "link", url: effectiveNav.url }
      : { kind: "first", pageSize: effectiveNav.pageSize };

  const tanstackQueryKey = getQueryKey
    ? getQueryKey({ queryKey: effectiveNav.queryKey, sortKey, nav: navTarget })
    : ([effectiveNav.queryKey, sortKey, navTarget] as const);

  const pageQuery = useQuery({
    queryKey: tanstackQueryKey,
    queryFn: ({ signal }) =>
      effectiveNav.kind === "link"
        ? fetchPageLink(effectiveNav.url, signal)
        : fetchFirstPage(effectiveNav.pageSize, sortModel, signal),
    enabled: !disabled,
    placeholderData: keepPreviousData,
  });

  const liveData =
    !disabled && pageQuery.data && !pageQuery.isPlaceholderData ? pageQuery.data : null;
  const isPendingEmptyFallback =
    liveData !== null &&
    !pageQuery.isFetching &&
    effectiveNav.kind === "link" &&
    liveData.items.length === 0 &&
    effectiveNavTargetPage > 0;

  const resolvedLivePage =
    liveData !== null
      ? effectiveNav.kind === "first"
        ? 0
        : effectiveNavTargetPage === 0 && liveData.has_prev
          ? 1
          : effectiveNavTargetPage
      : 0;

  // If a reload after deletion/filtering leaves a non-first cursor page empty,
  // transition cleanly back to the first page (which triggers a single page-0 fetch).
  if (isPendingEmptyFallback) {
    setNav({
      kind: "first",
      queryKey: effectiveNav.queryKey,
      pageSize: effectiveNav.pageSize,
    });
  } else if (
    liveData !== null &&
    (lastLoadedPage.rawData !== liveData ||
      lastLoadedPage.page !== resolvedLivePage ||
      lastLoadedPage.queryKey !== effectiveNav.queryKey ||
      lastLoadedPage.sortKey !== sortKey ||
      lastLoadedPage.pageSize !== effectiveNav.pageSize)
  ) {
    setLastLoadedPage({
      queryKey: effectiveNav.queryKey,
      sortKey,
      rawData: liveData,
      items: liveData.items,
      links: liveData.links,
      hasNext: liveData.has_next,
      hasPrev: liveData.has_prev,
      page: resolvedLivePage,
      pageSize: effectiveNav.pageSize,
    });
  }

  const queryErrorCode = !disabled && pageQuery.isError ? getErrorCode(pageQuery.error) : "";

  const reportError = useEffectEvent((code: string) => {
    onError?.(code);
  });
  const notifyLoaded = useEffectEvent((items: TItem[]) => {
    onPageLoaded?.(items);
  });

  useEffect(() => {
    reportError(queryErrorCode);
  }, [queryErrorCode]);

  useEffect(() => {
    if (!disabled && liveData && !isPendingEmptyFallback) {
      notifyLoaded(liveData.items);
    }
  }, [disabled, liveData, isPendingEmptyFallback]);

  const sameQueryAsLastLoaded =
    lastLoadedPage.queryKey === effectiveNav.queryKey && lastLoadedPage.sortKey === sortKey;

  const displayedPageData: PageState<TItem> =
    liveData !== null && !isPendingEmptyFallback
      ? {
          queryKey: effectiveNav.queryKey,
          sortKey,
          rawData: liveData,
          items: liveData.items,
          links: liveData.links,
          hasNext: liveData.has_next,
          hasPrev: liveData.has_prev,
          page: resolvedLivePage,
          pageSize: effectiveNav.pageSize,
        }
      : !disabled && pageQuery.isPlaceholderData && pageQuery.data
        ? {
            queryKey: lastLoadedPage.queryKey,
            sortKey: lastLoadedPage.sortKey,
            rawData: pageQuery.data,
            items: pageQuery.data.items,
            links: pageQuery.data.links,
            hasNext: pageQuery.data.has_next,
            hasPrev: pageQuery.data.has_prev,
            page: lastLoadedPage.page,
            pageSize: lastLoadedPage.pageSize,
          }
        : !disabled && (pageQuery.isError || isPendingEmptyFallback) && sameQueryAsLastLoaded
          ? lastLoadedPage
          : {
              queryKey: effectiveNav.queryKey,
              sortKey,
              rawData: null,
              items: [],
              links: {},
              hasNext: false,
              hasPrev: false,
              page: 0,
              pageSize: effectiveNav.pageSize,
            };

  const loading = !disabled && (pageQuery.isFetching || isPendingEmptyFallback);
  const rows: TRow[] = disabled ? [] : mapRows(displayedPageData.items);

  const displayedPage = disabled
    ? 0
    : pageQuery.isError
      ? sameQueryAsLastLoaded
        ? lastLoadedPage.page
        : 0
      : liveData !== null && !isPendingEmptyFallback
        ? resolvedLivePage
        : effectiveNavTargetPage;
  const displayedPageSize = disabled
    ? effectiveNav.pageSize
    : pageQuery.isError && sameQueryAsLastLoaded
      ? lastLoadedPage.pageSize
      : effectiveNav.pageSize;
  const displayedPaginationModel = useMemo<GridPaginationModel>(
    () => ({ page: displayedPage, pageSize: displayedPageSize }),
    [displayedPage, displayedPageSize],
  );

  // Control server pagination solely via rowCount (-1 while more pages exist,
  // exact count on the final page) so MUI DataGrid does not derive a stale
  // rowCount from paginationMeta before syncing a cached paginationModel update.
  const rowCount = disabled
    ? 0
    : displayedPageData.hasNext
      ? -1
      : displayedPageData.page * displayedPageData.pageSize + displayedPageData.items.length;

  function handleSortModelChange(nextModel: GridSortModel) {
    const normalized = nextModel.length > 0 ? nextModel : defaultSortModel;
    if (serializeSortModel(normalized) === sortKey) {
      return;
    }
    setSortModel(normalized);
    onSortModelChange?.(normalized);
    setNav({ kind: "first", queryKey, pageSize: effectiveNav.pageSize });
  }

  function handlePaginationModelChange(nextModel: GridPaginationModel) {
    if (loading) {
      return;
    }
    if (nextModel.pageSize !== displayedPaginationModel.pageSize) {
      setNav({ kind: "first", queryKey, pageSize: nextModel.pageSize });
      return;
    }
    if (nextModel.page === displayedPaginationModel.page + 1 && displayedPageData.links.next) {
      const nextUrl = displayedPageData.links.next;
      if (effectiveNav.kind === "link" && effectiveNav.url === nextUrl) {
        void pageQuery.refetch();
      } else {
        setNav({
          kind: "link",
          queryKey,
          url: nextUrl,
          targetPage: nextModel.page,
          pageSize: nextModel.pageSize,
        });
      }
      return;
    }
    if (nextModel.page === displayedPaginationModel.page - 1 && displayedPageData.links.prev) {
      const prevUrl = displayedPageData.links.prev;
      if (effectiveNav.kind === "link" && effectiveNav.url === prevUrl) {
        void pageQuery.refetch();
      } else {
        setNav({
          kind: "link",
          queryKey,
          url: prevUrl,
          targetPage: nextModel.page,
          pageSize: nextModel.pageSize,
        });
      }
      return;
    }
    if (nextModel.page === 0 && displayedPaginationModel.page !== 0) {
      setNav({ kind: "first", queryKey, pageSize: nextModel.pageSize });
    }
  }

  const baseLocaleText = (i18n.language === "en" ? dataGridEnUS : dataGridFiFI).components
    .MuiDataGrid.defaultProps.localeText;

  return (
    <>
      {!onError && queryErrorCode && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {translateError(t, queryErrorCode)}
        </Alert>
      )}
      <DataGrid
        aria-label={ariaLabel}
        rows={rows}
        columns={columns}
        getRowId={getRowId}
        loading={loading}
        disableRowSelectionOnClick
        disableColumnFilter
        paginationMode="server"
        sortingMode="server"
        sortModel={sortModel}
        onSortModelChange={handleSortModelChange}
        sortingOrder={sortingOrder}
        paginationModel={displayedPaginationModel}
        onPaginationModelChange={handlePaginationModelChange}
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
