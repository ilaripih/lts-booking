import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { GridColDef, GridSortModel } from "@mui/x-data-grid";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import { renderWithProviders } from "../test/renderWithProviders";
import type { CursorPage } from "../types/api";
import { CursorPaginatedDataGrid } from "./CursorPaginatedDataGrid";

interface TestItem {
  id: string;
  label: string;
}

const COLUMNS: GridColDef<TestItem>[] = [{ field: "label", headerName: "Label", flex: 1 }];
const DEFAULT_SORT: GridSortModel = [{ field: "label", sort: "asc" }];

describe("CursorPaginatedDataGrid", () => {
  it("falls back to page 0 when reloading a later page returns no items", async () => {
    const page1: CursorPage<TestItem> = {
      items: [{ id: "1", label: "First item" }],
      limit: 25,
      has_next: true,
      has_prev: false,
      links: { next: "/api/items?after=1" },
    };
    const page2: CursorPage<TestItem> = {
      items: [{ id: "2", label: "Second item" }],
      limit: 25,
      has_next: false,
      has_prev: true,
      links: { prev: "/api/items?before=2" },
    };
    const emptyPage2: CursorPage<TestItem> = {
      items: [],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    };
    const refreshedPage1: CursorPage<TestItem> = {
      items: [{ id: "1", label: "First item" }],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    };

    const fetchFirstPage = vi
      .fn<(limit: number, sortModel: GridSortModel) => Promise<CursorPage<TestItem>>>()
      .mockResolvedValueOnce(page1)
      .mockResolvedValueOnce(refreshedPage1);
    const fetchPageLink = vi
      .fn<(link: string) => Promise<CursorPage<TestItem>>>()
      .mockResolvedValueOnce(page2)
      .mockResolvedValueOnce(emptyPage2);

    const user = userEvent.setup();
    const { rerender } = renderWithProviders(
      <CursorPaginatedDataGrid<TestItem, TestItem>
        columns={COLUMNS}
        queryKey="k1"
        reloadToken={0}
        fetchFirstPage={fetchFirstPage}
        fetchPageLink={fetchPageLink}
        mapRows={(items) => items}
        defaultSortModel={DEFAULT_SORT}
      />,
    );

    expect(await screen.findByText("First item")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    expect(await screen.findByText("Second item")).toBeInTheDocument();

    // Reload while on page 2 -> link returns empty -> falls back to first page.
    rerender(
      <CursorPaginatedDataGrid<TestItem, TestItem>
        columns={COLUMNS}
        queryKey="k1"
        reloadToken={1}
        fetchFirstPage={fetchFirstPage}
        fetchPageLink={fetchPageLink}
        mapRows={(items) => items}
        defaultSortModel={DEFAULT_SORT}
      />,
    );

    expect(await screen.findByText("First item")).toBeInTheDocument();
    await waitFor(() => {
      expect(fetchFirstPage).toHaveBeenCalledTimes(2);
    });
    expect(screen.getByText("1–1 / 1")).toBeInTheDocument();
  });

  it("renders an inline translated error alert when onError is omitted", async () => {
    const fetchFirstPage = vi
      .fn<(limit: number, sortModel: GridSortModel) => Promise<CursorPage<TestItem>>>()
      .mockRejectedValue(new ApiError(400, "invalid_cursor"));
    const fetchPageLink = vi.fn<(link: string) => Promise<CursorPage<TestItem>>>();

    renderWithProviders(
      <CursorPaginatedDataGrid<TestItem, TestItem>
        columns={COLUMNS}
        queryKey="err"
        fetchFirstPage={fetchFirstPage}
        fetchPageLink={fetchPageLink}
        mapRows={(items) => items}
        defaultSortModel={DEFAULT_SORT}
      />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent("Virheellinen sivutuskursori");
  });

  it("resets to page 0 when queryKey changes and later returns to its previous value", async () => {
    const page1: CursorPage<TestItem> = {
      items: [{ id: "1", label: "First item" }],
      limit: 25,
      has_next: true,
      has_prev: false,
      links: { next: "/api/items?after=1" },
    };
    const page2: CursorPage<TestItem> = {
      items: [{ id: "2", label: "Second item" }],
      limit: 25,
      has_next: false,
      has_prev: true,
      links: { prev: "/api/items?before=2" },
    };
    const filteredPage: CursorPage<TestItem> = {
      items: [{ id: "3", label: "Filtered item" }],
      limit: 25,
      has_next: false,
      has_prev: false,
      links: {},
    };

    const fetchFirstPage = vi
      .fn<(limit: number, sortModel: GridSortModel) => Promise<CursorPage<TestItem>>>()
      .mockResolvedValueOnce(page1)
      .mockResolvedValueOnce(filteredPage)
      .mockResolvedValueOnce(page1);
    const fetchPageLink = vi
      .fn<(link: string) => Promise<CursorPage<TestItem>>>()
      .mockResolvedValueOnce(page2);

    const user = userEvent.setup();
    const { rerender } = renderWithProviders(
      <CursorPaginatedDataGrid<TestItem, TestItem>
        columns={COLUMNS}
        queryKey="all|"
        fetchFirstPage={fetchFirstPage}
        fetchPageLink={fetchPageLink}
        mapRows={(items) => items}
        defaultSortModel={DEFAULT_SORT}
      />,
    );

    expect(await screen.findByText("First item")).toBeInTheDocument();

    // Advance to page 2 under queryKey "all|".
    await user.click(screen.getByRole("button", { name: "Mene seuraavalle sivulle" }));
    expect(await screen.findByText("Second item")).toBeInTheDocument();
    expect(fetchPageLink).toHaveBeenCalledTimes(1);

    // Apply a filter -> queryKey becomes "all|filtered".
    rerender(
      <CursorPaginatedDataGrid<TestItem, TestItem>
        columns={COLUMNS}
        queryKey="all|filtered"
        fetchFirstPage={fetchFirstPage}
        fetchPageLink={fetchPageLink}
        mapRows={(items) => items}
        defaultSortModel={DEFAULT_SORT}
      />,
    );
    expect(await screen.findByText("Filtered item")).toBeInTheDocument();

    // Clear the filter -> queryKey returns to "all|"; must fetch page 0, not the stale page-2 link.
    rerender(
      <CursorPaginatedDataGrid<TestItem, TestItem>
        columns={COLUMNS}
        queryKey="all|"
        fetchFirstPage={fetchFirstPage}
        fetchPageLink={fetchPageLink}
        mapRows={(items) => items}
        defaultSortModel={DEFAULT_SORT}
      />,
    );
    expect(await screen.findByText("First item")).toBeInTheDocument();
    expect(fetchFirstPage).toHaveBeenCalledTimes(3);
    expect(fetchPageLink).toHaveBeenCalledTimes(1);
  });
});
