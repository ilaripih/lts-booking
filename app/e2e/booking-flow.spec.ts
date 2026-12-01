import { expect, test } from "@playwright/test";
import { attachErrorCollectors, loginAs } from "./helpers";

test.describe("Calendar & Booking Flow", () => {
  test("displays seeded courts and bookings on public calendar and filters by group", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    await page.goto("/calendar");
    await expect(page.getByRole("heading", { name: "Kalenteri" })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();
    await expect(page.getByText("Juniorivalmennus").first()).toBeVisible();
    await expect(page.getByText("Varattu").first()).toBeVisible();
    await expect(page.getByText("Matti Meikäläinen")).toHaveCount(0);
    await expect(page.getByText("Liisa Virtanen")).toHaveCount(0);

    await page.getByRole("combobox", { name: "Kategoria" }).click();
    await page.getByRole("option", { name: "Padel" }).click();

    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toHaveCount(0);
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();

    errors.expectClean();
  });

  test("lets a regular user book a future court slot, inspect it, and cancel it", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    await loginAs(page, "matti", "password123");
    await expect(page).toHaveURL(/\/calendar$/);

    // Regular user sees own booking and public custom titles, but not other users' names.
    await expect(page.getByRole("link", { name: "Matti Meikäläinen" }).first()).toBeVisible();
    await expect(page.getByText("Juniorivalmennus").first()).toBeVisible();
    await expect(page.getByText("Varattu").first()).toBeVisible();
    await expect(page.getByText("Liisa Virtanen")).toHaveCount(0);

    // Advance 3 days to ensure open future bookable slots past cancellation period
    // and filter by category to verify the view is preserved when closing subpages.
    const nextDayBtn = page.getByRole("button", { name: "Seuraava päivä" });
    await nextDayBtn.click();
    await nextDayBtn.click();
    await nextDayBtn.click();

    await page.getByRole("combobox", { name: "Kategoria" }).click();
    await page.getByRole("option", { name: "Padel" }).click();
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toHaveCount(0);
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();
    await expect(page).toHaveURL(/\/calendar\?date=\d{4}-\d{2}-\d{2}&group=Padel$/);
    const filteredCalendarUrl = page.url();

    const firstBookLink = page.getByRole("link", { name: "varaa" }).first();
    await expect(firstBookLink).toBeVisible();
    await firstBookLink.click();

    await expect(page).toHaveURL(/\/book\/.+\/\d{4}-\d{2}-\d{2}\/\d+$/);
    await page.getByLabel("Lisätiedot").fill("Playwright E2E testivaraus");
    await page.getByRole("button", { name: "Tallenna" }).click();
    await expect(page.getByText("Varaus tehtiin onnistuneesti")).toBeVisible();

    // Closing the booking page returns to the exact same calendar day and category filter.
    await page.getByRole("button", { name: "Sulje" }).click();
    await expect(page).toHaveURL(filteredCalendarUrl);
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toHaveCount(0);
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();

    // Inspecting a booking and closing it also returns to the same calendar day and category filter.
    const bookingLink = page.getByRole("link", { name: "Matti Meikäläinen" }).first();
    await expect(bookingLink).toBeVisible();
    await bookingLink.click();
    await expect(page).toHaveURL(/\/edit-booking\/.+$/);
    await expect(page.getByRole("heading", { name: "Varauksen tiedot" })).toBeVisible();

    await page.getByRole("button", { name: "Sulje" }).click();
    await expect(page).toHaveURL(filteredCalendarUrl);
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toHaveCount(0);
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();

    await page.goto("/my-bookings");
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();
    await page.getByRole("button", { name: "Mene seuraavalle sivulle" }).click();
    await expect(page.getByText(/^26–\d+ \/ \d+$/)).toBeVisible();
    await page.getByRole("button", { name: "Mene edelliselle sivulle" }).click();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();

    const cancelBtn = page.getByRole("button", { name: "Peruuta" }).first();
    await expect(cancelBtn).toBeVisible();
    await cancelBtn.click();

    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Peruuta varaus" }).click();
    await expect(page.getByText("Varaus peruutettiin onnistuneesti")).toBeVisible();

    errors.expectClean();
  });

  test("defaults to Finnish and lets users switch UI language to English and back", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    await page.goto("/calendar");
    await expect(page.getByRole("heading", { name: "Kalenteri" })).toBeVisible();

    await page.getByRole("button", { name: "Kieli" }).click();
    await page.getByRole("menuitem", { name: "English" }).click();

    await expect(page.getByRole("heading", { name: "Calendar" })).toBeVisible();
    await expect(page.getByRole("button", { name: "today" })).toBeVisible();

    // Language choice persists across full page reload.
    await page.reload();
    await expect(page.getByRole("heading", { name: "Calendar" })).toBeVisible();

    // Switch back to Finnish.
    await page.getByRole("button", { name: "Language" }).click();
    await page.getByRole("menuitem", { name: "Suomi" }).click();
    await expect(page.getByRole("heading", { name: "Kalenteri" })).toBeVisible();

    errors.expectClean();
  });
});
