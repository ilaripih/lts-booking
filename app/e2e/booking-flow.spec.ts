import { expect, test } from "@playwright/test";
import { attachErrorCollectors, loginAs } from "./helpers";

test.describe("Calendar & Booking Flow", () => {
  test("blocks unauthenticated calendar access by default and lets owner enable public calendar", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    // By default (public_calendar = false), visitors are redirected to /login and Calendar nav is hidden.
    await page.goto("/calendar");
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Kirjaudu sisään");
    await expect(page.getByRole("link", { name: "Kalenteri" })).toHaveCount(0);

    // Calendar API endpoints also reject unauthenticated visitors with 401.
    const unauthStatuses = await page.evaluate(async () => {
      const [courtsRes, closuresRes, bookingsRes] = await Promise.all([
        fetch("/api/courts", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        }),
        fetch("/api/court_closures", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        }),
        fetch("/api/bookings", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ date_begin: "2026-06-01", date_end: "2026-06-01" }),
        }),
      ]);
      return [courtsRes.status, closuresRes.status, bookingsRes.status];
    });
    expect(unauthStatuses).toEqual([401, 401, 401]);

    // Non-owner admin sees the public calendar switch disabled on /customization.
    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);
    await page.goto("/customization");
    await expect(
      page.getByRole("switch", { name: "Näytä kalenteri vierailijoille ilman kirjautumista" }),
    ).toBeDisabled();
    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    // Owner enables public calendar on /customization and logs out.
    await loginAs(page, "owner", "owner123");
    await expect(page).toHaveURL(/\/calendar$/);
    await page.goto("/customization");
    const publicSwitch = page.getByRole("switch", {
      name: "Näytä kalenteri vierailijoille ilman kirjautumista",
    });
    await expect(publicSwitch).toBeEnabled();
    await publicSwitch.click();
    await expect(page.getByText("Kalenterin näkyvyys päivitettiin onnistuneesti")).toBeVisible();
    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    // Now unauthenticated visitors can view the calendar and filter by group.
    await page.goto("/calendar");
    await expect(page.getByRole("heading", { name: "Kalenteri" })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();
    await expect(page.getByText("Juniorivalmennus").first()).toBeVisible();
    await expect(page.getByText("Varattu").first()).toBeVisible();
    await expect(page.getByText("Matti Meikäläinen")).toHaveCount(0);
    await expect(page.getByText("Liisa Virtanen")).toHaveCount(0);

    await page.getByRole("button", { name: /^Padel\b/ }).click();

    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toHaveCount(0);
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();

    // Navigating back to /calendar remembers the user's last selected category ("Padel").
    await page.goto("/calendar");
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toHaveCount(0);
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();

    // Restore default private calendar as owner.
    await loginAs(page, "owner", "owner123");
    await expect(page).toHaveURL(/\/calendar$/);
    await page.goto("/customization");
    await publicSwitch.click();
    await expect(page.getByText("Kalenterin näkyvyys päivitettiin onnistuneesti")).toBeVisible();
    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    errors.expectClean({ allowUnauthorized: true });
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

    await page.getByRole("button", { name: /^Padel\b/ }).click();
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toHaveCount(0);
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();
    await expect(page).toHaveURL(/\/calendar\?date=\d{4}-\d{2}-\d{2}&group=Padel$/);
    const filteredCalendarUrl = page.url();

    // Verify Slot Finder toggle works and switch back to Grid.
    await page.getByRole("button", { name: "Vapaat ajat" }).click();
    await expect(page.getByRole("button", { name: /^Varaa Padel 1 klo / }).first()).toBeVisible();
    await page.getByRole("button", { name: "Ruudukko" }).click();
    await expect(page.getByRole("columnheader", { name: "Padel 1", exact: true })).toBeVisible();

    // Open Book dialog, adjust duration with Hours & Minutes setter, and book directly in place.
    const firstSlotBtn = page.getByRole("button", { name: /^Varaa Padel 1 klo / }).first();
    await expect(firstSlotBtn).toBeVisible();
    await firstSlotBtn.click();

    const bookDialog = page.getByRole("dialog");
    await expect(bookDialog).toBeVisible();
    await bookDialog.getByRole("button", { name: "30 min" }).click();
    await bookDialog.getByLabel("Lisätiedot").fill("Playwright E2E testivaraus");
    await bookDialog.getByRole("button", { name: "Varaa kohde" }).click();
    await expect(bookDialog).toBeHidden();
    await expect(page.getByText("Varaus tehtiin onnistuneesti")).toBeVisible();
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

    await loginAs(page, "matti", "password123");
    await expect(page).toHaveURL(/\/calendar$/);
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
