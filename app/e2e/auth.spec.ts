import { expect, test } from "@playwright/test";
import { attachErrorCollectors, loginAs } from "./helpers";

test.describe("Authentication & Profile", () => {
  test("redirects unauthenticated access to protected routes to /login", async ({ page }) => {
    const errors = attachErrorCollectors(page);

    await page.goto("/my-bookings");
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Kirjaudu sisään");

    errors.expectClean();
  });

  test("rejects disabled account with localized error message", async ({ page }) => {
    const errors = attachErrorCollectors(page);

    await loginAs(page, "vanha", "password123");
    await expect(page.getByRole("alert")).toContainText("Käyttäjätili on lukittu");

    errors.expectClean({ allowUnauthorized: true });
  });

  test("redirects user with incomplete details to their settings page", async ({ page }) => {
    const errors = attachErrorCollectors(page);

    await loginAs(page, "pekka", "password123");
    await expect(page).toHaveURL(/\/settings\/pekka$/);
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Omat tiedot");

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);
    errors.expectClean();
  });

  test("allows regular user to view own settings without restricted admin fields and log out", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    await loginAs(page, "matti", "password123");
    await expect(page).toHaveURL(/\/calendar$/);

    await page.goto("/settings/matti");
    await expect(page.getByLabel("Nimi")).toHaveValue("Matti Meikäläinen");
    await expect(page.getByRole("link", { name: "Vaihda salasana" })).toBeVisible();
    await expect(page.getByText("Avainkortin numero")).toHaveCount(0);

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);
    errors.expectClean();
  });
});
