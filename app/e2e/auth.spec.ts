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

  test("handles forgot password without exposing whether the email exists", async ({ page }) => {
    const errors = attachErrorCollectors(page);

    await page.goto("/login");
    await page.getByRole("link", { name: "Unohditko salasanan?" }).click();
    await expect(page).toHaveURL(/\/forgot-password$/);

    await page.getByLabel("Sähköposti").fill("unknown-user@example.fi");
    await page.getByRole("button", { name: "Lähetä" }).click();
    await expect(page.getByRole("alert")).toContainText(
      "Jos antamallasi sähköpostiosoitteella löytyy käyttäjätili",
    );

    await page.goto("/forgot-password");
    await page.getByLabel("Sähköposti").fill("matti@example.fi");
    await page.getByRole("button", { name: "Lähetä" }).click();
    await expect(page.getByRole("alert")).toContainText(
      "Jos antamallasi sähköpostiosoitteella löytyy käyttäjätili",
    );

    errors.expectClean();
  });

  test("registers pending-activation user via email and rejects login until activated", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    const username = `e2euser_${Date.now().toString(36)}`;
    const email = `${username}@example.fi`;

    await page.goto("/login");
    await page.getByRole("link", { name: "Rekisteröidy" }).click();
    await expect(page).toHaveURL(/\/signup$/);

    await page.getByLabel("Käyttäjätunnus").fill(username);
    await page.getByLabel("Sähköposti").fill(email);
    await page.getByRole("button", { name: "Rekisteröidy" }).click();
    await expect(page.getByRole("alert")).toContainText(email);

    // Unactivated user cannot log in yet.
    await loginAs(page, username, "somepassword12");
    await expect(page.getByRole("alert")).toContainText("Käyttäjätiliä ei ole vielä aktivoitu");

    // Clean up test user as admin so seeded user counts stay intact.
    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);
    await page.goto(`/user/${username}`);
    await expect(page.getByText("Odottaa aktivointia")).toBeVisible();
    await page.getByRole("button", { name: "Poista käyttäjä" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Poista käyttäjä" }).click();
    await expect(page.getByRole("alert")).toContainText("Käyttäjä poistettiin onnistuneesti");

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);
    errors.expectClean({ allowUnauthorized: true });
  });

  test("shows localized error on invalid activation or password reset links", async ({ page }) => {
    const errors = attachErrorCollectors(page);

    await page.goto("/activate?token=invalid-token");
    await expect(page.getByRole("alert")).toContainText("Linkki on virheellinen tai vanhentunut.");

    await page.goto("/reset-password?token=invalid-token");
    await expect(page.getByRole("alert")).toContainText("Linkki on virheellinen tai vanhentunut.");

    errors.expectClean({ allowBadRequest: true });
  });
});
