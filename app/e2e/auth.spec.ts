import { createHmac } from "node:crypto";
import { expect, test } from "@playwright/test";
import { attachErrorCollectors, loginAs } from "./helpers";

function decodeBase32(input: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = input.replace(/[^A-Z2-7]/gi, "").toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    value = (value << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function generateTotp(secret: string): string {
  const counter = Math.floor(Date.now() / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", decodeBase32(secret)).update(buf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code =
    (((digest[offset] & 0x7f) << 24) |
      (digest[offset + 1] << 16) |
      (digest[offset + 2] << 8) |
      digest[offset + 3]) %
    1_000_000;
  return String(code).padStart(6, "0");
}

test.describe("Authentication & Profile", () => {
  test("redirects unauthenticated access to protected routes to /login", async ({ page }) => {
    const errors = attachErrorCollectors(page);

    await page.goto("/my-bookings");
    await expect(page).toHaveURL(/\/login\?from=%2Fmy-bookings$/);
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

  test("allows regular user to close own account and prevents sole owner from self-closing", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    const username = `e2eclose_${Date.now().toString(36)}`;
    const email = `${username}@example.fi`;
    const password = "closeaccount123";

    // Provision and activate a throwaway user as owner, and verify sole owner cannot close own account.
    await loginAs(page, "owner", "owner123");
    await expect(page).toHaveURL(/\/calendar$/);

    await page.goto("/settings/owner");
    await page.getByRole("button", { name: "Sulje tili" }).click();
    const ownerDialog = page.getByRole("dialog", { name: "Sulje tili" });
    await ownerDialog.getByLabel("Nykyinen salasana").fill("owner123");
    await ownerDialog.getByRole("button", { name: "Sulje tili" }).click();
    await expect(ownerDialog.getByRole("alert")).toContainText(
      "Ainoaa aktiivista omistajatiliä ei voi sulkea",
    );
    await ownerDialog.getByRole("button", { name: "Peruuta" }).click();

    await page.evaluate(
      async ({ targetUsername, targetEmail, targetPassword }) => {
        const signupResp = await fetch("/api/signup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: targetUsername, email: targetEmail }),
        });
        if (!signupResp.ok) {
          throw new Error(`signup failed: ${signupResp.status}`);
        }
        const pwdResp = await fetch("/api/update_user_password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: targetUsername, new_password: targetPassword }),
        });
        if (!pwdResp.ok) {
          throw new Error(`password update failed: ${pwdResp.status}`);
        }
      },
      { targetUsername: username, targetEmail: email, targetPassword: password },
    );

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    // Log in as the throwaway user (lands on own settings page) and close the account.
    await loginAs(page, username, password);
    await expect(page).toHaveURL(new RegExp(`/settings/${username}$`));

    await page.getByRole("button", { name: "Sulje tili" }).click();
    const dialog = page.getByRole("dialog", { name: "Sulje tili" });

    await dialog.getByLabel("Nykyinen salasana").fill("wrongpassword12");
    await dialog.getByRole("button", { name: "Sulje tili" }).click();
    await expect(dialog.getByRole("alert")).toContainText("Väärä nykyinen salasana");

    await dialog.getByLabel("Nykyinen salasana").fill(password);
    await dialog.getByRole("button", { name: "Sulje tili" }).click();

    await expect(page).toHaveURL(/\/login\?accountClosed=true$/);
    await expect(page.getByRole("alert")).toContainText("Käyttäjätilisi on suljettu.");

    // Closed account can no longer log in.
    await loginAs(page, username, password);
    await expect(page.getByRole("alert")).toContainText("Käyttäjätunnus ja salasana eivät täsmää");

    errors.expectClean({ allowUnauthorized: true, allowBadRequest: true });
  });

  test("supports enabling 2FA with authenticator app, recovery code login, Users page visibility, and admin reset", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    const username = `e2e2fa_${Date.now().toString(36)}`;
    const email = `${username}@example.fi`;
    const password = "twofactorpass12";

    // Provision a throwaway user as admin.
    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);
    await page.evaluate(
      async ({ targetUsername, targetEmail, targetPassword }) => {
        const signupResp = await fetch("/api/signup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: targetUsername, email: targetEmail }),
        });
        if (!signupResp.ok) {
          throw new Error(`signup failed: ${signupResp.status}`);
        }
        const pwdResp = await fetch("/api/update_user_password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: targetUsername, new_password: targetPassword }),
        });
        if (!pwdResp.ok) {
          throw new Error(`password update failed: ${pwdResp.status}`);
        }
      },
      { targetUsername: username, targetEmail: email, targetPassword: password },
    );

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    // Log in as throwaway user and enable 2FA from Settings page.
    await loginAs(page, username, password);
    await expect(page).toHaveURL(new RegExp(`/settings/${username}$`));

    await page
      .getByRole("button", { name: "Ota kaksivaiheinen tunnistautuminen käyttöön" })
      .click();
    const enableDialog = page.getByRole("dialog", {
      name: "Ota kaksivaiheinen tunnistautuminen käyttöön",
    });
    await enableDialog.getByLabel("Nykyinen salasana").fill(password);
    await enableDialog.getByRole("button", { name: "Jatka" }).click();

    await expect(
      enableDialog.getByRole("img", {
        name: "QR-koodi todennussovelluksen käyttöönottoa varten",
      }),
    ).toBeVisible();

    const secretText = await enableDialog.locator(".MuiPaper-outlined p").first().innerText();
    const totpCode = generateTotp(secretText);
    await enableDialog.getByLabel("6-numeroinen vahvistuskoodi").fill(totpCode);
    await enableDialog.getByRole("button", { name: "Vahvista ja ota käyttöön" }).click();

    const codesDialog = page.getByRole("dialog", { name: "Tallenna palautuskoodisi" });
    await expect(codesDialog).toBeVisible();
    const recoveryCodes = await codesDialog.locator(".MuiPaper-outlined p").allInnerTexts();
    expect(recoveryCodes).toHaveLength(10);
    const firstRecoveryCode = recoveryCodes[0];
    await codesDialog.getByRole("button", { name: "Valmis" }).click();
    await expect(page.getByText("10 palautuskoodia jäljellä")).toBeVisible();

    // Log out and log back in using a single-use recovery code.
    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    await loginAs(page, username, password);
    await expect(page.getByRole("heading", { name: "Kaksivaiheinen vahvistus" })).toBeVisible();
    // Verify the 2FA prompt survives a page reload (e.g. mobile tab reload or dev HMR reconnect).
    await page.reload();
    await expect(page.getByRole("heading", { name: "Kaksivaiheinen vahvistus" })).toBeVisible();
    await page.getByRole("button", { name: "Käytä palautuskoodia" }).click();
    await page.getByLabel("Palautuskoodi").fill(firstRecoveryCode);
    await page.getByRole("button", { name: "Vahvista" }).click();
    await expect(page).toHaveURL(new RegExp(`/settings/${username}$`));
    await expect(page.getByText("9 palautuskoodia jäljellä")).toBeVisible();

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    // Admin sees 2FA status on Users page and resets it with password confirmation.
    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);
    await page.goto("/users");
    const searchField = page.getByRole("textbox", { name: "Hae käyttäjiä" });
    await searchField.fill(username);
    await searchField.press("Enter");
    await expect(page.getByRole("link", { name: username })).toBeVisible();

    const resetBtn = page.getByRole("button", {
      name: `Nollaa kaksivaiheinen tunnistautuminen käyttäjältä ${username}`,
    });
    await expect(resetBtn).toBeVisible();
    await resetBtn.click();

    const resetDialog = page.getByRole("dialog", {
      name: "Nollaa kaksivaiheinen tunnistautuminen",
    });
    await resetDialog.getByLabel("Nykyinen salasana").fill("admin123");
    await resetDialog.getByRole("button", { name: "Nollaa 2FA" }).click();
    await expect(page.getByRole("alert")).toContainText(
      `Kaksivaiheinen tunnistautuminen nollattiin käyttäjältä ${username}.`,
    );

    // Clean up throwaway user.
    await page.goto(`/user/${username}`);
    await page.getByRole("button", { name: "Poista käyttäjä" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Poista käyttäjä" }).click();
    await expect(page.getByRole("alert")).toContainText("Käyttäjä poistettiin onnistuneesti");

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);
    errors.expectClean();
  });
});
