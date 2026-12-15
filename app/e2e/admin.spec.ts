import { expect, test } from "@playwright/test";
import { attachErrorCollectors, loginAs } from "./helpers";

test.describe("Admin Management Views", () => {
  test("verifies cursor pagination across users, user details, all bookings, and my bookings", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);

    // Admin sees all booking titles, including regular users' names and custom titles.
    await expect(page.getByRole("link", { name: "Matti Meikäläinen" }).first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Liisa Virtanen" }).first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Juniorivalmennus" }).first()).toBeVisible();

    // Users list (server-side cursor pagination & search), User detail (paginated bookings), and settings
    await page.goto("/users");
    await expect(page.getByRole("link", { name: "matti" })).toBeVisible();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();
    await page.getByRole("button", { name: "Mene seuraavalle sivulle" }).click();
    await expect(page.getByText("26–30 / 30")).toBeVisible();
    await expect(page.getByRole("link", { name: "vanha" })).toBeVisible();
    await page.getByRole("button", { name: "Mene edelliselle sivulle" }).click();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();

    const userSearch = page.getByRole("textbox", { name: "Hae käyttäjiä" });
    await userSearch.fill("Meikäläinen");
    await userSearch.press("Enter");
    await expect(page.getByRole("link", { name: "matti" })).toBeVisible();
    await expect(page.getByText("1–1 / 1")).toBeVisible();
    await page.getByRole("button", { name: "Tyhjennä haku" }).click();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();

    await page.getByRole("link", { name: "matti" }).click();
    await expect(page).toHaveURL(/\/user\/matti$/);
    await expect(page.getByRole("heading", { name: "Käyttäjän tiedot" })).toBeVisible();
    await expect(page.getByText("LTS-101")).toBeVisible();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();
    const userCardBox = await page.locator("main .MuiCard-root").first().boundingBox();
    const userGridBox = await page.locator(".MuiDataGrid-root").first().boundingBox();
    expect(userCardBox).not.toBeNull();
    expect(userGridBox).not.toBeNull();
    if (userCardBox && userGridBox) {
      const gapToCardBottom =
        userCardBox.y + userCardBox.height - (userGridBox.y + userGridBox.height);
      expect(gapToCardBottom).toBeGreaterThanOrEqual(20);
      expect(gapToCardBottom).toBeLessThanOrEqual(36);
    }

    await page.getByRole("button", { name: "Mene seuraavalle sivulle" }).click();
    await expect(page.getByText(/^26–\d+ \/ \d+$/)).toBeVisible();
    await page.getByRole("button", { name: "Mene edelliselle sivulle" }).click();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();

    await page.getByRole("link", { name: "Muokkaa tietoja" }).click();
    await expect(page).toHaveURL(/\/settings\/matti$/);
    await expect(page.getByLabel("Nimi")).toHaveValue("Matti Meikäläinen");
    await expect(page.getByRole("link", { name: "Vaihda salasana" })).toHaveCount(0);

    // All bookings DataGrid (server-side cursor pagination, User link column, and filters)
    await page.goto("/all-bookings");
    await expect(page.getByText("Matti Meikäläinen").first()).toBeVisible();
    await expect(page.getByText("Kenttä 1").first()).toBeVisible();
    await expect(page.getByRole("link", { name: "matti" }).first()).toHaveAttribute(
      "href",
      "/user/matti",
    );
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();

    const cardBox = await page.locator("main .MuiCard-root").first().boundingBox();
    const viewport = page.viewportSize();
    expect(cardBox).not.toBeNull();
    expect(viewport).not.toBeNull();
    if (cardBox && viewport) {
      const bottomMargin = viewport.height - (cardBox.y + cardBox.height);
      expect(bottomMargin).toBeGreaterThanOrEqual(20);
      expect(bottomMargin).toBeLessThanOrEqual(28);
    }

    await page.getByRole("button", { name: "Mene seuraavalle sivulle" }).click();
    await expect(page.getByText("26–50 / yli 50")).toBeVisible();

    await page.getByRole("button", { name: "Mene edelliselle sivulle" }).click();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();

    // Filter All bookings by Court, User, and Payment status
    await page.getByRole("combobox", { name: "Kohde" }).click();
    await page.getByRole("option", { name: "Kenttä 1", exact: true }).click();
    const bookingUserFilter = page.getByRole("textbox", { name: "Käyttäjä" });
    await bookingUserFilter.fill("matti");
    await bookingUserFilter.press("Enter");
    await page.getByRole("combobox", { name: "Maksutila" }).click();
    await page.getByRole("option", { name: "Ei maksettu", exact: true }).click();
    const allBookingsGrid = page.locator(".MuiDataGrid-root");
    await expect(
      allBookingsGrid.getByRole("link", { name: "matti", exact: true }).first(),
    ).toBeVisible();
    await expect(allBookingsGrid.getByRole("link", { name: "liisa", exact: true })).toHaveCount(0);
    await expect(allBookingsGrid.getByText("Kenttä 2", { exact: true })).toHaveCount(0);

    // Clicking a User column link navigates to /user/{username}
    await allBookingsGrid.getByRole("link", { name: "matti", exact: true }).first().click();
    await expect(page).toHaveURL(/\/user\/matti$/);

    // Admin My Bookings (weekly + one-off DataGrids)
    await page.goto("/my-bookings");
    await expect(page.getByRole("heading", { name: "Vakiovuorot" })).toBeVisible();
    await expect(page.getByText("Juniorivalmennus")).toBeVisible();
    await expect(page.getByText("Seuran turnaus")).toBeVisible();

    errors.expectClean();
  });

  test("verifies courts, required user details, statistics, help, and customization pages", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);

    // Courts & Court Editor (including numeric constraint inputs with full labels)
    await page.goto("/courts");
    await expect(page.getByText("Sisäkentät").first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Koko halli (1+2)" })).toBeVisible();

    await page.getByRole("link", { name: "Kenttä 1", exact: true }).click();
    await expect(page).toHaveURL(/\/court\/[a-f0-9]+$/);
    await expect(page.getByLabel("Nimi")).toHaveValue("Kenttä 1");
    await expect(page.getByLabel("Varauksen maksimikesto (tuntia)")).toHaveAttribute(
      "type",
      "number",
    );
    await expect(
      page.getByLabel("Voimassaolevien varausten maksimimäärä per käyttäjä"),
    ).toHaveAttribute("type", "number");
    await expect(
      page.getByLabel("Viimeinen peruutusmahdollisuus (tunteja ennen varauksen alkua)"),
    ).toHaveAttribute("type", "number");

    // Required user details DataGrid
    await page.goto("/required-user-details");
    await expect(page.getByText("Jäsenyystyyppi = Aikuisjäsen")).toBeVisible();

    // Admin Statistics page (totals + weekday hourly utilization charts)
    await page.goto("/statistics");
    await expect(page.getByRole("heading", { level: 1, name: "Tilastot" })).toBeVisible();
    await expect(page.getByText("Käyttöaste", { exact: true })).toBeVisible();
    await expect(page.getByText("Organisaation tunnit")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Maanantai" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Sunnuntai" })).toBeVisible();

    // Admin Help editor
    await page.goto("/help");
    await expect(page.getByLabel("Ohjeistus-teksti")).toBeVisible();

    // Admin Customization page: update name & colors, upload & delete logo, then reset
    await page.goto("/customization");
    await expect(page.getByLabel("Järjestelmän nimi")).toBeVisible();
    await page.getByLabel("Järjestelmän nimi").fill("LTS ajanvaraus");
    await page.getByLabel("Pääväri", { exact: true }).fill("#0055aa");
    await page.getByLabel("Toissijainen väri", { exact: true }).fill("#228833");
    await page.getByRole("button", { name: "Tallenna" }).click();
    await expect(page.getByText("Mukautukset tallennettiin onnistuneesti")).toBeVisible();
    await expect(page).toHaveTitle("LTS ajanvaraus");

    const svgBuffer = Buffer.from(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="14" fill="#0055aa"/></svg>',
    );
    await page.locator('input[type="file"]').setInputFiles({
      name: "club-logo.svg",
      mimeType: "image/svg+xml",
      buffer: svgBuffer,
    });
    await expect(page.getByText("Logo tallennettiin onnistuneesti")).toBeVisible();
    await expect(page.locator('link[rel="icon"]')).toHaveAttribute("href", /^\/api\/logo\?v=/);
    await expect(page.getByRole("img", { name: "LTS ajanvaraus" }).first()).toBeVisible();

    // Clean up: delete logo and restore defaults
    await page.getByRole("button", { name: "Poista logo" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Vahvista" }).click();
    await expect(page.getByText("Logo poistettiin onnistuneesti")).toBeVisible();

    await page.getByLabel("Järjestelmän nimi").fill("");
    await page.getByRole("button", { name: "Palauta oletusvärit" }).click();
    await page.getByRole("button", { name: "Tallenna" }).click();
    await expect(page).toHaveTitle("Ajanvaraus");

    // Admin Audit Log page: cursor pagination, username filter, and CSV export link
    await page.goto("/audit-log");
    await expect(page.getByRole("heading", { level: 1, name: "Tapahtumaloki" })).toBeVisible();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();
    await expect(page.getByRole("link", { name: "Vie CSV-tiedostoon" })).toHaveAttribute(
      "href",
      /^\/api\/audit_logs_csv\?/,
    );

    await page.getByRole("button", { name: "Mene seuraavalle sivulle" }).click();
    await expect(page.getByText(/^26–\d+/)).toBeVisible();
    await page.getByRole("button", { name: "Mene edelliselle sivulle" }).click();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();

    const usernameFilter = page.getByRole("textbox", { name: "Käyttäjätunnus" });
    await usernameFilter.fill("admin");
    await usernameFilter.press("Enter");
    await expect(page.getByText("Deleted organization logo").first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Vie CSV-tiedostoon" })).toHaveAttribute(
      "href",
      /user_id=admin/,
    );

    errors.expectClean();
  });

  test("protects owner accounts from admins and lets owners promote/demote admins", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);

    // Admin cannot disable or modify owner accounts.
    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);

    await page.goto("/users");
    await expect(page.getByRole("link", { name: "owner" })).toBeVisible();
    await expect(page.getByRole("switch", { name: "Käytössä owner" })).toBeDisabled();

    await page.getByRole("link", { name: "owner" }).click();
    await expect(page).toHaveURL(/\/user\/owner$/);
    await expect(page.getByText("Omistaja", { exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Muokkaa tietoja" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Resetoi salasana" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Poista käyttäjä" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Ylennä pääkäyttäjäksi" })).toHaveCount(0);

    await page.goto("/logout");
    await expect(page).toHaveURL(/\/login$/);

    // Owner can promote a user to admin and demote them back to regular user.
    await loginAs(page, "owner", "owner123");
    await expect(page).toHaveURL(/\/calendar$/);

    await page.goto("/user/pekka");
    await expect(page.getByText("Käyttäjä", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Ylennä pääkäyttäjäksi" }).click();
    const promoteDialog = page.getByRole("dialog", { name: "Ylennä pääkäyttäjäksi" });
    await promoteDialog.getByRole("button", { name: "Ylennä pääkäyttäjäksi" }).click();
    await expect(promoteDialog).toBeHidden();
    await expect(page.getByText("Käyttäjä ylennettiin pääkäyttäjäksi")).toBeVisible();
    await expect(page.getByText("Pääkäyttäjä", { exact: true })).toBeVisible();

    await page.getByRole("button", { name: "Alenna käyttäjäksi" }).click();
    const demoteDialog = page.getByRole("dialog", { name: "Alenna käyttäjäksi" });
    await demoteDialog.getByRole("button", { name: "Alenna käyttäjäksi" }).click();
    await expect(demoteDialog).toBeHidden();
    await expect(page.getByText("Pääkäyttäjä alennettiin käyttäjäksi")).toBeVisible();
    await expect(page.getByText("Käyttäjä", { exact: true })).toBeVisible();

    errors.expectClean();
  });
});
