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

    // Users list (server-side cursor pagination), User detail (paginated bookings), and settings
    await page.goto("/users");
    await expect(page.getByRole("link", { name: "matti" })).toBeVisible();
    await expect(page.getByText("1–25 / yli 25")).toBeVisible();
    await page.getByRole("button", { name: "Mene seuraavalle sivulle" }).click();
    await expect(page.getByText("26–30 / 30")).toBeVisible();
    await expect(page.getByRole("link", { name: "vanha" })).toBeVisible();
    await page.getByRole("button", { name: "Mene edelliselle sivulle" }).click();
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

    // All bookings DataGrid (server-side cursor pagination across multiple pages)
    await page.goto("/all-bookings");
    await expect(page.getByText("Matti Meikäläinen").first()).toBeVisible();
    await expect(page.getByText("Kenttä 1").first()).toBeVisible();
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
});
