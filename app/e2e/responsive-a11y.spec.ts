import { expect, test } from "@playwright/test";
import { attachErrorCollectors, loginAs } from "./helpers";

const DEVICE_VIEWPORTS = [
  { name: "smartphone", width: 375, height: 812 },
  { name: "tablet", width: 768, height: 1024 },
  { name: "desktop-1080p", width: 1920, height: 1080 },
  { name: "desktop-4k", width: 3840, height: 2160 },
] as const;

function parseRgb(str: string): [number, number, number] {
  const m = /rgba?\((\d+),\s*(\d+),\s*(\d+)/.exec(str);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0, 0, 0];
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const [rs, gs, bs] = [r, g, b].map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rs + 0.7152 * gs + 0.0722 * bs;
}

function contrastRatio(fgStr: string, bgStr: string): number {
  const l1 = relativeLuminance(parseRgb(fgStr));
  const l2 = relativeLuminance(parseRgb(bgStr));
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test.describe("Responsive Layout & Accessibility (ARIA)", () => {
  for (const vp of DEVICE_VIEWPORTS) {
    test(`renders key views cleanly without horizontal overflow or heading/label violations on ${vp.name} (${vp.width}x${vp.height})`, async ({
      page,
    }) => {
      const errors = attachErrorCollectors(page);
      await page.setViewportSize({ width: vp.width, height: vp.height });

      await loginAs(page, "admin", "admin123");
      await expect(page).toHaveURL(/\/calendar$/);

      const routes = [
        "/calendar",
        "/courts",
        "/users",
        "/user/matti",
        "/my-bookings",
        "/all-bookings",
        "/statistics",
        "/customization",
        "/audit-log",
        "/privacy",
      ];

      for (const route of routes) {
        await page.goto(route);
        await expect(page.getByRole("heading", { level: 1 })).toBeVisible();

        const audit = await page.evaluate(() => {
          const overflow = document.documentElement.scrollWidth - window.innerWidth;
          const visibleHeadings = Array.from(document.querySelectorAll("h1, h2, h3, h4, h5, h6"))
            .filter((el) => {
              const style = getComputedStyle(el);
              return (
                style.display !== "none" &&
                style.visibility !== "hidden" &&
                el.getClientRects().length > 0
              );
            })
            .map((el) => Number(el.tagName[1]));

          const h1Count = visibleHeadings.filter((lvl) => lvl === 1).length;
          let skippedLevel = false;
          for (let i = 1; i < visibleHeadings.length; i++) {
            if (visibleHeadings[i] > visibleHeadings[i - 1] + 1) {
              skippedLevel = true;
            }
          }

          const main = document.querySelector("main#main-content");
          const mainWidth = main ? Math.round(main.getBoundingClientRect().width) : 0;
          const hasSkipLink = Boolean(document.querySelector('a[href="#main-content"]'));

          return { overflow, h1Count, skippedLevel, mainWidth, hasSkipLink };
        });

        expect(audit.overflow, `${route} horizontal overflow on ${vp.name}`).toBeLessThanOrEqual(1);
        expect(audit.h1Count, `${route} must have exactly one h1 on ${vp.name}`).toBe(1);
        expect(audit.skippedLevel, `${route} must not skip heading levels`).toBe(false);
        expect(audit.hasSkipLink, `${route} must provide skip-to-content link`).toBe(true);
        if (vp.width >= 3840) {
          expect(audit.mainWidth, `${route} main width constrained on 4K`).toBeLessThanOrEqual(
            1650,
          );
        }
      }

      errors.expectClean();
    });
  }

  test("supports keyboard navigation, skip link, aria-current, and mobile drawer interaction", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    await page.setViewportSize({ width: 375, height: 812 });

    await loginAs(page, "matti", "password123");
    await expect(page).toHaveURL(/\/calendar$/);

    // Load /calendar as a fresh document so sequential Tab focus starts at the top of the page.
    await page.goto("/calendar");
    await expect(page.getByRole("heading", { level: 1, name: "Kalenteri" })).toBeVisible();

    // First Tab reaches the skip-to-main-content link; pressing Enter moves focus to <main>.
    await page.keyboard.press("Tab");
    const skipLink = page.getByRole("link", { name: "Siirry sisältöön" });
    await expect(skipLink).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.locator("main#main-content")).toBeFocused();

    // Open mobile navigation drawer via menu button and verify nav landmark & aria-current.
    const menuButton = page.getByRole("button", { name: "Valikko" });
    await expect(menuButton).toHaveAttribute("aria-expanded", "false");
    await menuButton.click();

    const activeNavLink = page.locator('#mobile-nav-drawer nav a[aria-current="page"]');
    await expect(activeNavLink).toBeVisible();
    await expect(activeNavLink).toContainText("Kalenteri");

    // Closing drawer with Escape restores collapsed state on the trigger button.
    await page.keyboard.press("Escape");
    await expect(activeNavLink).toBeHidden();
    await expect(menuButton).toHaveAttribute("aria-expanded", "false");

    errors.expectClean();
  });

  test("keeps calendar time column sticky while scrolling horizontally on smartphone", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    await page.setViewportSize({ width: 375, height: 812 });

    await loginAs(page, "matti", "password123");
    await expect(page).toHaveURL(/\/calendar$/);
    await expect(page.getByRole("heading", { level: 1, name: "Kalenteri" })).toBeVisible();

    // Portrait phones default to Slot Finder; switch to Grid view to verify sticky time axis.
    await page.getByRole("button", { name: "Ruudukko" }).click();
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toBeVisible();

    const gridContainer = page.locator('[data-calendar-grid-scroll="true"]');
    const timeHeader = page.getByRole("columnheader", { name: "Aika", exact: true });
    const beforeLeft = (await timeHeader.boundingBox())?.x ?? -1;

    await gridContainer.evaluate((el) => {
      el.scrollLeft = 400;
    });

    const afterLeft = (await timeHeader.boundingBox())?.x ?? -1;
    expect(Math.abs(afterLeft - beforeLeft)).toBeLessThanOrEqual(2);

    errors.expectClean();
  });

  test("renders compact single-row calendar layout on 844x390 landscape smartphones", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    await page.setViewportSize({ width: 844, height: 390 });

    await loginAs(page, "matti", "password123");
    await expect(page).toHaveURL(/\/calendar$/);
    await expect(page.getByRole("heading", { level: 1, name: "Kalenteri" })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toBeVisible();

    const audit = await page.evaluate(() => {
      const overflow = document.documentElement.scrollWidth - window.innerWidth;
      const grid = document.querySelector('[data-calendar-grid-scroll="true"]');
      const gridHeight = grid ? Math.round(grid.getBoundingClientRect().height) : 0;
      return { overflow, gridHeight };
    });
    expect(audit.overflow).toBeLessThanOrEqual(1);
    expect(audit.gridHeight).toBeGreaterThanOrEqual(180);

    errors.expectClean();
  });

  test("maintains WCAG AA text contrast for links and outlined buttons in dark mode", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    await page.emulateMedia({ colorScheme: "dark" });
    await page.setViewportSize({ width: 1280, height: 900 });

    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);

    await page.goto("/users");
    await expect(page.getByRole("link", { name: "matti" })).toBeVisible();

    const { bg, linkColors } = await page.evaluate(() => {
      const paper = document.querySelector("main .MuiCard-root");
      const bgColor = paper ? getComputedStyle(paper).backgroundColor : "rgb(27,31,36)";
      const colors = Array.from(document.querySelectorAll("main a")).map(
        (link) => getComputedStyle(link).color,
      );
      return { bg: bgColor, linkColors: colors };
    });

    expect(linkColors.length).toBeGreaterThan(0);
    for (const fg of linkColors) {
      expect(contrastRatio(fg, bg)).toBeGreaterThanOrEqual(4.5);
    }
    errors.expectClean();
  });

  test("fits calendar controls without clipping and preserves generous DataGrid height on 360x740 portrait phones", async ({
    page,
  }) => {
    const errors = attachErrorCollectors(page);
    await page.setViewportSize({ width: 360, height: 740 });

    await loginAs(page, "admin", "admin123");
    await expect(page).toHaveURL(/\/calendar$/);

    // Calendar: every control outside intentional scroll strips must fit inside the Card without clipping.
    const calendarAudit = await page.evaluate(() => {
      const card = document.querySelector("main .MuiCard-root");
      const cardRect = card ? card.getBoundingClientRect() : null;
      const clipped: string[] = [];
      if (card && cardRect) {
        for (const el of card.querySelectorAll("button, input, [role='combobox'], .MuiChip-root")) {
          if (
            el.closest(
              '.MuiTableContainer-root, [data-calendar-grid-scroll="true"], [data-horizontal-scroll="true"]',
            )
          ) {
            continue;
          }
          const style = getComputedStyle(el);
          if (style.display === "none" || style.visibility === "hidden") continue;
          const r = el.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          if (r.right > cardRect.right + 1 || r.left < cardRect.left - 1) {
            clipped.push(el.getAttribute("aria-label") || el.textContent?.trim() || el.tagName);
          }
        }
      }
      return {
        docOverflow: document.documentElement.scrollWidth - window.innerWidth,
        clipped,
      };
    });
    expect(calendarAudit.docOverflow).toBeLessThanOrEqual(1);
    expect(calendarAudit.clipped).toEqual([]);

    // Users: options panel starts collapsed on mobile while Create user & tall DataGrid stay visible.
    await page.goto("/users");
    await expect(page.getByRole("link", { name: "matti" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Luo käyttäjä" })).toBeVisible();
    const usersToggle = page.getByRole("button", { name: /^Valinnat/ });
    await expect(usersToggle).toHaveAttribute("aria-expanded", "false");
    const usersGridCollapsed = await page.locator(".MuiDataGrid-root").first().boundingBox();
    expect(usersGridCollapsed?.height ?? 0).toBeGreaterThanOrEqual(400);

    await usersToggle.click();
    await expect(usersToggle).toHaveAttribute("aria-expanded", "true");
    await expect(page.getByLabel("Näytä myös käytöstä poistetut käyttäjät")).toBeVisible();
    const usersGridExpanded = await page.locator(".MuiDataGrid-root").first().boundingBox();
    expect(usersGridExpanded?.height ?? 0).toBeGreaterThanOrEqual(400);

    // Audit log: filters start collapsed on mobile, keeping Export to CSV & tall DataGrid above the fold.
    await page.goto("/audit-log");
    await expect(page.getByRole("heading", { level: 1, name: "Tapahtumaloki" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Vie CSV-tiedostoon" })).toBeVisible();
    const auditToggle = page.getByRole("button", { name: /^Suodattimet/ });
    await expect(auditToggle).toHaveAttribute("aria-expanded", "false");
    const auditGridCollapsed = await page.locator(".MuiDataGrid-root").first().boundingBox();
    expect(auditGridCollapsed?.height ?? 0).toBeGreaterThanOrEqual(400);

    await auditToggle.click();
    await expect(auditToggle).toHaveAttribute("aria-expanded", "true");
    await expect(page.getByRole("textbox", { name: "Käyttäjätunnus" })).toBeVisible();
    const auditGridExpanded = await page.locator(".MuiDataGrid-root").first().boundingBox();
    expect(auditGridExpanded?.height ?? 0).toBeGreaterThanOrEqual(400);

    errors.expectClean();
  });
});
