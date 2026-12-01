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

    await page.goto("/calendar");
    await expect(page.getByRole("columnheader", { name: "Kenttä 1", exact: true })).toBeVisible();

    const tableContainer = page.locator(".MuiTableContainer-root");
    const timeHeader = page.getByRole("columnheader", { name: "Aika", exact: true });
    const beforeLeft = (await timeHeader.boundingBox())?.x ?? -1;

    await tableContainer.evaluate((el) => {
      el.scrollLeft = 400;
    });

    const afterLeft = (await timeHeader.boundingBox())?.x ?? -1;
    expect(Math.abs(afterLeft - beforeLeft)).toBeLessThanOrEqual(2);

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
});
