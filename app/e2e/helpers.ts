import { expect, type Page } from "@playwright/test";

export async function loginAs(page: Page, username: string, password: string): Promise<void> {
  await page.goto("/login");
  await page.getByLabel("Käyttäjätunnus").fill(username);
  await page.getByLabel("Salasana").fill(password);
  await page.getByRole("button", { name: "Kirjaudu sisään" }).click();
}

export function attachErrorCollectors(page: Page) {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  return {
    expectClean(options?: { allowUnauthorized?: boolean; allowBadRequest?: boolean }) {
      const filteredConsole = consoleErrors.filter((msg) => {
        if (options?.allowUnauthorized && msg.includes("401 (Unauthorized)")) {
          return false;
        }
        if (options?.allowBadRequest && msg.includes("400 (Bad Request)")) {
          return false;
        }
        return true;
      });
      expect(filteredConsole).toEqual([]);
      expect(pageErrors).toEqual([]);
    },
  };
}
