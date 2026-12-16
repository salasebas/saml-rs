import { expect, test, type Page } from "@playwright/test";

async function decide(page: Page, choice: string) {
  await page.goto("/login");
  const response = page.waitForResponse("/acs");
  await page.getByRole("button", { name: choice, exact: true }).click();
  await expect(page).toHaveURL("/acs");
  return response;
}

test("Ruby accepts Alice's NameID and mail attribute", async ({ page }) => {
  const response = await decide(page, "Use alice@example.com");
  expect(response.status()).toBe(200);
  await expect(page.locator("body")).toHaveText(
    "Signed in as alice@example.com\nMail: alice@example.com",
  );
});

test("Ruby reports a declined login", async ({ page }) => {
  const response = await decide(page, "Decline");
  expect(response.status()).toBe(403);
  await expect(page.locator("body")).toHaveText(/^No login\..*Responder => RequestDenied/);
});
