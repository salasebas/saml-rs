import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.goto("/login");
  expect(new URL(page.url()).searchParams.get("Signature")).toBeTruthy();
});

test("PySAML2 reads Alice's NameID and mail", async ({ page }) => {
  await page.getByRole("button", { name: "Use alice@example.com" }).click();
  await expect(page).toHaveURL("/me");
  await expect(page.locator("body")).toHaveText(
    "NameID: alice@example.com\nMail: alice@example.com",
  );
});

test("PySAML2 reports denial and leaves the browser signed out", async ({ page }) => {
  const response = page.waitForResponse("/acs");
  await page.getByRole("button", { name: "Decline" }).click();
  expect((await response).status()).toBe(403);
  await expect(page.locator("body")).toHaveText("RequestDenied");
  expect((await page.goto("/me"))?.status()).toBe(401);
  await expect(page.locator("body")).toHaveText("No login");
});
