import { expect, test } from "@playwright/test";

test("Django restores Carol's user and mail from the session", async ({ page }) => {
  await page.goto("/login");
  await page.getByRole("button", { name: "Use carol@example.com" }).click();
  await expect(page).toHaveURL("/me");
  const response = await page.request.get("/me");
  expect(await response.json()).toEqual({
    authenticated: true,
    username: "carol@example.com",
    email: "carol.work@example.com",
  });
});

test("Django keeps a visitor anonymous after declining", async ({ page }) => {
  await page.goto("/login");
  const response = page.waitForResponse("/acs");
  await page.getByRole("button", { name: "Decline" }).click();
  expect((await response).status()).toBe(403);
  await expect(page.locator("body")).toHaveText(/Responder.*RequestDenied$/);
  const session = await page.request.get("/me");
  expect(await session.json()).toEqual({ authenticated: false });
});
