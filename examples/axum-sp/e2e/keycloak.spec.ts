import { expect, test } from "@playwright/test";

const realm = "http://127.0.0.1:8080/realms/saml-rs/";

for (const [path, method] of [
  ["/", "GET"],
  ["/login/post", "POST"],
] as const) {
  test(`Keycloak login via ${method} and SP-initiated logout`, async ({ page }) => {
    const request = page.waitForRequest(
      (req) => req.url().split("?")[0] === realm + "protocol/saml",
    );
    await page.goto(path);
    expect((await request).method()).toBe(method);

    const password = page.getByLabel("Password", { exact: true });
    await expect(page).toHaveURL((url) => url.href.startsWith(realm));
    await page.getByLabel("Username or email").fill("alice");
    await password.fill("alice-password");
    await page.getByRole("button", { name: "Sign In", exact: true }).click();
    await expect(page).toHaveURL("/");
    await expect(page.getByText("Signed in as alice@example.com.")).toBeVisible();

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(
      (url) => url.origin === "http://localhost:3000" && url.pathname === "/saml/slo",
    );
    await expect(page.getByText("Signed out.")).toBeVisible();

    await page.getByRole("link", { name: "Sign in again" }).click();
    await expect(page).toHaveURL((url) => url.href.startsWith(realm));
    await expect(password).toBeVisible();
  });
}
