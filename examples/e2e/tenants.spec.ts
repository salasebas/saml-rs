import { writeFile } from "node:fs/promises";
import { expect, test, type APIRequestContext, type Page } from "@playwright/test";

const alpha = "http://127.0.0.1:3000";
const beta = "http://[::1]:3000";
const realms = "http://localhost:8080/realms/";

async function setBeta(request: APIRequestContext, command: "enable" | "disable") {
  const control = process.env.BETA_CONTROL;
  if (!control) throw new Error("Missing Beta control pipe");
  await writeFile(control, command + "\n", { flag: "w" });
  await expect.poll(async () => (await request.get(beta + "/saml/metadata")).status())
    .toBe(command === "enable" ? 200 : 404);
}

async function start(page: Page, origin: string, name: string) {
  await page.goto(origin + "/login?issuer=https://unknown.invalid");
  await expect(page).toHaveURL(url => url.href.startsWith(realms + name + "/"));
  await page.getByLabel("Username or email").fill("alice");
  await page.getByLabel("Password", { exact: true }).fill("alice-password");
}

async function finish(page: Page, origin: string, name: string) {
  const callback = page.waitForRequest(origin + "/saml/acs");
  await page.getByRole("button", { name: "Sign In", exact: true }).click();
  await expect(page.getByText(`Account: ${name} / ${realms}${name} / alice@example.com`)).toBeVisible();
  return callback;
}

test("two realms keep Alice's attempts, accounts and logout separate", async ({ page, context, request }) => {
  const other = await context.newPage();
  await start(page, alpha, "alpha");
  await setBeta(request, "disable");
  await setBeta(request, "enable");
  await start(other, beta, "beta");

  const pending = await context.request.get(beta + "/login", { maxRedirects: 0 });
  const relay = new URL(pending.headers().location).searchParams.get("RelayState");
  if (!relay) throw new Error("Missing beta RelayState");
  let rejectedCrossing = false;
  await page.route(alpha + "/saml/acs", async route => {
    const fields = new URLSearchParams(route.request().postData() ?? "");
    fields.set("RelayState", relay);
    const crossed = await context.request.post(beta + "/saml/acs", {
      form: Object.fromEntries(fields),
      maxRedirects: 0,
    });
    expect(crossed.status()).toBe(200);
    expect(await crossed.text()).toBe("SAML request failed");
    expect((await context.cookies(beta)).some(c => c.name === "__Host-sp_session")).toBe(false);
    rejectedCrossing = true;
    await route.continue();
  });
  const login = await finish(page, alpha, "alpha");
  expect(rejectedCrossing).toBe(true);
  const cookie = (await login.allHeaders()).cookie;
  const replay = await request.post(alpha + "/saml/acs", {
    headers: { cookie },
    form: Object.fromEntries(new URLSearchParams(login.postData() ?? "")),
    maxRedirects: 0,
  });
  expect(replay.status()).toBe(400);

  await finish(other, beta, "beta");
  const session = (await context.cookies(alpha)).find(c => c.name === "__Host-sp_session");
  if (!session) throw new Error("Missing alpha session");
  const copied = await request.get(beta, {
    headers: { cookie: `__Host-sp_session=${session.value}` },
    maxRedirects: 0,
  });
  expect(copied.headers().location).toBe("/login");

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("Signed out.")).toBeVisible();
  await other.reload();
  await expect(other.getByText("Signed in as alice@example.com.")).toBeVisible();
  await other.getByRole("button", { name: "Sign out" }).click();
  await expect(other.getByText("Signed out.")).toBeVisible();
});

test("a different Host cannot select a realm on Alpha's listener", async ({ request }) => {
  const response = await request.get(alpha + "/login", {
    headers: { Host: new URL(beta).host },
    maxRedirects: 0,
  });
  expect(response.status()).toBe(421);
});

test("disabling Beta retires sessions and pending logins while Alpha stays live", async ({
  page, context, browser, request,
}) => {
  await start(page, alpha, "alpha");
  await finish(page, alpha, "alpha");
  await setBeta(request, "enable");
  const other = await context.newPage();
  await start(other, beta, "beta");
  await finish(other, beta, "beta");

  const pending = await browser.newPage();
  await start(pending, beta, "beta");
  await setBeta(request, "disable");
  const callback = pending.waitForResponse(beta + "/saml/acs");
  await pending.getByRole("button", { name: "Sign In", exact: true }).click();
  const refused = await callback;
  expect(refused.status()).toBe(404);
  expect((await context.request.post(beta + "/logout")).status()).toBe(404);
  await page.reload();
  await expect(page.getByText("Signed in as alice@example.com.")).toBeVisible();

  await setBeta(request, "enable");
  const account = await context.request.get(beta, { maxRedirects: 0 });
  expect(account.headers().location).toBe("/login");
  const retry = await pending.request.post(beta + "/saml/acs", {
    form: Object.fromEntries(new URLSearchParams(refused.request().postData() ?? "")),
    maxRedirects: 0,
  });
  expect(retry.status()).toBe(400);
  await pending.close();
});
