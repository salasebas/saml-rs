import { expect, test, type Page } from "@playwright/test";

const offset = Number(process.env.SAML_CONTRACT_OFFSET ?? 0);
const peer = `http://127.0.0.1:${14981 + offset}`;
const consumer = `https://127.0.0.1:${13100 + offset}`;
const idp = `https://127.0.0.1:${13101 + offset}`;

async function access(page: Page, signedIn: boolean) {
  const account = await page.request.get("/account");
  expect(account.status()).toBe(signedIn ? 200 : 401);
  if (signedIn) expect(await account.text()).toContain("alice@example.com");
  const sessions = await page.request.get("/sessions");
  expect(sessions.status()).toBe(200);
  expect(await sessions.text()).toBe(signedIn ? "1" : "0");
}

async function start(page: Page) {
  await access(page, false);
  const response = await page.goto("/saml/login?return_to=%2Faccount%3Ftab%3Dprofile");
  expect(response?.request().method()).toBe("GET");
  const url = new URL(page.url());
  expect(url.origin + url.pathname).toBe(peer + "/sso");
  expect(url.searchParams.get("SAMLRequest")).toBeTruthy();
  expect(url.searchParams.get("Signature")).toBeTruthy();
}

async function submit(page: Page, name: string, status: number) {
  const callback = page.waitForResponse("/saml/acs");
  await page.getByRole("button", { name }).click();
  const response = await callback;
  expect(response.request().method()).toBe("POST");
  expect(response.status()).toBe(status);
  return response.request();
}

test("metadata advertises POST ACS and Redirect logout", async ({ page, baseURL }) => {
  const response = await page.request.get("/saml/metadata");
  expect(response.status()).toBe(200);
  expect(response.headers()["content-type"]).toContain("application/samlmetadata+xml");
  const endpoints = await page.evaluate(
    (xml) => {
      const doc = new DOMParser().parseFromString(xml, "application/xml");
      return Array.from(
        doc.querySelectorAll("AssertionConsumerService, SingleLogoutService"),
        (node) => [node.localName, node.getAttribute("Binding"), node.getAttribute("Location")],
      );
    },
    await response.text(),
  );
  expect(endpoints).toEqual(
    expect.arrayContaining([
      [
        "AssertionConsumerService",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        baseURL + "/saml/acs",
      ],
      [
        "SingleLogoutService",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
        baseURL + "/saml/slo",
      ],
    ]),
  );
});

test("an external return path cannot start login", async ({ request }) => {
  const response = await request.get("/saml/login?return_to=//other.invalid", { maxRedirects: 0 });
  expect(response.status()).toBe(400);
});

for (const [choice, status] of [
  ["Decline", 403],
  ["Unlinked", 401],
] as const) {
  test(`${choice} creates no session`, async ({ page }) => {
    await start(page);
    await submit(page, choice, status);
    await access(page, false);
    if (choice === "Unlinked") {
      const retry = page.waitForResponse("/saml/acs");
      await page.goto("/saml/login?return_to=/account");
      expect((await retry).status()).toBe(401);
      await access(page, false);
    }
  });
}

test("missing browser correlation rejects a fresh response", async ({ page, baseURL }) => {
  await start(page);
  if (!baseURL) throw new Error("Missing SP origin");
  const domain = new URL(baseURL).hostname;
  expect(await page.context().cookies(baseURL + "/saml/acs")).not.toHaveLength(0);
  await page.context().clearCookies({ domain });
  await submit(page, "Sign in as Alice", 403);
  await access(page, false);
});

test("local logout invalidates the old cookie and replay cannot restore access", async ({
  page,
  request,
}) => {
  await start(page);
  const callback = await submit(page, "Sign in as Alice", 303);
  await expect(page).toHaveURL("/account?tab=profile");
  await access(page, true);
  const cookie = (await page.context().cookies()).find((c) => c.name === "account");
  if (!cookie) throw new Error("Missing account cookie");
  const headers = { cookie: `account=${cookie.value}` };
  expect((await request.get("/account", { headers })).status()).toBe(200);
  const local = page.waitForResponse("/local");
  await page.evaluate(async () => {
    await fetch("/local", { method: "POST", redirect: "manual" });
  });
  expect((await local).status()).toBe(303);
  expect(await (await page.request.get(peer + "/session")).text()).toBe("alice@example.com");
  expect((await request.get("/account", { headers })).status()).toBe(401);
  await access(page, false);
  const original = await callback.headerValue("cookie");
  const data = callback.postData();
  if (!original || !data) throw new Error("Missing original browser POST");
  const replay = await request.post("/saml/acs", {
    headers: { cookie: original, "content-type": "application/x-www-form-urlencoded" },
    data,
    maxRedirects: 0,
  });
  expect(replay.status()).toBe(400);
  await access(page, false);
});

test("federated logout ends both sessions", async ({ page }) => {
  await start(page);
  await submit(page, "Sign in as Alice", 303);
  await access(page, true);
  const session = () => page.request.get(peer + "/session");
  expect(await (await session()).text()).toBe("alice@example.com");
  const logout = page.waitForRequest(peer + "/slo?*");
  await page.getByRole("button", { name: "Sign out" }).click();
  expect((await logout).method()).toBe("GET");
  await expect(page).toHaveURL(/\/saml\/slo\?/);
  await expect(page.locator("body")).toHaveText("Signed out");
  expect(await (await session()).text()).toBe("Signed out");
  await access(page, false);
});

for (const decision of ["allow", "deny"]) {
  test(`IdP ${decision} with a signed Redirect request`, async ({ page }) => {
    await page.context().addCookies([{ name: "decision", value: decision, url: idp }]);
    const login = page.waitForRequest(idp + "/sso?*");
    const callback = page.waitForResponse(consumer + "/acs");
    await page.goto(consumer + "/login");
    expect((await login).method()).toBe("GET");
    expect(new URL((await login).url()).searchParams.get("Signature")).toBeTruthy();
    const response = await callback;
    expect(response.request().method()).toBe("POST");
    if (decision === "allow") {
      expect(response.status()).toBe(303);
      await expect(page).toHaveURL(consumer + "/me");
      await expect(page.locator("body")).toHaveText(
        "NameID: alice@example.com\nMail: alice@example.com",
      );
    } else {
      expect(response.status()).toBe(403);
      await expect(page.locator("body")).toHaveText("RequestDenied");
      expect((await page.goto(consumer + "/me"))?.status()).toBe(401);
    }
  });
}
