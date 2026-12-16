import { execFile } from "node:child_process";
import { isDeepStrictEqual, promisify } from "node:util";
import { expect, test, type Browser } from "@playwright/test";

const expected = {
  authenticated: true,
  account: 1,
  accounts: 1,
  username: "b527e1347f2a4c349f17d9b189a541b8",
  format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  idp: "http://127.0.0.1:35101/metadata",
  sp: "http://127.0.0.1:35100/metadata",
  email: "alice@example.com",
  groups: ["reports", "staff"],
  reports: 200,
};

type Snapshot = Record<string, unknown>;

async function signIn(browser: Browser, choice: string): Promise<Snapshot> {
  const page = await browser.newPage();
  try {
    if (choice === "PySAML2") {
      await page.route("http://127.0.0.1:35101/sso?*", async (route) => {
        const { stdout } = await promisify(execFile)(".venv-migration/bin/python", [
          "../axum-idp/migration/issue.py",
          route.request().url(),
        ]);
        await route.fulfill({ contentType: "text/html", body: stdout });
      });
    }
    const login = await page.request.get("/login", { maxRedirects: 0 });
    expect(login.status()).toBe(302);
    await page.goto(login.headers().location);
    if (choice !== "PySAML2") {
      await page.getByRole("button", { name: choice }).click();
    }
    await expect(page).toHaveURL("/me");
    const profile = await page.request.get("/me");
    const reports = await page.request.get("/reports", { maxRedirects: 0 });
    const { created, ...account } = await profile.json();
    expect.soft(created, `Account creation for ${choice}`).toBe(
      choice === "PySAML2" || choice === "Change Alice's identifier",
    );
    return { ...account, reports: reports.status() };
  } finally {
    await page.close();
  }
}

function differences(before: Snapshot, after: Snapshot) {
  const changes: Record<string, unknown> = {};
  for (const field of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (!isDeepStrictEqual(before[field], after[field])) {
      changes[field] = { before: before[field], after: after[field] };
    }
  }
  return changes;
}

test("Django preserves Alice's account and report access across IdPs", async ({ browser }) => {
  const before = await signIn(browser, "PySAML2");
  expect(before).toEqual(expected);

  const after = await signIn(browser, "Keep Alice");
  expect(differences(before, after)).toEqual({});

  const restricted = await signIn(browser, "Remove Alice's reports group");
  const lostAccess = differences(before, restricted);
  console.log("Removed group", JSON.stringify(lostAccess));
  expect(lostAccess).toEqual({
    groups: { before: ["reports", "staff"], after: ["staff"] },
    reports: { before: 200, after: 403 },
  });

  const duplicate = await signIn(browser, "Change Alice's identifier");
  const brokenLink = differences(before, duplicate);
  console.log("Changed identifier", JSON.stringify(brokenLink));
  expect(brokenLink).toEqual({
    username: { before: expected.username, after: "cf50e449adb247ff88ca153c54d58871" },
    account: { before: 1, after: 2 },
    accounts: { before: 1, after: 2 },
  });
});
