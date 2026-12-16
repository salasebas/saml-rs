import { expect, test, type Page, type Request } from "@playwright/test";

const idp = "http://127.0.0.1:8499/module.php/saml/idp/";

async function expectSignedPost(page: Page, request: Request, field: "SAMLRequest" | "SAMLResponse") {
  expect(request.method()).toBe("POST");
  const encoded = new URLSearchParams(request.postData() ?? "").get(field);
  if (!encoded) throw new Error(`Missing ${field}`);
  const rootName = await page.evaluate((xml) => {
    const root = new DOMParser().parseFromString(xml, "application/xml").documentElement;
    const ds = "http://www.w3.org/2000/09/xmldsig#";
    const signature = Array.from(root.children).find(
      (child) => child.namespaceURI === ds && child.localName === "Signature",
    );
    const id = root.getAttribute("ID");
    const reference = signature?.getElementsByTagNameNS(ds, "Reference")[0];
    if (!id || reference?.getAttribute("URI") !== "#" + id) {
      throw new Error(`Missing signature for ${root.localName}`);
    }
    return root.localName;
  }, Buffer.from(encoded, "base64").toString());
  expect(rootName).toBe(field === "SAMLRequest" ? "AuthnRequest" : "Response");
}

for (const [path, method] of [
  ["/", "GET"],
  ["/login/post", "POST"],
] as const) {
  test(`SimpleSAMLphp login via ${method} and SP-initiated logout`, async ({ page }) => {
    const login = page.waitForRequest(
      (req) => req.url().split("?")[0] === idp + "singleSignOnService",
    );
    await page.goto(path);
    const request = await login;
    const password = page.getByLabel("Password", { exact: true });
    await expect(password).toBeVisible();
    expect(request.method()).toBe(method);
    if (method === "GET") {
      const query = new URL(request.url()).searchParams;
      expect(query.get("SAMLRequest")).toBeTruthy();
      expect(query.get("Signature")).toBeTruthy();
    } else {
      await expectSignedPost(page, request, "SAMLRequest");
    }

    await page.getByLabel("Username", { exact: true }).fill("alice");
    await password.fill("alice-password");
    const acs = page.waitForRequest("**/saml/acs");
    await page.getByRole("button", { name: "Login" }).click();
    const response = await acs;
    await expect(page).toHaveURL("/");
    await expectSignedPost(page, response, "SAMLResponse");
    await expect(page.getByText("Signed in as alice@example.com.")).toBeVisible();
    await expect(page.getByText("Mail: alice.work@example.com")).toBeVisible();

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(
      (url) => url.origin === "http://localhost:3499" && url.pathname === "/saml/slo",
    );
    await expect(page.getByText("Signed out.")).toBeVisible();
    await page.goto("/");
    await expect(page).toHaveURL(/^http:\/\/127\.0\.0\.1:8499\/module\.php\/core\/loginuserpass\?/);
    await expect(password).toBeVisible();
  });
}
