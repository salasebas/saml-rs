import { expect, test, type Page, type Request } from "@playwright/test";

const profile = "https://localhost:8447/idp/profile/SAML2/";
const alice = "Signed in as YOMDXWUCEQQXIYD2CZKJAQPTWOLANORF.";

async function readMessage(page: Page, request: Request, field: "SAMLRequest" | "SAMLResponse") {
  const encoded = new URLSearchParams(request.postData() ?? "").get(field);
  if (!encoded) throw new Error(`Missing ${field}`);
  const xml = Buffer.from(encoded, "base64").toString();
  return page.evaluate((xml) => {
    const root = new DOMParser().parseFromString(xml, "application/xml").documentElement;
    const assertion = "urn:oasis:names:tc:SAML:2.0:assertion";
    const subject = root.getElementsByTagNameNS(assertion, "Subject")[0];
    const nameId = subject?.getElementsByTagNameNS(assertion, "NameID")[0];
    return {
      message: root.localName,
      signed: Array.from(root.children).some(
        (child) => child.namespaceURI === "http://www.w3.org/2000/09/xmldsig#" &&
          child.localName === "Signature",
      ),
      format: nameId?.getAttribute("Format"),
    };
  }, xml);
}

for (const [path, binding, method] of [
  ["/", "Redirect", "GET"],
  ["/login/post", "POST", "POST"],
] as const) {
  test(`Shibboleth HTTP-${binding} login and SP-initiated logout`, async ({ page }) => {
    const outbound = page.waitForRequest(
      (req) => req.url().split("?")[0] === profile + binding + "/SSO",
    );
    await page.goto(path);
    const request = await outbound;
    const password = page.getByLabel("Password", { exact: true });
    await expect(password).toBeVisible();
    expect(request.method()).toBe(method);
    if (method === "GET") {
      const query = new URL(request.url()).searchParams;
      expect(query.get("SAMLRequest")).toBeTruthy();
      expect(query.get("Signature")).toBeTruthy();
    } else {
      expect(await readMessage(page, request, "SAMLRequest")).toMatchObject({
        message: "AuthnRequest",
        signed: true,
      });
    }

    await page.getByLabel("Username", { exact: true }).fill("alice");
    await password.fill("alice-password");
    const response = page.waitForRequest("**/saml/acs");
    await page.getByRole("button", { name: "Login" }).click();
    await expect(page).toHaveURL("/");
    expect(await readMessage(page, await response, "SAMLResponse")).toEqual({
      message: "Response",
      signed: true,
      format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    });
    await expect(page.getByText(alice, { exact: true })).toBeVisible();
    await expect(page.getByText("Mail: alice@example.org", { exact: true })).toBeVisible();

    await page.goto("/login");
    await expect(page).toHaveURL("/");
    await expect(page.getByText(alice, { exact: true })).toBeVisible();

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByText("The logout operation is complete")).toBeVisible();
    await expect(page.frameLocator("iframe").getByText("Signed out.")).toBeAttached();
    await page.goto("/");
    await expect(page).toHaveURL((url) => url.href.startsWith(profile + "Redirect/SSO"));
    await expect(password).toBeVisible();
  });
}
