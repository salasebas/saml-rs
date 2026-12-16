import { expect, test } from "@playwright/test";

const sso = "http://127.0.0.1:14981/sso";

for (const [path, method] of [
  ["/", "GET"],
  ["/login/post", "POST"],
] as const) {
  test(`PySAML2 login via ${method} and SP-initiated logout`, async ({ page }) => {
    const login = page.waitForRequest((req) => req.url().split("?")[0] === sso);
    await page.goto(path);
    const signIn = page.getByRole("button", { name: "Sign in as Alice" });
    await expect(signIn).toBeVisible();
    const request = await login;
    expect(request.method()).toBe(method);
    if (method === "GET") {
      expect(new URL(request.url()).searchParams.get("Signature")).toBeTruthy();
    } else {
      const xml = new URLSearchParams(request.postData() ?? "").get("SAMLRequest");
      const signed = await page.evaluate((data) => {
        const root = new DOMParser().parseFromString(atob(data), "application/xml").documentElement;
        return (
          root.localName === "AuthnRequest" &&
          Array.from(root.children).some(
            (child) =>
              child.namespaceURI === "http://www.w3.org/2000/09/xmldsig#" &&
              child.localName === "Signature",
          )
        );
      }, xml ?? "");
      expect(signed).toBe(true);
    }

    const acs = page.waitForRequest("**/saml/acs");
    await signIn.click();
    await expect(page).toHaveURL("/");
    const encoded = new URLSearchParams((await acs).postData() ?? "").get("SAMLResponse");
    const wire = await page.evaluate((data) => {
      const doc = new DOMParser().parseFromString(atob(data), "application/xml");
      const mail = doc.querySelector('Attribute[FriendlyName="mail"]');
      return {
        signatures: doc.getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "Signature")
          .length,
        name: mail?.getAttribute("Name"),
        format: mail?.getAttribute("NameFormat"),
      };
    }, encoded ?? "");
    expect(wire).toEqual({
      signatures: 2,
      name: "urn:oid:0.9.2342.19200300.100.1.3",
      format: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
    });
    await expect(page.getByText("Signed in as alice@example.com.")).toBeVisible();
    await expect(page.getByText("Mail: alice.work@example.com")).toBeVisible();

    const session = "http://127.0.0.1:14981/session";
    const before = await page.request.get(session);
    expect(await before.text()).toBe("alice@example.com");
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL((url) => url.pathname === "/saml/slo");
    await expect(page.getByText("Signed out.")).toBeVisible();
    const after = await page.request.get(session);
    expect(await after.text()).toBe("Signed out");
    await page.goto("/");
    await expect(signIn).toBeVisible();
  });
}
