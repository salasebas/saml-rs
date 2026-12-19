import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { createInterface } from "node:readline";
import { text } from "node:stream/consumers";
import { once } from "node:events";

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

for (const example of ["request_artifact", "adapter_request_artifact"]) {
  const adapter = example === "adapter_request_artifact";
  for (const method of ["GET", "POST"]) {
    test(`Shibboleth resolves a ${method} request artifact from ${example}`, async ({ page }) => {
      const dir = process.env.SOAP_TLS_DIR;
      if (!dir) throw new Error("Missing SOAP TLS credentials");
      const sp = spawn("cargo", ["run", "--locked", "-p", "axum-sp", "--features", "adapter", "--example", example, "--", method],
        { stdio: ["pipe", "pipe", "inherit"] });
      const lines = createInterface({ input: sp.stdout })[Symbol.asyncIterator]();
      async function readMessageFromSp() {
        const status = adapter ? Number((await lines.next()).value) : 200;
        const headers: Record<string, string> = {};
        while (true) {
          const line = await lines.next();
          if (line.done) throw new Error("Rust SP exited early");
          const separator = line.value.indexOf(": ");
          if (separator < 0) {
            return { status, headers, body: Buffer.from(line.value, "base64").toString() };
          }
          headers[line.value.slice(0, separator)] = line.value.slice(separator + 2);
        }
      }
      const server = createServer({
        key: readFileSync(`${dir}/server.key`),
        cert: readFileSync(`${dir}/server.crt`),
        ca: readFileSync(`${dir}/client.crt`),
        requestCert: true,
        rejectUnauthorized: true,
      });
      const callbacks: string[] = [];
      server.on("tlsClientError", (error) => console.error(error));
      server.on("request", async (req, res) => {
        callbacks.push(req.url ?? "");
        if (req.method !== "POST" || req.url !== "/ars/7" || callbacks.length !== 1) {
          res.writeHead(400).end();
          return;
        }
        if (adapter) sp.stdin.write(req.headers["content-type"] + "\n");
        sp.stdin.write(Buffer.from(await text(req)).toString("base64") + "\n");
        const reply = await readMessageFromSp();
        res.writeHead(reply.status, reply.headers).end(reply.body);
      });
      try {
        server.listen(9447);
        await once(server, "listening");
        const action = await readMessageFromSp();
        await page.route("**/saml/login", (route) => {
          if (adapter) return route.fulfill(action);
          return route.fulfill(method === "GET"
            ? { status: 302, headers: { ...action.headers, Location: action.body } }
            : { contentType: "text/html", ...action });
        });
        const outbound = page.waitForRequest((req) =>
          req.url().split("?")[0] === profile + "Artifact/SSO",
        );
        await page.goto("/saml/login");
        const request = await outbound;
        expect(request.method()).toBe(method);
        const fields = new URLSearchParams(request.postData() ?? new URL(request.url()).search);
        expect(fields.get("SAMLart")).toBeTruthy();
        const relay = fields.get("RelayState");
        if (adapter) expect(relay).toBeTruthy();
        else expect(relay).toBe("login+a&b");
        await page.route("**/saml/acs", async (route) => {
          const acs = route.request();
          expect(acs.method()).toBe("POST");
          const post = acs.postData();
          if (!post) throw new Error("Missing ACS form");
          expect(new URLSearchParams(post).get("RelayState")).toBe(relay);
          if (!adapter) {
            sp.stdin.end(post + "\n");
            const result = await lines.next();
            return route.fulfill({ contentType: "text/plain", body: result.value ?? "Login failed" });
          }
          const cookie = await acs.headerValue("cookie");
          if (!cookie) throw new Error("Missing correlation cookie");
          sp.stdin.end(cookie + "\n" + post + "\n");
          await route.fulfill(await readMessageFromSp());
        });
        await page.getByLabel("Username", { exact: true }).fill("alice");
        await page.getByLabel("Password", { exact: true }).fill("alice-password");
        await page.getByRole("button", { name: "Login" }).click();
        await expect(page.locator("body")).toHaveText("YOMDXWUCEQQXIYD2CZKJAQPTWOLANORF");
        expect(callbacks).toEqual(["/ars/7"]);
      } finally {
        server.close();
        sp.kill();
      }
    });
  }
}
