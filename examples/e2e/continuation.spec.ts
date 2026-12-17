import { expect, test, type Request } from "@playwright/test";

async function cookieNames(request: Request) {
	const header = await request.headerValue("cookie");
	return header?.split("; ").map(pair => pair.split("=")[0]) ?? [];
}

test("the redirected GET recovers the original session and uses its approval once", async ({ page }) => {
	const origin = process.env.SAML_RS_BILLING_ORIGIN;
	if (!origin) throw new Error("Run the Rust cross-site continuation test");

	await page.goto(`${origin}/account`);
	await expect(page.getByText("Ready", { exact: true })).toBeVisible();
	const [post, next] = await Promise.all([
		page.waitForRequest(`${origin}/saml/acs`),
		page.waitForRequest(`${origin}/billing/continue`),
		page.goto(`${origin}/confirm`),
	]);
	expect(post.method()).toBe("POST");
	expect(await post.headerValue("sec-fetch-site")).toBe("cross-site");
	expect(await cookieNames(post)).toEqual([expect.stringMatching(/^__Host-saml_/)]);
	expect(next.method()).toBe("GET");
	expect(await cookieNames(next)).toEqual(["local"]);
	await expect(page.getByText("Approved", { exact: true })).toBeVisible();
	const retry = await page.reload();
	expect(retry?.status()).toBe(403);
});
