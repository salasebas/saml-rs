import { Agent, request, type IncomingMessage } from "node:http";
import { expect, test } from "@playwright/test";

function send(agent: Agent, url: URL, post?: { cookie: string; data: string }) {
  return new Promise<IncomingMessage>((resolve, reject) => {
    const req = request(
      url,
      {
        agent,
        family: 4,
        method: post ? "POST" : "GET",
        headers: post && {
          cookie: post.cookie,
          "content-type": "application/x-www-form-urlencoded",
        },
      },
      (response) => {
        response.on("end", () => resolve(response));
        response.resume();
      },
    );
    req.on("error", reject);
    req.end(post?.data);
  });
}

test("only one other Actix worker can finish the same login", async ({ page, baseURL }) => {
  const started = page.waitForResponse("/saml/login");
  await page.goto("/saml/login");
  const first = (await started).headers()["x-worker"];
  expect(first).toBeTruthy();
  await page.route("/saml/acs", (route) => route.fulfill({ status: 200 }));
  const callback = page.waitForRequest("/saml/acs");
  await page.getByRole("button", { name: "Sign in as Alice" }).click();
  const original = await callback;
  const cookie = await original.headerValue("cookie");
  const data = original.postData();
  if (!cookie || !data) throw new Error("Missing signed POST or browser cookie");

  const agents = Array.from({ length: 3 }, () => new Agent({ keepAlive: true, maxSockets: 1 }));
  try {
    const sessions = new URL("/sessions", baseURL);
    const workers = new Map<string, Agent>();
    for (const agent of agents) {
      const worker = (await send(agent, sessions)).headers["x-worker"];
      if (typeof worker !== "string") throw new Error("Missing worker ID");
      if (worker !== first) workers.set(worker, agent);
    }
    expect(workers.size).toBe(2);
    const results = await Promise.all(
      Array.from(workers.values(), (agent) =>
        send(agent, new URL(original.url()), { cookie, data }),
      ),
    );
    expect(results.map((result) => result.headers["x-worker"])).toEqual([...workers.keys()]);
    expect(results.map((result) => result.statusCode).sort()).toEqual([303, 400]);
    const winner = results.find((result) => result.statusCode === 303);
    expect(winner?.headers["x-account"]).toBe("linked");
    const cookies = winner?.headers["set-cookie"] ?? [];
    expect(cookies).toContainEqual(expect.stringMatching(/^__Host-saml-.*Max-Age=0/));
    const account = cookies.find((value) => value.startsWith("account="));
    if (!account) throw new Error("Missing host session");
    expect(await (await page.request.get("/sessions")).text()).toBe("1");
    const headers = { cookie: account.split(";")[0] };
    expect((await page.request.get("/account", { headers })).status()).toBe(200);
    await page.request.post("/local", { headers, maxRedirects: 0 });
    expect(await (await page.request.get("/sessions")).text()).toBe("0");
  } finally {
    for (const agent of agents) agent.destroy();
  }
});
