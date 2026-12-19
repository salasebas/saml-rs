import { defineConfig } from "@playwright/test";

const host =
  process.env.SAML_CONTRACT_HOST ?? "cargo run --locked -p saml-rs-axum --example contract --";
const rawOffset = process.env.SAML_CONTRACT_OFFSET ?? "0";
const offset = Number(rawOffset);
if (!/^\d+$/.test(rawOffset) || offset + 14981 > 65535) {
  throw new Error("SAML_CONTRACT_OFFSET must be an integer from 0 to 50554");
}

export default defineConfig({
  testMatch: "adapters.spec.ts",
  workers: 1,
  outputDir: `test-results/adapters-${offset}`,
  use: { baseURL: `http://localhost:${14980 + offset}`, ignoreHTTPSErrors: true },
  webServer: [
    {
      command: `uv run ../axum-sp/pysaml2_idp.py metadata | ${host} sp`,
      url: `http://127.0.0.1:${14980 + offset}/saml/metadata`,
      timeout: 180_000,
    },
    {
      command: "uv run ../axum-sp/pysaml2_idp.py",
      url: `http://127.0.0.1:${14981 + offset}/session`,
    },
    {
      command: `uv run ../axum-idp/pysaml2_sp.py --tls metadata | ${host} idp`,
      url: `http://127.0.0.1:${3101 + offset}/metadata`,
    },
    { command: "uv run ../axum-idp/pysaml2_sp.py --tls", port: 3100 + offset },
    {
      command:
        "node nextcloud-tls.ts ../axum-sp/keys/sp-key.pem ../axum-sp/keys/sp-cert.pem --contract",
      port: 13101 + offset,
    },
  ],
});
