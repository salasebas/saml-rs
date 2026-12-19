import { defineConfig } from "@playwright/test";

const host =
  process.env.SAML_CONTRACT_HOST ?? "cargo run --locked -p saml-rs-axum --example contract --";

export default defineConfig({
  testMatch: "adapters.spec.ts",
  workers: 1,
  use: { baseURL: "http://localhost:14980", ignoreHTTPSErrors: true },
  webServer: [
    {
      command: `uv run ../axum-sp/pysaml2_idp.py metadata | ${host} sp`,
      url: "http://127.0.0.1:14980/saml/metadata",
      timeout: 180_000,
    },
    {
      command: "uv run ../axum-sp/pysaml2_idp.py",
      url: "http://127.0.0.1:14981/session",
    },
    {
      command: `uv run ../axum-idp/pysaml2_sp.py --tls metadata | ${host} idp`,
      url: "http://127.0.0.1:3101/metadata",
    },
    { command: "uv run ../axum-idp/pysaml2_sp.py --tls", port: 3100 },
    {
      command:
        "node nextcloud-tls.ts ../axum-sp/keys/sp-key.pem ../axum-sp/keys/sp-cert.pem --contract",
      port: 13101,
    },
  ],
});
