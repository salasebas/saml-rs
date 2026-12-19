import { defineConfig } from "@playwright/test";

export default defineConfig({
  testMatch: "tenants.spec.ts",
  webServer: {
    command: "../axum-sp/tenants",
    url: "http://127.0.0.1:3000/saml/metadata",
    timeout: 180_000,
    gracefulShutdown: { signal: "SIGINT", timeout: 15_000 },
  },
});
