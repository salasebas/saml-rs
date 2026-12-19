import { defineConfig } from "@playwright/test";

export default defineConfig({
  testMatch: "tenants.spec.ts",
  webServer: {
    command: "../axum-sp/tenants",
    wait: { stdout: /Beta control: (?<beta_control>[^\r\n]+)\r?\n/ },
    timeout: 180_000,
    gracefulShutdown: { signal: "SIGINT", timeout: 15_000 },
  },
});
