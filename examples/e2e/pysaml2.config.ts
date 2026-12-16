import { defineConfig } from "@playwright/test";

export default defineConfig({
  testMatch: "pysaml2.spec.ts",
  workers: 1,
  use: { baseURL: "http://127.0.0.1:3100" },
  webServer: [
    {
      command: "uv run ../axum-idp/pysaml2_sp.py metadata | cargo run --locked -p axum-idp",
      url: "http://127.0.0.1:3101/metadata",
    },
    {
      command: "uv run ../axum-idp/pysaml2_sp.py",
      port: 3100,
    },
  ],
});
