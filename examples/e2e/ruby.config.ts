import { defineConfig } from "@playwright/test";

export default defineConfig({
  testMatch: "ruby.spec.ts",
  workers: 1,
  use: { baseURL: "http://127.0.0.1:3100" },
  webServer: [
    {
      command: "ruby ../axum-idp/sp.rb metadata | cargo run --locked -p axum-idp",
      url: "http://127.0.0.1:3101/metadata",
    },
    {
      command: "ruby ../axum-idp/sp.rb",
      port: 3100,
    },
  ],
});
