import { defineConfig } from "@playwright/test";
import { axumSpCommand } from "./axum-sp.js";

export default defineConfig({
  testMatch: "keycloak.spec.ts",
  use: { baseURL: "http://localhost:3000" },
  webServer: [
    {
      command: axumSpCommand,
      url: "http://127.0.0.1:3000/saml/metadata",
      stdout: "pipe",
    },
    {
      command: "docker compose -f ../axum-sp/compose.yaml up",
      url: "http://127.0.0.1:8080/realms/saml-rs/protocol/saml/descriptor",
      timeout: 180_000,
      stdout: "pipe",
      gracefulShutdown: { signal: "SIGINT", timeout: 15_000 },
    },
  ],
});
