import { defineConfig } from "@playwright/test";
import { axumSpCommand } from "./axum-sp.js";

export default defineConfig({
  testMatch: "shibboleth.spec.ts",
  use: { baseURL: "http://localhost:3047", ignoreHTTPSErrors: true },
  webServer: [
    {
      command: axumSpCommand,
      env: {
        SP_PUBLIC_BASE_URL: "http://localhost:3047",
        LISTEN_ADDRESS: "127.0.0.1:3047",
        IDP_ENTITY_ID: "https://localhost:8447/idp",
      },
      url: "http://127.0.0.1:3047/saml/metadata",
      stdout: "pipe",
    },
    {
      command: 'docker start -a "$SHIB_CONTAINER"',
      url: "https://127.0.0.1:8447/idp/shibboleth",
      ignoreHTTPSErrors: true,
      timeout: 120_000,
    },
  ],
});
