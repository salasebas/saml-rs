import { defineConfig } from "@playwright/test";
import { axumSpCommand } from "./axum-sp.js";

export default defineConfig({
  testMatch: "simplesamlphp.spec.ts",
  use: { baseURL: "http://localhost:3499" },
  webServer: [
    {
      command: axumSpCommand,
      env: {
        LISTEN_ADDRESS: "127.0.0.1:3499",
        SP_PUBLIC_BASE_URL: "http://localhost:3499/",
        IDP_ENTITY_ID: "urn:example:simplesamlphp",
        IDP_METADATA_FILE: "../axum-sp/simplesamlphp/idp-metadata.xml",
      },
      url: "http://127.0.0.1:3499/saml/metadata",
      stdout: "pipe",
    },
    {
      command: "docker compose up --no-build",
      url: "http://127.0.0.1:8499/module.php/saml/idp/metadata",
      stdout: "pipe",
      gracefulShutdown: { signal: "SIGINT", timeout: 15_000 },
    },
  ],
});
