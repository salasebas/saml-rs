import { defineConfig } from "@playwright/test";
import { axumSpCommand } from "./axum-sp.js";

const baseURL = "http://localhost:14980";

export default defineConfig({
  testMatch: "pysaml2-idp.spec.ts",
  use: { baseURL },
  webServer: [
    {
      command: axumSpCommand,
      env: {
        LISTEN_ADDRESS: "127.0.0.1:14980",
        SP_PUBLIC_BASE_URL: baseURL,
        IDP_ENTITY_ID: "http://127.0.0.1:14981/metadata",
      },
      url: "http://127.0.0.1:14980/saml/metadata",
      stdout: "pipe",
    },
    {
      command: "uv run ../axum-sp/pysaml2_idp.py",
      url: "http://127.0.0.1:14981/session",
      stdout: "pipe",
    },
  ],
});
