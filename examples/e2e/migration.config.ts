import { defineConfig } from "@playwright/test";

const django = ".venv-migration/bin/python ../axum-idp/django-sp/sp.py --migration";

export default defineConfig({
  testMatch: "migration.spec.ts",
  workers: 1,
  use: { baseURL: "http://127.0.0.1:35100" },
  webServer: [
    {
      command: `${django} metadata | cargo run --locked -p axum-idp -- --migration`,
      url: "http://127.0.0.1:35101/metadata",
    },
    {
      command: django,
      url: "http://127.0.0.1:35100/me",
    },
  ],
});
