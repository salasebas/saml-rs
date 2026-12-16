import { defineConfig } from "@playwright/test";

const sp = "../axum-idp/django-sp";
const django = ".venv/bin/python sp.py";

export default defineConfig({
  testMatch: "django.spec.ts",
  workers: 1,
  use: { baseURL: "http://127.0.0.1:3100" },
  webServer: [
    {
      cwd: sp,
      command: `${django} metadata | cargo run --locked -p axum-idp`,
      url: "http://127.0.0.1:3101/metadata",
    },
    {
      cwd: sp,
      command: django,
      url: "http://127.0.0.1:3100/me",
    },
  ],
});
