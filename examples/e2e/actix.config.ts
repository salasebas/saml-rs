import { defineConfig } from "@playwright/test";
import contract from "./adapters.config.js";

export default defineConfig(contract, {
  testMatch: ["adapters.spec.ts", "actix.spec.ts"],
});
