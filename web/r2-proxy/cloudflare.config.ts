import { defineConfig, bindings } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "sqlite-mvcc-r2-proxy",
    compatibilityDate: "2025-09-01",
    entrypoint,
    env: {
      R2: bindings.r2({
        name: "lang-maker-sqlite-demo",
      }),
    },
  },
});
