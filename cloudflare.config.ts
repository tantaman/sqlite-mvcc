// Assets-only Worker for kvistdb.org. Deploy with `make cf-deploy`.
// A plain object (no `cf/config` import), so the repo needs no package.json.
export default {
  worker: {
    name: "lang-maker",
    compatibilityDate: "2026-12-01",
    domains: ["kvistdb.org", "www.kvistdb.org"],
  },
};
