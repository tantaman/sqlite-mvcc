#!/usr/bin/env node
// Minimal zero-dependency static server for the wasm32 MVCC SQLite browser demo.
// Serves `sqlite_mvcc.wasm` with Brotli / gzip content negotiation.
// Usage: node web/serve.mjs [port]   (or `make web`)

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const wasmFile = path.join(repoRoot, "build", "wasm", "sqlite_mvcc.wasm");
const bedrockcFile = path.join(repoRoot, "build", "wasm", "bedrockc.wasm");
const bedrockStdDir = path.join(repoRoot, "bedrock", "std");
const host = process.env.HOST || "127.0.0.1";
const port = Number(process.argv[2] || process.env.PORT || 8080);

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".rkt": "text/plain; charset=utf-8",
  ".png": "image/png",
};

const ROUTES = {
  "/": path.join(__dirname, "index.html"),
  "/index.html": path.join(__dirname, "index.html"),
  "/playground": path.join(__dirname, "playground.html"),
  "/playground.html": path.join(__dirname, "playground.html"),
  "/agents": path.join(__dirname, "agents.html"),
  "/agents.html": path.join(__dirname, "agents.html"),
  "/agents.js": path.join(__dirname, "agents.js"),
  "/agents-worker.js": path.join(__dirname, "agents-worker.js"),
  "/codedb": path.join(__dirname, "codedb.html"),
  "/codedb.html": path.join(__dirname, "codedb.html"),
  "/codedb.js": path.join(__dirname, "codedb.js"),
  "/codedb-seed.json": path.join(__dirname, "codedb-seed.json"),
  "/bedrock": path.join(__dirname, "bedrock.html"),
  "/bedrock.html": path.join(__dirname, "bedrock.html"),
  "/bedrock.css": path.join(__dirname, "bedrock.css"),
  "/bedrock.js": path.join(__dirname, "bedrock.js"),
  "/bedrock-worker.js": path.join(__dirname, "bedrock-worker.js"),
  "/bedrock-wasi.js": path.join(__dirname, "bedrock-wasi.js"),
  "/bedrock-examples.js": path.join(__dirname, "bedrock-examples.js"),
  "/bedrockc.wasm": bedrockcFile,
  ...Object.fromEntries(
    fs.readdirSync(bedrockStdDir)
      .filter((f) => f.endsWith(".rkt"))
      .map((f) => [`/bedrock-std/${f}`, path.join(bedrockStdDir, f)])
  ),
  "/styles.css": path.join(__dirname, "styles.css"),
  "/man.js": path.join(__dirname, "man.js"),
  "/site.js": path.join(__dirname, "site.js"),
  "/worker.js": path.join(__dirname, "worker.js"),
  "/og.png": path.join(__dirname, "og.png"),
  "/og-cli.png": path.join(__dirname, "og-cli.png"),
  "/og-agents.png": path.join(__dirname, "og-agents.png"),
  "/og-bedrock.png": path.join(__dirname, "og-bedrock.png"),
  "/sqlite_mvcc.wasm": wasmFile,
};

const localConfigPath = path.join(__dirname, "serve.local.mjs");
const extraConfig = fs.existsSync(localConfigPath)
  ? (await import(new URL("./serve.local.mjs", import.meta.url))).getExtraConfig({
      dirname: __dirname,
      repoRoot,
    })
  : { routes: {}, wasmFiles: [], logs: () => [] };

Object.assign(ROUTES, extraConfig.routes || {});
const extraWasmFiles = [bedrockcFile, ...(extraConfig.wasmFiles || [])];
const wasmFileSet = new Set([wasmFile, ...extraWasmFiles]);

if (!fs.existsSync(wasmFile)) {
  console.error(`Missing ${wasmFile}. Run \`make wasm\` first.`);
  process.exit(1);
}

// Cache pre-compressed wasm payloads (re-computed if a file's mtime/size changes).
const wasmCaches = new Map();
function getWasmCache(file) {
  const st = fs.statSync(file);
  const prev = wasmCaches.get(file);
  if (prev && prev.mtimeMs === st.mtimeMs && prev.raw.length === st.size) {
    return prev;
  }
  const raw = fs.readFileSync(file);
  const br = zlib.brotliCompressSync(raw, {
    params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 },
  });
  const gz = zlib.gzipSync(raw, { level: 9 });
  const entry = { mtimeMs: st.mtimeMs, raw, br, gz };
  wasmCaches.set(file, entry);
  return entry;
}

const initial = getWasmCache(wasmFile);
const initialExtras = extraWasmFiles
  .filter((f) => fs.existsSync(f))
  .map((f) => ({ file: f, cache: getWasmCache(f) }));

const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  const filePath = ROUTES[urlPath];
  if (!filePath || !fs.existsSync(filePath)) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not found\n");
    return;
  }

  if (wasmFileSet.has(filePath)) {
    const cache = getWasmCache(filePath);
    const ae = String(req.headers["accept-encoding"] || "");
    const headers = {
      "Content-Type": "application/wasm",
      "Cache-Control": "no-store",
      "Vary": "Accept-Encoding",
    };
    if (/\bbr\b/i.test(ae)) {
      headers["Content-Encoding"] = "br";
      headers["Content-Length"] = String(cache.br.length);
      res.writeHead(200, headers);
      res.end(cache.br);
    } else if (/\bgzip\b/i.test(ae)) {
      headers["Content-Encoding"] = "gzip";
      headers["Content-Length"] = String(cache.gz.length);
      res.writeHead(200, headers);
      res.end(cache.gz);
    } else {
      headers["Content-Length"] = String(cache.raw.length);
      res.writeHead(200, headers);
      res.end(cache.raw);
    }
    return;
  }

  const ext = path.extname(filePath);
  res.writeHead(200, {
    "Content-Type": MIME[ext] || "application/octet-stream",
    "Cache-Control": "no-store",
  });
  fs.createReadStream(filePath).pipe(res);
});

server.listen(port, host, () => {
  console.log(`Kvist product site:       http://${host}:${port}/`);
  for (const line of (extraConfig.logs ? extraConfig.logs(host, port) : [])) {
    console.log(line);
  }
  console.log(`Full-screen WASM CLI:     http://${host}:${port}/playground.html`);
  console.log(`Branching CLI Graph:      http://${host}:${port}/agents.html`);
  console.log(`Bedrock language man-page: http://${host}:${port}/bedrock.html`);
  console.log(`CodeDB Proof Studio:      http://${host}:${port}/codedb.html`);
  console.log(
    `Serving ${path.relative(repoRoot, wasmFile)}: ` +
    `${(initial.raw.length / 1024).toFixed(1)} KiB raw | ` +
    `${(initial.gz.length / 1024).toFixed(1)} KiB gzip | ` +
    `${(initial.br.length / 1024).toFixed(1)} KiB brotli`
  );
  for (const { file, cache } of initialExtras) {
    console.log(
      `Serving ${path.relative(repoRoot, file)}: ` +
      `${(cache.raw.length / 1024).toFixed(1)} KiB raw | ` +
      `${(cache.gz.length / 1024).toFixed(1)} KiB gzip | ` +
      `${(cache.br.length / 1024).toFixed(1)} KiB brotli`
    );
  }
});
