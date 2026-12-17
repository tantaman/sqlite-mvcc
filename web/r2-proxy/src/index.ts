// Guarded Cloudflare Worker proxy for the read-write `rw/` R2 MVCC SQLite sandbox.
// Enforces prefix isolation (`rw/` only), exact 4 KiB head CAS (`If-Match` / `If-None-Match: *`),
// 512 KiB segment cap, and CORS headers — keeping all R2 credentials off the browser.

const HEAD_KEY_RE = /^rw\/meta\/head$/;
const SEG_KEY_RE = /^rw\/seg\/[0-9a-f]{16}\.cow$/;
const MAX_SEG_BYTES = 512 * 1024;

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Range, If-Match, If-None-Match, Content-Type",
    "Access-Control-Expose-Headers": "ETag, Content-Range, Content-Length, Accept-Ranges",
    "Access-Control-Max-Age": "86400",
    ...extra,
  };
}

function stripQuotes(s) {
  return s ? s.trim().replace(/^W\//i, "").replace(/^"+|"+$/g, "") : "";
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const key = url.pathname.replace(/^\/+/, "");
    const isHead = HEAD_KEY_RE.test(key);
    const isSeg = SEG_KEY_RE.test(key);

    if (!isHead && !isSeg) {
      return new Response("Forbidden: only rw/meta/head and rw/seg/*.cow are accessible\n", {
        status: 403,
        headers: corsHeaders({ "Content-Type": "text/plain" }),
      });
    }

    if (request.method === "GET" || request.method === "HEAD") {
      const inm = request.headers.get("If-None-Match");
      const rangeHeader = request.headers.get("Range");

      const opts = {};
      if (inm) {
        opts.onlyIf = { etagDoesNotMatch: stripQuotes(inm) };
      }
      if (rangeHeader) {
        opts.range = request.headers;
      }

      const obj = await env.R2.get(key, opts);
      if (obj === null) {
        return new Response("Not Found\n", { status: 404, headers: corsHeaders() });
      }
      if (!("body" in obj) || obj.body === null) {
        return new Response(null, {
          status: 304,
          headers: corsHeaders({
            ETag: obj.httpEtag,
            "Cache-Control": "no-store",
          }),
        });
      }

      const headers = new Headers(
        corsHeaders({
          ETag: obj.httpEtag,
          "Content-Type": "application/octet-stream",
          "Accept-Ranges": "bytes",
          "Cache-Control": isSeg
            ? "public, max-age=31536000, immutable"
            : "no-store",
        })
      );

      let status = 200;
      if (rangeHeader && obj.range && "offset" in obj.range && "length" in obj.range) {
        const start = obj.range.offset;
        const end = start + obj.range.length - 1;
        headers.set("Content-Range", `bytes ${start}-${end}/${obj.size}`);
        headers.set("Content-Length", String(obj.range.length));
        status = 206;
      } else {
        headers.set("Content-Length", String(obj.size));
      }

      return new Response(request.method === "HEAD" ? null : obj.body, {
        status,
        headers,
      });
    }

    if (request.method === "PUT") {
      const body = await request.arrayBuffer();

      if (isHead) {
        if (body.byteLength !== 4096) {
          return new Response("Bad Request: meta/head must be exactly 4096 bytes\n", {
            status: 400,
            headers: corsHeaders(),
          });
        }
        const ifMatch = request.headers.get("If-Match");
        const ifNoneMatch = request.headers.get("If-None-Match");
        let onlyIf;
        if (ifMatch) {
          onlyIf = { etagMatches: stripQuotes(ifMatch) };
        } else if (ifNoneMatch === "*") {
          onlyIf = { etagDoesNotMatch: "*" };
        } else {
          return new Response("Precondition Required: If-Match or If-None-Match: * required\n", {
            status: 428,
            headers: corsHeaders(),
          });
        }

        const putRes = await env.R2.put(key, body, {
          onlyIf,
          httpMetadata: { contentType: "application/octet-stream" },
        });
        if (putRes === null) {
          return new Response("Precondition Failed (CAS conflict)\n", {
            status: 412,
            headers: corsHeaders(),
          });
        }
        return new Response(null, {
          status: 200,
          headers: corsHeaders({
            ETag: putRes.httpEtag,
            "Cache-Control": "no-store",
          }),
        });
      }

      // Segment PUT
      if (body.byteLength === 0 || body.byteLength > MAX_SEG_BYTES) {
        return new Response(`Payload Too Large: segment must be 1..${MAX_SEG_BYTES} bytes\n`, {
          status: 413,
          headers: corsHeaders(),
        });
      }
      const putRes = await env.R2.put(key, body, {
        httpMetadata: { contentType: "application/octet-stream" },
      });
      return new Response(null, {
        status: 200,
        headers: corsHeaders({ ETag: putRes ? putRes.httpEtag : '"ok"' }),
      });
    }

    if (request.method === "DELETE" && isSeg) {
      await env.R2.delete(key);
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    return new Response("Method Not Allowed\n", {
      status: 405,
      headers: corsHeaders(),
    });
  },
};
