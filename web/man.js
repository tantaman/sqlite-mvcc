// Shared by the man-page sites (./site.js, ./bedrock.js): syntax highlighting,
// copy buttons and the side table of contents. Importing it sets up the page.

export function escHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function fmtBytes(n) {
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

// Lightweight zero-dependency syntax highlighter (C, shell + inline JSON, synopsis)
const C_KEYWORDS = new Set([
  "if", "else", "for", "while", "do", "switch", "case", "default",
  "break", "continue", "return", "const", "static", "extern", "volatile",
  "struct", "union", "enum", "typedef", "sizeof", "goto", "inline",
]);

const C_TYPES = new Set([
  "void", "char", "short", "int", "long", "float", "double",
  "unsigned", "signed", "bool", "size_t", "ssize_t", "ptrdiff_t",
  "uint8_t", "uint16_t", "uint32_t", "uint64_t",
  "int8_t", "int16_t", "int32_t", "int64_t",
  "sqlite3", "sqlite3_stmt", "db_engine", "db_worker", "db_conn", "db_stmt",
]);

export function tok(cls, text) {
  return `<span class="tok-${cls}">${escHtml(text)}</span>`;
}

function highlightC(src) {
  const re =
    /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|(^[\t ]*#[a-zA-Z_]\w*)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(\b(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?)\b)|(\b[A-Za-z_][A-Za-z0-9_]*\b)|([{}()[\];,*&|!=<>+\-/]+)/gm;
  let out = "";
  let last = 0;
  for (const m of src.matchAll(re)) {
    if (m.index > last) out += escHtml(src.slice(last, m.index));
    const [full, comment, preproc, str, num, ident, punct] = m;
    if (comment) {
      out += tok("comment", comment);
    } else if (preproc) {
      const lead = preproc.match(/^[\t ]*/)[0];
      out += escHtml(lead) + tok("kw", preproc.slice(lead.length));
    } else if (str) {
      out += tok("str", str);
    } else if (num) {
      out += tok("const", num);
    } else if (ident) {
      const after = src.slice(m.index + full.length);
      if (C_KEYWORDS.has(ident)) out += tok("kw", ident);
      else if (C_TYPES.has(ident)) out += tok("type", ident);
      else if (ident === "NULL" || /^[A-Z][A-Z0-9_]+$/.test(ident)) out += tok("const", ident);
      else if (/^\s*\(/.test(after)) out += tok("fn", ident);
      else out += escHtml(ident);
    } else if (punct) {
      out += tok("punct", punct);
    }
    last = m.index + full.length;
  }
  if (last < src.length) out += escHtml(src.slice(last));
  return out;
}

function highlightJson(src) {
  const re =
    /("(?:\\.|[^"\\])*")(\s*:)|("(?:\\.|[^"\\])*")|(-?\b\d+(?:\.\d+)?\b)|(\b(?:true|false|null)\b)|([{}[\]:,])/g;
  let out = "";
  let last = 0;
  for (const m of src.matchAll(re)) {
    if (m.index > last) out += escHtml(src.slice(last, m.index));
    const [full, key, colon, str, num, lit, punct] = m;
    if (key) {
      out += tok("fn", key) + escHtml(colon.slice(0, -1)) + tok("punct", ":");
    } else if (str) {
      out += tok("str", str);
    } else if (num || lit) {
      out += tok("const", num || lit);
    } else if (punct) {
      out += tok("punct", punct);
    }
    last = m.index + full.length;
  }
  if (last < src.length) out += escHtml(src.slice(last));
  return out;
}

function highlightDoubleQuoted(str) {
  const inner = str.slice(1, -1);
  const re = /(\$\([^)]*\))|(\$[A-Za-z_][A-Za-z0-9_]*)/g;
  let out = tok("str", '"');
  let last = 0;
  for (const m of inner.matchAll(re)) {
    if (m.index > last) out += tok("str", inner.slice(last, m.index));
    const [full, subshell, envVar] = m;
    if (subshell) {
      out += tok("punct", "$(") + highlightShell(subshell.slice(2, -1)) + tok("punct", ")");
    } else if (envVar) {
      out += tok("const", envVar);
    }
    last = m.index + full.length;
  }
  if (last < inner.length) out += tok("str", inner.slice(last));
  out += tok("str", '"');
  return out;
}

function highlightShell(src) {
  let out = "";
  let i = 0;
  let atCmdStart = true;
  let continued = false;

  while (i < src.length) {
    const ch = src[i];

    // Newline
    if (ch === "\n") {
      out += "\n";
      atCmdStart = !continued;
      continued = false;
      i++;
      continue;
    }

    // Horizontal whitespace
    if (ch === " " || ch === "\t") {
      let j = i + 1;
      while (j < src.length && (src[j] === " " || src[j] === "\t")) j++;
      out += src.slice(i, j);
      i = j;
      continue;
    }

    // Comment (# at start of line or preceded by whitespace)
    if (ch === "#" && (i === 0 || /[\s]/.test(src[i - 1]))) {
      let j = src.indexOf("\n", i);
      if (j === -1) j = src.length;
      out += tok("comment", src.slice(i, j));
      i = j;
      continue;
    }

    // Line continuation backslash
    if (ch === "\\" && src[i + 1] === "\n") {
      out += tok("punct", "\\");
      continued = true;
      i++;
      continue;
    }

    // Angle-bracket placeholders in synopsis: <file.db | s3://...>
    if (ch === "<") {
      const end = src.indexOf(">", i + 1);
      if (end !== -1 && !src.slice(i, end).includes("\n")) {
        out += tok("str", src.slice(i, end + 1));
        atCmdStart = false;
        i = end + 1;
        continue;
      }
    }

    // Pipe / command separators
    if (ch === "|" || ch === ";") {
      const op = ch === "|" && src[i + 1] === "|" ? "||" : ch;
      out += tok("punct", op);
      atCmdStart = true;
      i += op.length;
      continue;
    }
    if (ch === "&" && src[i + 1] === "&") {
      out += tok("punct", "&&");
      atCmdStart = true;
      i += 2;
      continue;
    }

    // Single-quoted string (detect inline JSON body)
    if (ch === "'") {
      let end = src.indexOf("'", i + 1);
      if (end === -1) end = src.length - 1;
      const body = src.slice(i + 1, end);
      const trimmed = body.trim();
      if ((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
          (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
        out += tok("punct", "'") + highlightJson(body) + tok("punct", "'");
      } else {
        out += tok("str", src.slice(i, end + 1));
      }
      atCmdStart = false;
      i = end + 1;
      continue;
    }

    // Double-quoted string (with $VAR / $(...) interpolation)
    if (ch === '"') {
      let j = i + 1;
      while (j < src.length) {
        if (src[j] === "\\" && j + 1 < src.length) { j += 2; continue; }
        if (src[j] === '"') { j++; break; }
        j++;
      }
      out += highlightDoubleQuoted(src.slice(i, j));
      atCmdStart = false;
      i = j;
      continue;
    }

    // Read one unquoted word/token
    let j = i;
    while (j < src.length && !/[\s|;&'"<>]/.test(src[j])) {
      if (src[j] === "\\" && src[j + 1] === "\n") break;
      j++;
    }
    if (j === i) {
      out += escHtml(src[i]);
      i++;
      continue;
    }
    const word = src.slice(i, j);
    const assignMatch = word.match(/^([A-Z_][A-Z0-9_]*)(=)(.*)$/);

    if (atCmdStart && !assignMatch) {
      out += tok("kw", word);
      atCmdStart = false;
    } else if (assignMatch) {
      out += tok("const", assignMatch[1]) + tok("punct", assignMatch[2]) + escHtml(assignMatch[3]);
    } else if (/^--?[A-Za-z0-9][A-Za-z0-9_-]*$/.test(word)) {
      out += tok("type", word);
    } else if (/^(?:https?|s3):\/\//.test(word)) {
      out += tok("str", word);
    } else if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(word)) {
      out += tok("const", word);
    } else if (/^\d+(?:\.\d+)?$/.test(word)) {
      out += tok("const", word);
    } else {
      out += escHtml(word);
    }
    i = j;
  }

  return out;
}

// Forms that define, bind or steer control flow. Everything else in head
// position is a call.
const BEDROCK_FORMS = new Set([
  "require", "provide", "define-fn", "define-struct", "define-union", "define-effect",
  "define-const", "define-global", "define-view", "define-actor", "define-test", "define-dst",
  "define-syntax", "define-syntax-rule", "syntax-rules", "let-syntax",
  "export-c", "import-c",
  "let", "let*", "let-else", "if-let", "when-let", "let-view", "with-view",
  "destruct-struct", "var", "set!", "lambda", "yield", "defer",
  "if", "cond", "else", "when", "unless", "match", "switch", "begin", "ignore", "return",
  "try?", "try-or",
  "loop", "recur", "break", "continue", "while", "for-index",
  "handle", "perform", "resume", "assert", "unsafe",
]);

export function highlightBedrock(src) {
  const re =
    /(;[^\n]*|#\|[\s\S]*?\|#)|("(?:\\.|[^"\\])*")|(#lang\b[^\n]*|#:[a-z-]+)|(#[tf]\b|#x[0-9a-fA-F]+|(?<![^\s([])-?\d+(?:\.\d+)?(?![^\s)\]]))|(->|:(?=\s)|[()[\]]+)|([^\s()[\]";]+)/g;
  let out = "";
  let last = 0;
  for (const m of src.matchAll(re)) {
    if (m.index > last) out += escHtml(src.slice(last, m.index));
    const [full, comment, str, keyword, num, punct, word] = m;
    if (comment) out += tok("comment", comment);
    else if (str) out += tok("str", str);
    else if (keyword) out += tok("kw", keyword);
    else if (num) out += tok("const", num);
    else if (punct) out += tok("punct", punct);
    else if (/^(?:[ui](?:8|16|32|64)|f64|bool)$/.test(word) || /^[A-Z][A-Za-z0-9]*$/.test(word)) out += tok("type", word);
    else if (/[([]/.test(src[m.index - 1]) && BEDROCK_FORMS.has(word)) out += tok("kw", word);
    else if (src[m.index - 1] === "(" && /^[a-z]/.test(word)) out += tok("fn", word);
    else out += escHtml(word);
    last = m.index + full.length;
  }
  if (last < src.length) out += escHtml(src.slice(last));
  return out;
}

function highlightCode(src, lang) {
  if (lang === "bedrock") return highlightBedrock(src);
  if (lang === "c") return highlightC(src);
  if (lang === "sh") return highlightShell(src);
  if (lang === "synopsis") {
    return src
      .split("\n")
      .map((line) => (/^\s*#include\b/.test(line) ? highlightC(line) : highlightShell(line)))
      .join("\n");
  }
  return escHtml(src);
}

document.querySelectorAll("pre code[data-lang]").forEach((el) => {
  const lang = el.dataset.lang;
  if (!lang) return;
  el.innerHTML = highlightCode(el.textContent || "", lang);
});

// Copy buttons on code blocks
document.querySelectorAll("[data-copy-block]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const code = btn.parentElement?.querySelector("pre code");
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code.textContent || "");
      btn.textContent = "copied";
      setTimeout(() => { btn.textContent = "copy"; }, 1200);
    } catch {
      btn.textContent = "failed";
      setTimeout(() => { btn.textContent = "copy"; }, 1200);
    }
  });
});

// Side TOC active-section scrollspy
(() => {
  const entries = Array.from(document.querySelectorAll('.toc-sections a[href^="#"]'))
    .map((link) => {
      const id = link.getAttribute("href").slice(1);
      const el = document.getElementById(id);
      return el ? { id, link, el } : null;
    })
    .filter(Boolean);
  if (entries.length === 0) return;

  let pinnedId = null;
  let settledScrollY = null;
  let settleTimer = null;
  let rafPending = false;

  function applyActive(activeId) {
    for (const entry of entries) {
      const on = entry.id === activeId;
      entry.link.classList.toggle("is-active", on);
      if (on) entry.link.setAttribute("aria-current", "location");
      else entry.link.removeAttribute("aria-current");
    }
  }

  function pinSection(id) {
    pinnedId = id;
    settledScrollY = null;
    applyActive(id);
    clearTimeout(settleTimer);
    settleTimer = setTimeout(() => {
      if (pinnedId === id) settledScrollY = window.scrollY;
    }, 650);
  }

  function computeActiveId() {
    if (pinnedId) {
      if (settledScrollY !== null && Math.abs(window.scrollY - settledScrollY) > 40) {
        pinnedId = null;
        settledScrollY = null;
      } else {
        return pinnedId;
      }
    }
    const atBottom =
      window.scrollY > 0 &&
      window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 8;
    if (atBottom) return entries[entries.length - 1].id;

    let activeId = entries[0].id;
    const threshold = 120;
    for (const entry of entries) {
      if (entry.el.getBoundingClientRect().top <= threshold) {
        activeId = entry.id;
      } else {
        break;
      }
    }
    return activeId;
  }

  function scheduleUpdate() {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      applyActive(computeActiveId());
    });
  }

  function releasePin() {
    if (!pinnedId) return;
    pinnedId = null;
    settledScrollY = null;
    clearTimeout(settleTimer);
    scheduleUpdate();
  }

  for (const entry of entries) {
    entry.link.addEventListener("click", () => pinSection(entry.id));
  }

  window.addEventListener("scrollend", () => {
    if (pinnedId && settledScrollY === null) {
      settledScrollY = window.scrollY;
    }
  });
  window.addEventListener("wheel", releasePin, { passive: true });
  window.addEventListener("touchstart", releasePin, { passive: true });
  window.addEventListener("keydown", (e) => {
    if (["ArrowDown", "ArrowUp", "PageDown", "PageUp", "Home", "End", " "].includes(e.key)) {
      releasePin();
    }
  });
  window.addEventListener("scroll", scheduleUpdate, { passive: true });
  window.addEventListener("resize", scheduleUpdate, { passive: true });
  window.addEventListener("hashchange", () => {
    const hashId = location.hash.slice(1);
    if (entries.some((e) => e.id === hashId)) {
      pinSection(hashId);
    }
  });

  const initHash = location.hash.slice(1);
  if (entries.some((e) => e.id === initHash)) {
    pinSection(initHash);
  } else {
    applyActive(computeActiveId());
  }
})();
