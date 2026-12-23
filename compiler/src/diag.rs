//! Structured Bedrock compiler & tool diagnostics with JSON and human renderers.

use crate::json::Json;

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
    Hint,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
            Severity::Hint => "hint",
        }
    }

    pub fn lsp_code(self) -> i64 {
        match self {
            Severity::Error => 1,
            Severity::Warning => 2,
            Severity::Info => 3,
            Severity::Hint => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub pass: Option<String>,
    pub code: Option<String>,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub col: Option<u32>,
    pub message: String,
    pub hint: Option<String>,
    pub goal: Option<String>,
    pub counterexample: Option<String>,
    pub facts: Option<String>,
}

impl Diagnostic {
    pub fn warning(
        pass: impl Into<String>,
        code: impl Into<String>,
        file: Option<String>,
        line: Option<u32>,
        col: Option<u32>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: Severity::Warning,
            pass: Some(pass.into()),
            code: Some(code.into()),
            file,
            line,
            col,
            message: message.into(),
            hint: None,
            goal: None,
            counterexample: None,
            facts: None,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("severity", Json::str(self.severity.as_str())),
            (
                "pass",
                self.pass
                    .as_ref()
                    .map(|s| Json::str(s.as_str()))
                    .unwrap_or(Json::Null),
            ),
            (
                "code",
                self.code
                    .as_ref()
                    .map(|s| Json::str(s.as_str()))
                    .unwrap_or(Json::Null),
            ),
            (
                "file",
                self.file
                    .as_ref()
                    .map(|s| Json::str(s.as_str()))
                    .unwrap_or(Json::Null),
            ),
            (
                "line",
                self.line.map(|n| Json::Int(n as i64)).unwrap_or(Json::Null),
            ),
            (
                "col",
                self.col.map(|n| Json::Int(n as i64)).unwrap_or(Json::Null),
            ),
            ("message", Json::str(self.message.as_str())),
        ];
        if let Some(ref h) = self.hint {
            fields.push(("hint", Json::str(h.as_str())));
        }
        if let Some(ref g) = self.goal {
            fields.push(("goal", Json::str(g.as_str())));
        }
        if let Some(ref c) = self.counterexample {
            fields.push(("counterexample", Json::str(c.as_str())));
        }
        if let Some(ref f) = self.facts {
            fields.push(("facts", Json::str(f.as_str())));
        }
        Json::obj(fields)
    }

    pub fn to_human(&self) -> String {
        let mut out = String::new();
        out.push_str(self.severity.as_str());
        match (&self.pass, &self.code) {
            (Some(p), Some(c)) => out.push_str(&format!("[{}/{}]", p, c)),
            (Some(p), None) => out.push_str(&format!("[{}]", p)),
            (None, Some(c)) => out.push_str(&format!("[{}]", c)),
            (None, None) => {}
        }
        if let Some(ref file) = self.file {
            out.push_str(": ");
            out.push_str(file);
            if let Some(l) = self.line {
                out.push_str(&format!(":{}", l));
                if let Some(c) = self.col {
                    out.push_str(&format!(":{}", c));
                }
            }
        }
        out.push_str(": ");
        out.push_str(&self.message);
        if let Some(ref g) = self.goal {
            out.push_str(&format!("\n  goal: {}", g));
        }
        if let Some(ref cex) = self.counterexample {
            out.push_str(&format!("\n  counterexample: {}", cex));
        }
        if let Some(ref facts) = self.facts {
            out.push_str(&format!("\n  facts: {}", facts));
        }
        if let Some(ref hint) = self.hint {
            out.push_str(&format!("\n  hint: {}", hint));
        }
        out
    }

    /// Rich single-string message suitable for LSP diagnostic popups.
    pub fn to_lsp_message(&self) -> String {
        let mut out = self.message.clone();
        if let Some(ref g) = self.goal {
            out.push_str(&format!("\ngoal: {}", g));
        }
        if let Some(ref cex) = self.counterexample {
            out.push_str(&format!("\ncounterexample: {}", cex));
        }
        if let Some(ref facts) = self.facts {
            out.push_str(&format!("\nfacts: {}", facts));
        }
        if let Some(ref hint) = self.hint {
            out.push_str(&format!("\nhint: {}", hint));
        }
        out
    }
}

/// Split `<file>:<line>:<col>: <message>` or `<file>: <message>` from a single header line.
fn split_loc_and_message(s: &str) -> (Option<String>, Option<u32>, Option<u32>, String) {
    // Search for `: ` delimiter positions and check if the prefix ends with `:<line>:<col>`.
    let bytes = s.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = s[search..].find(": ") {
        let split_at = search + rel;
        let prefix = &s[..split_at];
        let rest = &s[split_at + 2..];

        // Try `<file>:<line>:<col>`
        if let Some(c2) = prefix.rfind(':') {
            if let Ok(col) = prefix[c2 + 1..].parse::<u32>() {
                let before_col = &prefix[..c2];
                if let Some(c1) = before_col.rfind(':') {
                    if let Ok(line) = before_col[c1 + 1..].parse::<u32>() {
                        let file_raw = &before_col[..c1];
                        if !file_raw.is_empty() && !file_raw.contains('\n') {
                            let file = if file_raw == "<unknown>" {
                                None
                            } else {
                                Some(file_raw.to_string())
                            };
                            let line_opt = if line > 0 { Some(line) } else { None };
                            let col_opt = if line > 0 && col > 0 { Some(col) } else { None };
                            return (file, line_opt, col_opt, rest.to_string());
                        }
                    }
                }
            }
        }

        // Only try the first `: ` as a plain file prefix if it clearly looks like a file path.
        if search == 0 && looks_like_file_prefix(prefix) {
            let file = if prefix == "<unknown>" {
                None
            } else {
                Some(prefix.to_string())
            };
            return (file, None, None, rest.to_string());
        }

        search = split_at + 2;
        if search >= bytes.len() {
            break;
        }
    }
    (None, None, None, s.to_string())
}

fn looks_like_file_prefix(p: &str) -> bool {
    if p.is_empty() || p.contains(' ') {
        return false;
    }
    p == "<unknown>"
        || p == "<stdin>"
        || p.ends_with(".rkt")
        || p.ends_with(".brk")
        || p.ends_with(".c")
        || p.ends_with(".h")
        || p.starts_with('/')
        || p.starts_with("./")
        || p.starts_with("../")
}

fn append_field(slot: &mut Option<String>, val: &str) {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return;
    }
    match slot {
        Some(existing) => {
            existing.push('\n');
            existing.push_str(trimmed);
        }
        None => *slot = Some(trimmed.to_string()),
    }
}

/// Parse a single Bedrock compiler error string into a structured `Diagnostic`.
pub fn from_compiler_error(raw: &str) -> Diagnostic {
    let trimmed = raw.trim();
    let mut lines = trimmed.lines();
    let first = lines.next().unwrap_or("");

    let (pass, after_pass) = if let Some(rest) = first.strip_prefix("bedrock [") {
        if let Some(close) = rest.find("]: ") {
            (Some(rest[..close].to_string()), &rest[close + 3..])
        } else {
            (None, first)
        }
    } else {
        (None, first)
    };

    let (file, line, col, mut message) = split_loc_and_message(after_pass);

    let mut hint: Option<String> = None;
    let mut goal: Option<String> = None;
    let mut counterexample: Option<String> = None;
    let mut facts: Option<String> = None;

    for l in lines {
        if let Some(v) = l.strip_prefix("  fix:") {
            append_field(&mut hint, v);
        } else if let Some(v) = l.strip_prefix("  hint:") {
            append_field(&mut hint, v);
        } else if let Some(v) = l.strip_prefix("  goal:") {
            append_field(&mut goal, v);
        } else if let Some(v) = l.strip_prefix("  counterexample:") {
            append_field(&mut counterexample, v);
        } else if let Some(v) = l.strip_prefix("  facts:") {
            append_field(&mut facts, v);
        } else if !l.is_empty() {
            if !message.is_empty() {
                message.push('\n');
            }
            message.push_str(l);
        }
    }

    Diagnostic {
        severity: Severity::Error,
        pass,
        code: None,
        file,
        line,
        col,
        message,
        hint,
        goal,
        counterexample,
        facts,
    }
}

/// Parse a compiler error string that may contain one or more newline-separated diagnostics
/// (e.g. multiple `bedrock [package]: ...` violations or importer check failures).
pub fn from_compiler_errors(raw: &str) -> Vec<Diagnostic> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut blocks: Vec<String> = Vec::new();
    for line in trimmed.lines() {
        if line.starts_with("bedrock [") && !blocks.is_empty() {
            blocks.push(line.to_string());
        } else if let Some(last) = blocks.last_mut() {
            last.push('\n');
            last.push_str(line);
        } else {
            blocks.push(line.to_string());
        }
    }
    blocks.iter().map(|b| from_compiler_error(b)).collect()
}

pub fn render_error_envelope(err: &str) -> Json {
    let diags = from_compiler_errors(err);
    Json::obj(vec![
        ("ok", Json::Bool(false)),
        (
            "diagnostics",
            Json::arr(diags.iter().map(Diagnostic::to_json).collect()),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_smt_refutation_error() {
        let raw = "bedrock [smt]: /tmp/foo.rkt:14:5: obligation refuted in `f`: slice bounds\n  goal: (< (+ i 5) n)\n  counterexample: i=4, n=8\n  facts: (>= n 8), (<= i (- n 4))\n  hint: check your index bound";
        let d = from_compiler_error(raw);
        assert_eq!(d.severity, Severity::Error);
        assert_eq!(d.pass.as_deref(), Some("smt"));
        assert_eq!(d.file.as_deref(), Some("/tmp/foo.rkt"));
        assert_eq!(d.line, Some(14));
        assert_eq!(d.col, Some(5));
        assert_eq!(d.message, "obligation refuted in `f`: slice bounds");
        assert_eq!(d.goal.as_deref(), Some("(< (+ i 5) n)"));
        assert_eq!(d.counterexample.as_deref(), Some("i=4, n=8"));
        assert_eq!(d.facts.as_deref(), Some("(>= n 8), (<= i (- n 4))"));
        assert_eq!(d.hint.as_deref(), Some("check your index bound"));

        let j = d.to_json();
        assert_eq!(j.get("pass").and_then(Json::as_str), Some("smt"));
        assert_eq!(j.get("line").and_then(Json::as_u64), Some(14));
        assert_eq!(j.get("col").and_then(Json::as_u64), Some(5));
        assert_eq!(j.get("goal").and_then(Json::as_str), Some("(< (+ i 5) n)"));
    }

    #[test]
    fn parse_effects_fix_and_sexpr_and_plain() {
        let eff = "bedrock [effects]: a/b.rkt:7:3: unhandled effect `Err` performed in `f`\n  fix: add `Err` to `#:effects (...)` on `f`";
        let d = from_compiler_error(eff);
        assert_eq!(d.pass.as_deref(), Some("effects"));
        assert_eq!(d.file.as_deref(), Some("a/b.rkt"));
        assert_eq!(d.line, Some(7));
        assert_eq!(d.col, Some(3));
        assert_eq!(
            d.hint.as_deref(),
            Some("add `Err` to `#:effects (...)` on `f`")
        );

        let sexpr = "test.rkt:3:12: unterminated list, expected ')'";
        let d2 = from_compiler_error(sexpr);
        assert_eq!(d2.pass, None);
        assert_eq!(d2.file.as_deref(), Some("test.rkt"));
        assert_eq!(d2.line, Some(3));
        assert_eq!(d2.col, Some(12));
        assert_eq!(d2.message, "unterminated list, expected ')'");

        let plain = "missing input source file";
        let d3 = from_compiler_error(plain);
        assert_eq!(d3.pass, None);
        assert_eq!(d3.file, None);
        assert_eq!(d3.line, None);
        assert_eq!(d3.message, "missing input source file");
    }

    #[test]
    fn parse_multiple_diagnostics() {
        let multi = "bedrock [package]: /a/x.rkt: violation 1\nbedrock [package]: /a/y.rkt: violation 2";
        let ds = from_compiler_errors(multi);
        assert_eq!(ds.len(), 2);
        assert_eq!(ds[0].file.as_deref(), Some("/a/x.rkt"));
        assert_eq!(ds[1].file.as_deref(), Some("/a/y.rkt"));
    }
}
