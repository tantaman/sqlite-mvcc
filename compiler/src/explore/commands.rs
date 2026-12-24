//! The command line of the exploration commands.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::explore::describe::{clip, count, declared_effects, derived, file_comment, signature, some, summary};
use crate::explore::fingerprint::{content_key, copies, exact_groups, functions, new_copies, similar, Function};
use crate::explore::graph;
use crate::explore::index::{DefId, Kind};
use crate::explore::search::{entries, rank};
use crate::explore::symbol::{find, path_matches, suggestions};
use crate::explore::verify;
use crate::explore::walk::{Ref, Use};
use crate::explore::workspace::{Visibility, Workspace};
use crate::json::Json;

pub const USAGE: &str = "\
Explore Bedrock code (reads the source as it is now; no build or index step):
  def <symbol> [--source] [--layout] [--proofs]
                                what it is, does, calls, and who uses it;
                                --source prints its code; --layout/--proofs run the compiler
  refs <symbol> [--kind k,...]  every use, by file and by the definition it is in
  callers <symbol> [--depth n]  what calls a function, and what calls that
  callees <symbol> [--depth n]  what a function calls, and what those call
  tree <symbol>                 variants and matches of a union, holders of a type,
                                performers and handlers of an effect, senders of an actor
  outline <file|package>        definitions in a file, or modules in a package;
                                --exports lists only what other packages can use
  search \"<text>\" [--from pkg]  definitions by what they do; --from keeps what pkg can use
  similar <function>            functions with the same or nearly the same code
  similar --check               fail on exact copies that scripts/duplicates/baseline.json lacks
  graph [package [package]] [--unsafe]
                                packages and dependencies; with two, how one reaches the other

A <symbol> is a name, Struct.field, package::name, file.rkt:name or file.rkt:LINE.
Long lists are cut and say so; --all shows everything and --limit n sets the cut. --tests includes
tests in outline. --no-cache skips the proof cache for --layout/--proofs. --root <dir> explores
another workspace than the one around this directory.
refs --kind takes: call construct match perform handle send read write init type effects spec
value import export";

const BASELINE: &str = "scripts/duplicates/baseline.json";
/// Lines a list may have before it is cut.
const LINES: usize = 40;

pub fn is_command(s: &str) -> bool {
    matches!(
        s,
        "def" | "refs" | "callers" | "callees" | "tree" | "outline" | "search" | "similar" | "graph" | "verify-index"
    )
}

#[derive(Default)]
struct Options {
    words: Vec<String>,
    source: bool,
    layout: bool,
    proofs: bool,
    no_cache: bool,
    unsafe_only: bool,
    all: bool,
    tests: bool,
    check: bool,
    keys: bool,
    exports: bool,
    depth: Option<usize>,
    limit: Option<usize>,
    from: Option<String>,
    root: Option<String>,
    kinds: Vec<String>,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().cloned().ok_or(format!("{arg} needs a value"));
        let number = |v: String| v.parse::<usize>().ok().filter(|n| *n > 0).ok_or(format!("{arg} needs a positive number"));
        match arg.as_str() {
            "--source" => o.source = true,
            "--layout" => o.layout = true,
            "--proofs" => o.proofs = true,
            "--no-cache" => o.no_cache = true,
            "--unsafe" => o.unsafe_only = true,
            "--all" => o.all = true,
            "--tests" => o.tests = true,
            "--check" => o.check = true,
            "--keys" => o.keys = true,
            "--exports" => o.exports = true,
            "--depth" => o.depth = Some(number(value()?)?),
            "--limit" => o.limit = Some(number(value()?)?),
            "--from" => o.from = Some(value()?),
            "--root" => o.root = Some(value()?),
            "--kind" => {
                o.kinds = value()?.split(',').map(str::to_string).collect();
                if let Some(bad) = o.kinds.iter().find(|k| Use::ALL.iter().all(|u| u.label() != *k)) {
                    let known: Vec<&str> = Use::ALL.iter().map(|u| u.label()).collect();
                    return Err(format!("no kind of use called {bad}; there are: {}", known.join(" ")));
                }
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}\n\n{USAGE}")),
            _ => o.words.push(arg.clone()),
        }
    }
    Ok(o)
}

pub fn run(args: &[String]) -> Result<(), String> {
    let command = args[0].as_str();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        out!("{USAGE}");
        return Ok(());
    }
    let o = parse(&args[1..])?;
    let root = match &o.root {
        Some(root) => PathBuf::from(root),
        None => workspace_root(&std::env::current_dir().map_err(|e| e.to_string())?),
    };
    let ws = Workspace::load(&root)?;
    let word = || o.words.first().map(String::as_str).ok_or(format!("{command} needs an argument\n\n{USAGE}"));
    match command {
        "def" => each_symbol(&ws, word()?, |id| def(&ws, id, &o)),
        "refs" => refs(&ws, word()?, &o),
        "callers" | "callees" => {
            let up = command == "callers";
            each_symbol(&ws, word()?, |id| call_tree(&ws, id, up, &o))
        }
        "tree" => each_symbol(&ws, word()?, |id| tree(&ws, id, &o)),
        "outline" => outline(&ws, word()?, &o),
        "search" => {
            word()?;
            search(&ws, &o.words.join(" "), &o)
        }
        "similar" if o.check => check_copies(&ws),
        "similar" => {
            let funcs = functions(&ws.index);
            each_symbol(&ws, word()?, |id| show_similar(&ws, &funcs, id, &o))
        }
        "graph" => {
            let names = o.words.iter().map(|w| package_name(&ws, w)).collect::<Result<Vec<_>, _>>()?;
            match &names[..] {
                [] if o.unsafe_only => graph::unsafe_packages(&ws),
                [] => graph::overview(&ws),
                [p] => graph::package(&ws, p),
                [from, to, ..] => graph::between(&ws, from, to),
            }
            Ok(())
        }
        _ if o.keys => {
            // For `scripts/duplicates/compiler.test.mjs`, which compares these with the scripts' own.
            let funcs = functions(&ws.index);
            for f in &funcs {
                out!("key\t{}\t{}", content_key(&ws.index, f), f.id);
            }
            for group in exact_groups(&funcs, &copies(&ws.index, &funcs)) {
                out!("same\t{}", group.join("\t"));
            }
            Ok(())
        }
        _ => {
            word()?;
            let mut errs = Vec::new();
            for entry in &o.words {
                if o.words.len() > 1 {
                    out!("=== {entry} ===");
                }
                if let Err(e) = verify::run(&ws.index, &ws.uses, Path::new(entry)) {
                    errs.push(format!("{entry}: {e}"));
                }
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(errs.join("\n"))
            }
        }
    }
}

/// The nearest directory above that holds the `bedrock` collection or is a git checkout.
fn workspace_root(from: &Path) -> PathBuf {
    let is_root = |d: &&Path| d.join("bedrock/main.rkt").is_file() || d.join(".git").exists();
    from.ancestors().find(is_root).unwrap_or(from).to_path_buf()
}

/// A list that is cut after `LINES` lines unless all of it was asked for.
struct Lines {
    left: usize,
    printed: usize,
    cut: usize,
}

impl Lines {
    fn new(o: &Options) -> Lines {
        Self::with_limit(if o.all { usize::MAX } else { o.limit.unwrap_or(LINES) })
    }

    fn with_limit(left: usize) -> Lines {
        Lines { left, printed: 0, cut: 0 }
    }

    fn print(&mut self, line: &str) {
        if self.left == 0 {
            self.cut += 1;
        } else {
            self.left -= 1;
            self.printed += 1;
            out!("{line}");
        }
    }

    fn end(self) {
        if self.cut > 0 {
            out!("… {} (--all shows them)", count(self.cut, "more line"));
        }
    }
}

fn package_name(ws: &Workspace, name: &str) -> Result<String, String> {
    let name = name.trim_end_matches('/');
    if ws.index.packages.contains_key(name) {
        return Ok(name.to_string());
    }
    let mut known: Vec<&str> = ws.index.packages.keys().map(String::as_str).collect();
    known.sort();
    Err(format!("no package {name}; packages are: {}", known.join(" ")))
}

fn heading(ws: &Workspace, id: DefId) -> String {
    format!("{} {}  {}", ws.index.defs[id].kind.label(), ws.index.display_name(id), ws.place(id))
}

fn not_found(ws: &Workspace, symbol: &str) -> String {
    match suggestions(ws, symbol) {
        near if near.is_empty() => format!("no definition of {symbol}; try: lang-maker search \"<what it does>\""),
        near => format!("no definition of {symbol}; close names: {}", near.join(" ")),
    }
}

/// Run `show` on what a symbol means. When many definitions share the name, list them instead.
fn each_symbol(ws: &Workspace, symbol: &str, mut show: impl FnMut(DefId) -> Result<(), String>) -> Result<(), String> {
    let mut found = find(&ws.index, symbol);
    if found.is_empty() {
        return Err(not_found(ws, symbol));
    }
    // Definitions outside tests come first. A test's own copy is only named, not shown.
    let mut in_tests = Vec::new();
    if !ws.index.def_file(found[0]).is_test {
        (found, in_tests) = found.into_iter().partition(|id| !ws.index.def_file(*id).is_test);
    }
    if found.len() > 3 {
        list_choices(ws, symbol, &found);
        return Ok(());
    }
    for (i, id) in found.iter().enumerate() {
        if i > 0 {
            out!();
        }
        show(*id)?;
    }
    if !in_tests.is_empty() {
        let places: Vec<String> = in_tests.iter().map(|id| ws.place(*id)).collect();
        out!("\n(also defined in tests: {})", some(&places, 3));
    }
    Ok(())
}

fn list_choices(ws: &Workspace, symbol: &str, found: &[DefId]) {
    out!("{} definitions of {symbol}; name one as file.rkt:name or Struct.field:", found.len());
    for id in found.iter().take(LINES) {
        out!("  {}  {}", heading(ws, *id), count(ws.uses_of(*id).count(), "use"));
    }
    if found.len() > LINES {
        out!("  … {} more", found.len() - LINES);
    }
}

// ---- def ---------------------------------------------------------------------------------------

fn def(ws: &Workspace, id: DefId, o: &Options) -> Result<(), String> {
    let (index, def) = (&ws.index, &ws.index.defs[id]);
    let f = index.def_file(id);
    let (from, to) = ws.lines(id);
    let who = match ws.visibility(id) {
        Visibility::Everyone => "exported by its package",
        Visibility::Package => "internal to its package",
        Visibility::File => "private to its file",
    };
    let at = if from == to { from.to_string() } else { format!("{from}-{to}") };
    out!("{} {}  {}:{at}  {who}", def.kind.label(), index.display_name(id), f.rel);
    let is_code = def.kind.is_callable() || matches!(def.kind, Kind::Message | Kind::Test);
    if is_code {
        out!("  {}", signature(index, id));
    }
    let text = summary(ws, id);
    if !text.is_empty() {
        out!("  {}", clip(&text, 600));
    }
    if def.kind == Kind::Generated {
        out!("  written by a macro: {}", clip(&f.flat(def.from, def.to), 200));
    }
    if is_code {
        let does = derived(ws, id, 0);
        if !does.is_empty() {
            out!("  does: {does}");
        }
        let calls: Vec<String> = ws.callees(id).iter().map(|c| index.defs[*c].name.to_string()).collect();
        if !calls.is_empty() {
            out!("  calls: {}", some(&calls, if o.all { usize::MAX } else { 15 }));
        }
        let callers: Vec<String> = ws.callers(id).iter().map(|(c, _)| index.display_name(*c)).collect();
        if !callers.is_empty() {
            out!("  called by: {}", some(&callers, if o.all { usize::MAX } else { 8 }));
        }
    } else {
        out!("  {}", use_counts(ws.uses_of(id)));
    }
    if o.layout || o.proofs {
        let target = match def.parent {
            Some(parent) if o.layout && index.defs[parent].kind.is_type() => index.defs[parent].name,
            _ => def.name,
        };
        let extra = crate::inspect::inspect_symbol(&f.abs, target, o.layout, o.proofs, !o.no_cache)?;
        for line in extra.lines() {
            out!("{line}");
        }
    }
    // The source of a type is the shortest account of it (unless --layout already laid it out).
    // That of a macro is Racket code.
    if o.source || (!o.layout && !(is_code || matches!(def.kind, Kind::Macro | Kind::Other | Kind::Generated))) {
        let shown = if o.source || o.all { to } else { to.min(from + LINES - 1) };
        for line in from..=shown {
            out!("{line:5}  {}", f.line_text(line));
        }
        if shown < to {
            out!("… {} (--source shows them)", count(to - shown, "more line"));
        }
    }
    Ok(())
}

/// `23 uses in 9 files: 18 call, 3 construct, 2 import`
fn use_counts<'a>(uses: impl Iterator<Item = &'a Ref>) -> String {
    let (mut files, mut kinds, mut n) = (BTreeSet::new(), BTreeMap::<Use, usize>::new(), 0);
    for r in uses {
        files.insert(r.file);
        *kinds.entry(r.how).or_default() += 1;
        n += 1;
    }
    let kinds: Vec<String> = kinds.iter().map(|(k, n)| format!("{n} {}", k.label())).collect();
    match n {
        0 => "no uses".to_string(),
        _ => format!("{} in {}: {}", count(n, "use"), count(files.len(), "file"), kinds.join(", ")),
    }
}

// ---- refs --------------------------------------------------------------------------------------

/// Uses of a definition; for a union, uses of its variants too.
fn all_uses(ws: &Workspace, id: DefId) -> Vec<&Ref> {
    let mut out: Vec<&Ref> = ws.uses_of(id).collect();
    if ws.index.defs[id].kind == Kind::Union {
        out.extend(ws.index.children(id).flat_map(|v| ws.uses_of(v)));
        out.sort_by_key(|r| (r.file, r.tok));
    }
    out
}

fn refs(ws: &Workspace, symbol: &str, o: &Options) -> Result<(), String> {
    if find(&ws.index, symbol).is_empty() {
        return mentions(ws, symbol, o);
    }
    each_symbol(ws, symbol, |id| {
        let kind = ws.index.defs[id].kind;
        let mut uses = all_uses(ws, id);
        if !o.kinds.is_empty() {
            uses.retain(|r| o.kinds.iter().any(|k| k == r.how.label()));
        }
        out!("{}  {}", heading(ws, id), use_counts(uses.iter().copied()));
        let doubtful = uses.iter().filter(|r| !r.certain).count();
        if doubtful > 0 {
            out!("  {doubtful} marked ? were matched by name alone and may mean something else");
        }
        print_uses(ws, &uses, o);
        if matches!(kind, Kind::ExportC | Kind::ImportC) {
            outside_uses(ws, c_symbol_name(ws, id), o);
        }
        Ok(())
    })
}

/// One line for each definition that has uses, under its file. Tests come last.
fn print_uses(ws: &Workspace, uses: &[&Ref], o: &Options) {
    let mut lines = Lines::new(o);
    let mut groups: BTreeMap<(bool, usize), BTreeMap<Option<DefId>, Vec<&Ref>>> = BTreeMap::new();
    for r in uses {
        groups.entry((ws.index.files[r.file].is_test, r.file)).or_default().entry(r.within).or_default().push(r);
    }
    for ((_, file), by_def) in groups {
        let f = &ws.index.files[file];
        lines.print(&f.rel);
        for (within, refs) in by_def {
            let mut kinds: BTreeMap<Use, Vec<String>> = BTreeMap::new();
            for r in refs {
                let at = format!("{}{}", f.line(r.tok), if r.certain { "" } else { "?" });
                let list = kinds.entry(r.how).or_default();
                if list.last() != Some(&at) {
                    list.push(at);
                }
            }
            let kinds: Vec<String> = kinds.iter().map(|(k, at)| format!("{} {}", k.label(), some(at, 12))).collect();
            let name = within.map_or(String::new(), |id| format!("{}: ", ws.index.display_name(id)));
            lines.print(&format!("  {name}{}", kinds.join("; ")));
        }
    }
    lines.end();
}

/// Places a name appears that no definition explains, such as a built-in effect or a name that
/// only a macro knows.
fn mentions(ws: &Workspace, name: &str, o: &Options) -> Result<(), String> {
    let mut lines = Lines::new(o);
    let mut n = 0;
    for (file, f) in ws.index.files.iter().enumerate() {
        let at: Vec<u32> = (0..f.code.len() as u32).filter(|t| f.text(*t) == name).collect();
        if at.is_empty() || !f.is_bedrock() {
            continue;
        }
        if n == 0 {
            out!("no definition of {name} in the source, but the name appears here:");
        }
        n += at.len();
        let mut within: BTreeMap<Option<DefId>, Vec<String>> = BTreeMap::new();
        for tok in at {
            let holds = |id: &DefId| {
                let d = &ws.index.defs[*id];
                d.parent.is_none() && d.kind != Kind::Generated && (d.from..=d.to).contains(&tok)
            };
            let id = ws.index.in_file[file].iter().copied().find(holds);
            within.entry(id).or_default().push(f.line(tok).to_string());
        }
        lines.print(&f.rel);
        for (id, at) in within {
            let name = id.map_or(String::new(), |id| format!("{}: ", ws.index.display_name(id)));
            lines.print(&format!("  {name}{}", some(&at, 12)));
        }
    }
    lines.end();
    if n == 0 { Err(not_found(ws, name)) } else { Ok(()) }
}

/// The C symbol name for an `export-c` or `import-c` definition (honoring `#:c-name`).
fn c_symbol_name(ws: &Workspace, id: DefId) -> &str {
    let def = &ws.index.defs[id];
    if def.kind == Kind::ImportC {
        let f = ws.index.def_file(id);
        let kids = &ws.index.def_form(id).kids;
        if let Some(i) = kids.iter().position(|k| f.sym(k) == Some("#:c-name")) {
            if let Some(s) = kids.get(i + 1).and_then(|k| f.sym(k)) {
                return s.trim_matches('"');
            }
        }
    }
    def.name
}

/// Where other languages mention a C symbol.
fn outside_uses(ws: &Workspace, name: &str, o: &Options) {
    let globs = ["*.c", "*.h", "*.cc", "*.cpp", "*.rs", "*.js", "*.mjs", "*.ts", "*.mts", "*.py", "*.swift", "*.go"];
    let found = Command::new("git")
        .args(["grep", "--untracked", "-nwF", "-e", name, "--"])
        .args(globs)
        .current_dir(&ws.index.root)
        .output();
    let Ok(found) = found else { return };
    let mut by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in String::from_utf8_lossy(&found.stdout).lines() {
        let mut parts = line.splitn(3, ':');
        if let (Some(file), Some(at)) = (parts.next(), parts.next()) {
            by_file.entry(file.to_string()).or_default().push(at.to_string());
        }
    }
    if by_file.is_empty() {
        return;
    }
    out!("mentioned in other languages:");
    let mut lines = Lines::new(o);
    for (file, at) in by_file {
        lines.print(&format!("  {file}: {}", some(&at, 12)));
    }
    lines.end();
}

// ---- callers, callees --------------------------------------------------------------------------

fn call_tree(ws: &Workspace, id: DefId, up: bool, o: &Options) -> Result<(), String> {
    out!("{}", heading(ws, id));
    let mut lines = Lines::new(o);
    let mut seen = HashSet::from([id]);
    let depth = o.depth.unwrap_or(1);
    call_level(ws, id, up, depth, "  ", &mut seen, &mut lines);
    if lines.printed == 0 && lines.cut == 0 {
        out!("  {}", if up { "no callers" } else { "calls nothing defined in this workspace" });
    }
    lines.end();
    Ok(())
}

fn call_level(ws: &Workspace, id: DefId, up: bool, depth: usize, indent: &str, seen: &mut HashSet<DefId>, lines: &mut Lines) {
    let next: Vec<(DefId, String)> = if up {
        let at = |refs: &[&Ref]| {
            let f = &ws.index.files[refs[0].file];
            let at: Vec<String> = refs.iter().map(|r| f.line(r.tok).to_string()).collect();
            format!("{}:{}", f.rel, some(&at, 6).replace(", ", ","))
        };
        ws.callers(id).iter().map(|(c, refs)| (*c, at(refs))).collect()
    } else {
        ws.callees(id).into_iter().map(|c| (c, ws.place(c))).collect()
    };
    for (other, place) in next {
        let first = seen.insert(other);
        let more = if first || depth == 1 || other == id { "" } else { "  (shown above)" };
        lines.print(&format!("{indent}{}  {place}{more}", ws.index.display_name(other)));
        if first && depth > 1 {
            call_level(ws, other, up, depth - 1, &format!("{indent}  "), seen, lines);
        }
    }
}

// ---- tree --------------------------------------------------------------------------------------

fn tree(ws: &Workspace, id: DefId, o: &Options) -> Result<(), String> {
    let (index, def) = (&ws.index, &ws.index.defs[id]);
    let times = |id: DefId, how: &[Use]| ws.uses_of(id).filter(|r| how.contains(&r.how)).count();
    let limit = if o.all { usize::MAX } else { 12 };
    let within = |how: &[Use], ids: &[DefId]| {
        let mut out: Vec<String> = Vec::new();
        for r in ids.iter().flat_map(|id| ws.uses_of(*id)).filter(|r| how.contains(&r.how)) {
            if let Some(w) = r.within {
                let name = format!("{} {}", index.display_name(w), ws.place(w));
                if !index.files[r.file].is_test && !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        out
    };
    let say = |label: &str, names: Vec<String>| {
        if !names.is_empty() {
            out!("  {label} ({}):", names.len());
            let mut lines = Lines::with_limit(limit);
            names.iter().for_each(|n| lines.print(&format!("    {n}")));
            lines.end();
        }
    };
    match def.kind {
        Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC => {
            out!("callers:");
            call_tree(ws, id, true, o)?;
            out!("callees:");
            return call_tree(ws, id, false, o);
        }
        Kind::Field | Kind::Variant | Kind::Message => return tree(ws, def.parent.unwrap_or(id), o),
        _ => out!("{}", heading(ws, id)),
    }
    let children: Vec<DefId> = index.children(id).collect();
    match def.kind {
        Kind::Union => {
            for v in &children {
                let (built, matched) = (times(*v, &[Use::Construct, Use::Value]), times(*v, &[Use::Match]));
                out!("  {}  built {built}, matched {matched}", signature(index, *v));
            }
            say("matched in", within(&[Use::Match], &children));
        }
        Kind::Struct => {
            for field in &children {
                let (reads, writes) = (times(*field, &[Use::Read]), times(*field, &[Use::Write]));
                out!("  {}  read {reads}, written {writes}", signature(index, *field));
            }
            say("built in", within(&[Use::Construct], &[id]));
        }
        Kind::Effect => {
            out!("  {}", signature(index, id));
            say("performed in", within(&[Use::Perform], &[id]));
            say("handled in", within(&[Use::Handle], &[id]));
            let passes = |d: &DefId| declared_effects(ws, *d).contains(&id) && ws.facts(*d).is_none_or(|f| !f.performs.contains(&id));
            out!("  passed on by {}", count((0..index.defs.len()).filter(passes).count(), "function"));
        }
        Kind::Actor => {
            out!("  state: {}", signature(index, id));
            for m in children.iter().filter(|c| index.defs[**c].kind == Kind::Message) {
                out!("  {}", signature(index, *m));
                say("sent in", within(&[Use::Send], &[*m]));
            }
        }
        _ => out!("  {}", use_counts(ws.uses_of(id))),
    }
    if def.kind.is_type() {
        let mut lines = Lines::new(o);
        let mut seen = HashSet::from([id]);
        out!("  held by:");
        holders(ws, id, o.depth.unwrap_or(2), "    ", &mut seen, &mut lines);
        lines.end();
        if seen.len() == 1 {
            out!("    no other type");
        }
    }
    Ok(())
}

/// Types with a field or variant of this type, and the types that hold those.
fn holders(ws: &Workspace, id: DefId, depth: usize, indent: &str, seen: &mut HashSet<DefId>, lines: &mut Lines) {
    let index = &ws.index;
    let mut by_type: BTreeMap<DefId, Vec<&str>> = BTreeMap::new();
    for r in ws.uses_of(id).filter(|r| r.how == Use::Type) {
        let Some(within) = r.within.filter(|w| *w != id) else { continue };
        if !index.defs[within].kind.is_type() && index.defs[within].kind != Kind::Actor {
            continue;
        }
        let member = index.children(within).find(|c| (index.defs[*c].from..=index.defs[*c].to).contains(&r.tok));
        if let Some(m) = member {
            let list = by_type.entry(within).or_default();
            let name = index.defs[m].name;
            if !list.contains(&name) {
                list.push(name);
            }
        }
    }
    for (owner, members) in by_type {
        let first = seen.insert(owner);
        lines.print(&format!("{indent}{}.{}  {}", index.defs[owner].name, members.join("/"), ws.place(owner)));
        if first && depth > 1 {
            holders(ws, owner, depth - 1, &format!("{indent}  "), seen, lines);
        }
    }
}

// ---- outline -----------------------------------------------------------------------------------

fn outline(ws: &Workspace, what: &str, o: &Options) -> Result<(), String> {
    let index = &ws.index;
    let files: Vec<usize> = (0..index.files.len()).filter(|i| path_matches(&index.files[*i].rel, what)).collect();
    match &files[..] {
        [file] => outline_file(ws, *file, o),
        [] => {
            let dir = what.trim_start_matches("./").trim_end_matches('/');
            let inside = |rel: &str| rel.strip_prefix(dir).is_some_and(|r| r.starts_with('/'));
            let mut files: Vec<usize> = (0..index.files.len())
                .filter(|i| (index.files[*i].package.as_deref() == Some(dir) || inside(&index.files[*i].rel)) && (o.tests || !index.files[*i].is_test))
                .collect();
            if files.is_empty() {
                return Err(format!("no file, directory or package {what}"));
            }
            files.sort_by_key(|i| &index.files[*i].rel);
            let mut lines = Lines::with_limit(if o.all { usize::MAX } else { o.limit.unwrap_or(2 * LINES) });
            for i in files {
                let f = &index.files[i];
                if o.exports {
                    if index.in_file[i].iter().any(|d| ws.visibility(*d) == Visibility::Everyone) {
                        lines.print(&f.rel);
                        outline_defs(ws, i, "", o, &mut lines);
                    }
                    continue;
                }
                let n = index.in_file[i].iter().filter(|d| index.defs[**d].parent.is_none()).count();
                lines.print(&format!("{} ({}, {} lines)  {}", f.rel, count(n, "definition"), f.src.lines().count(), clip(&file_comment(f), 160)));
            }
            lines.end();
        }
        many => {
            let names: Vec<String> = many.iter().map(|i| index.files[*i].rel.clone()).collect();
            return Err(format!("{what} could be: {}", names.join(" ")));
        }
    }
    Ok(())
}

fn outline_file(ws: &Workspace, file: usize, o: &Options) {
    let index = &ws.index;
    let f = &index.files[file];
    out!("{}  {} lines  {}", f.rel, f.src.lines().count(), clip(&file_comment(f), 300));
    out!("(+ exported by the package, - private to the file; functions unless a kind is given)");
    let mut lines = Lines::with_limit(if o.all { usize::MAX } else { o.limit.unwrap_or(4 * LINES) });
    outline_defs(ws, file, "", o, &mut lines);
    lines.end();
}

/// A line for each definition: what it is for, or its shape when nothing says that.
fn outline_defs(ws: &Workspace, file: usize, indent: &str, o: &Options, lines: &mut Lines) {
    let index = &ws.index;
    for id in index.in_file[file].iter().copied() {
        let def = &index.defs[id];
        // Fields and variants show in the line of the type that has them.
        if def.parent.is_some() && def.kind != Kind::Message || (o.exports && ws.visibility(id) != Visibility::Everyone) {
            continue;
        }
        let mark = match ws.visibility(id) {
            Visibility::Everyone => '+',
            Visibility::Package => ' ',
            Visibility::File => '-',
        };
        let kind = if def.kind == Kind::Fn { String::new() } else { format!("{} ", def.kind.label()) };
        let members: Vec<String> = index.children(id).map(|c| index.defs[c].name.to_string()).collect();
        let about = match def.kind {
            Kind::Struct | Kind::Union | Kind::Actor => format!("{{{}}}", some(&members, 12)),
            Kind::Const | Kind::Static | Kind::Effect | Kind::Message => signature(index, id),
            _ => summary(ws, id),
        };
        let about = if o.all { about } else { clip(&about, 110) };
        lines.print(&format!("{indent}{:5}{mark}{kind}{}  {about}", index.def_line(id), def.name).trim_end());
    }
}

// ---- search, similar ---------------------------------------------------------------------------

fn search(ws: &Workspace, text: &str, o: &Options) -> Result<(), String> {
    let from = o.from.as_deref().map(|p| package_name(ws, p)).transpose()?;
    let reach = from.as_deref().map(|p| graph::cone(ws, p));
    let usable = |id: DefId| {
        let package = ws.index.def_file(id).package.as_deref().unwrap_or("");
        match (&from, &reach) {
            (Some(from), Some(reach)) => package == from || reach.contains(package),
            _ => true,
        }
    };
    let entries = entries(ws, &functions(&ws.index), usable);
    let hits = rank(ws, &entries, text);
    if hits.is_empty() {
        out!("nothing matches");
    }
    for (entry, _) in hits.iter().take(o.limit.unwrap_or(8)) {
        let id = entry.def;
        let mut notes = Vec::new();
        match ws.visibility(id) {
            Visibility::File => notes.push("private to its file".to_string()),
            // Only worth saying to a reader outside the package.
            Visibility::Package if from.as_deref() != ws.index.def_file(id).package.as_deref() => {
                notes.push("internal to its package".to_string());
            }
            _ => {}
        }
        if entry.copies > 1 {
            notes.push(format!("{} copies", entry.copies));
        }
        let notes = if notes.is_empty() { String::new() } else { format!("  [{}]", notes.join(", ")) };
        out!("{}{notes}", heading(ws, id));
        if ws.index.defs[id].kind.is_callable() {
            out!("  {}", clip(&signature(&ws.index, id), 240));
        }
        let text = summary(ws, id);
        if !text.is_empty() {
            out!("  {}", clip(&text, 200));
        }
    }
    Ok(())
}

fn show_similar(ws: &Workspace, funcs: &[Function], id: DefId, o: &Options) -> Result<(), String> {
    out!("{}", heading(ws, id));
    let Some(of) = funcs.iter().position(|f| f.def == id) else {
        return Err("only functions outside tests are compared".to_string());
    };
    let found = similar(&ws.index, funcs, &copies(&ws.index, funcs), of, 0.35);
    if found.is_empty() {
        out!("  nothing similar");
    }
    let mut lines = Lines::with_limit(if o.all { usize::MAX } else { o.limit.unwrap_or(10) });
    for s in found {
        let how = if s.same_code { "same code".to_string() } else { format!("{:.0}% alike", s.score * 100.0) };
        let other = funcs[s.func].def;
        lines.print(&format!("  {how}  {}  {}", ws.index.defs[other].name, ws.place(other)));
    }
    lines.end();
    Ok(())
}

fn check_copies(ws: &Workspace) -> Result<(), String> {
    let funcs = functions(&ws.index);
    let copies = copies(&ws.index, &funcs);
    let baseline = match std::fs::read_to_string(ws.index.root.join(BASELINE)) {
        Ok(text) => Json::parse(&text).map_err(|e| format!("{BASELINE}: {e}"))?,
        Err(_) => Json::Object(Vec::new()),
    };
    let new = new_copies(&funcs, &copies, &baseline);
    if new.is_empty() {
        out!("no new exact copies among {} functions", funcs.len());
        return Ok(());
    }
    let place = |id: &String| funcs.iter().find(|f| f.id == *id).map_or(String::new(), |f| ws.place(f.def));
    for (group, fresh) in &new {
        out!();
        for id in group {
            let name = id.split_once('#').map_or("", |(_, n)| n);
            out!("  {} {} {name}", if fresh.contains(id) { '+' } else { ' ' }, place(id));
        }
    }
    Err(format!(
        "{} of exact copies not in {BASELINE}. Call one shared function instead of those marked +, or add the \
         group to \"intentional\" there with a reason.",
        count(new.len(), "group")
    ))
}

