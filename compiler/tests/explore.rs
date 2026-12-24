//! The exploration commands on a small workspace. Expected output is what the source says, down to
//! the line, so a wrong binding shows up as a wrong or missing use.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    fn new(files: &[(&str, &str)]) -> Workspace {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("bedrock-explore-test-{}-{n}", std::process::id()));
        for (rel, text) in files {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        Workspace(root)
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new(env!("CARGO_BIN_EXE_bedrockc"))
            .args(args)
            .args(["--root", self.0.to_str().unwrap()])
            .output()
            .expect("run bedrockc");
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        if out.status.success() { Ok(text(&out.stdout)) } else { Err(text(&out.stderr)) }
    }

    fn ok(&self, args: &[&str]) -> String {
        self.run(args).unwrap_or_else(|e| panic!("{args:?} failed: {e}"))
    }

    fn has(&self, args: &[&str], lines: &[&str]) {
        let out = self.ok(args);
        for line in lines {
            assert!(out.lines().any(|l| l.trim_start().starts_with(line)), "{args:?} has no line {line:?}:\n{out}");
        }
    }
}

const SHAPES: &str = r#"#lang bedrock
;; Shapes and their areas.
(provide Shape Box Pile NoRoom area grow! add-box pile-len)

(define-effect NoRoom #:abort)
(define-struct Box [w : u64] [h : u64])
(define-struct Pile [boxes : u64] [top : Box] [w : u64])
(define-union Shape
  (Empty)
  (Boxed [b : Box]))

;; The area of a shape.
(define-fn (area [s : (Ref Shape)]) -> u64
  (match s
    [(Empty) 0]
    [(Boxed b) (* (field b w) (field b h))]))

(define-fn (grow! [b : (Mut Box)] [by : u64]) -> Unit
  (let ([area (+ by 1)])
    (set-field! b w (+ (field b w) area))))

(define-fn (add-box [p : (Mut Pile)] [b : Box]) -> Unit
  #:effects (NoRoom)
  (when (> (field p boxes) 9)
    (perform NoRoom))
  (set-field! p boxes (+ (field p boxes) 1))
  (set-field! p top b))

(define-fn (pile-len [p : (Ref Pile)]) -> u64
  (field p boxes))
"#;

const USER: &str = r#"#lang bedrock
(require "../shapes/main.rkt")
(provide total)

(define-fn (total [p : (Mut Pile)] [w : u64]) -> u64
  (handle
    (begin
      (add-box p (Box w (field p w)))
      (area (Boxed (Box 1 (field (field p top) h)))))
    [(NoRoom) 0]))
"#;

fn shapes() -> Workspace {
    Workspace::new(&[
        (
            "shapes/main.rkt",
            "#lang bedrock/package\n(package shapes\n  (description \"Shapes\")\n  (deps)\n  (unsafe none)\n  (exports\n    (from \"shapes.rkt\"\n      Shape Box Pile NoRoom area add-box)))\n",
        ),
        ("shapes/shapes.rkt", SHAPES),
        ("user/main.rkt", "#lang bedrock/package\n(package user\n  (deps shapes)\n  (unsafe none)\n  (exports\n    (from \"user.rkt\"\n      total)))\n"),
        ("user/user.rkt", USER),
    ])
}

#[test]
fn refs_tell_a_local_from_a_definition_of_the_same_name() {
    let ws = shapes();
    // `area` in `grow!` is a local.
    assert_eq!(
        ws.ok(&["refs", "area"]),
        "fn area  shapes/shapes.rkt:13  3 uses in 3 files: 1 call, 2 export\n\
         shapes/main.rkt\n  export 8\nshapes/shapes.rkt\n  export 3\nuser/user.rkt\n  total: call 9\n"
    );
}

#[test]
fn refs_find_the_struct_a_field_belongs_to() {
    let ws = shapes();
    ws.has(&["refs", "Box.w"], &["field Box.w  shapes/shapes.rkt:6  3 uses in 1 file: 2 read, 1 write", "area: read 16", "grow!: read 20; write 20"]);
    ws.has(&["refs", "Pile.w"], &["field Pile.w  shapes/shapes.rkt:7  1 use in 1 file: 1 read", "total: read 8"]);
    ws.has(&["refs", "Pile.boxes", "--kind", "write"], &["add-box: write 26"]);
    assert!(ws.run(&["refs", "Box.w", "--kind", "wrote"]).unwrap_err().contains("there are: call construct"));
}

#[test]
fn a_field_of_an_inline_struct_is_found_through_its_holder() {
    let ws = Workspace::new(&[(
        "p/a.rkt",
        "#lang bedrock\n(define-struct Num #:layout union [i : i64] [f : f64])\n(define-struct Cell [tag : u8] [num : Num #:inline])\n(define-fn (cell-int [c : (Ref Cell)]) -> i64\n  (field c i))\n",
    )]);
    ws.has(&["refs", "Num.i"], &["field Num.i  p/a.rkt:2  1 use in 1 file: 1 read", "cell-int: read 5"]);
    ws.has(&["refs", "Cell.i"], &["field Num.i  p/a.rkt:2"]);
}

#[test]
fn trees_show_how_types_and_effects_connect() {
    let ws = shapes();
    ws.has(
        &["tree", "Shape"],
        &["(Empty)  built 0, matched 1", "(Boxed [b : Box])  built 1, matched 1", "area shapes/shapes.rkt:13", "no other type"],
    );
    ws.has(&["tree", "Box"], &["Pile.top  shapes/shapes.rkt:7", "Shape.Boxed  shapes/shapes.rkt:8"]);
    ws.has(&["tree", "NoRoom"], &["add-box shapes/shapes.rkt:22", "total user/user.rkt:5"]);
}

#[test]
fn calls_are_followed_both_ways() {
    let ws = shapes();
    ws.has(&["callers", "add-box"], &["total  user/user.rkt:8"]);
    ws.has(&["callees", "total"], &["add-box  shapes/shapes.rkt:22", "area  shapes/shapes.rkt:13"]);
}

#[test]
fn def_describes_what_the_code_does() {
    let ws = shapes();
    ws.has(
        &["def", "add-box"],
        &[
            "fn add-box  shapes/shapes.rkt:22-27  exported by its package",
            "(add-box [p : (Mut Pile)] [b : Box]) -> Unit #:effects (NoRoom)",
            "does: may change p; writes Pile.boxes, Pile.top; performs NoRoom",
            "called by: total",
        ],
    );
    ws.has(&["def", "total"], &["does: builds Box, Shape; may change p; handles NoRoom"]);
    ws.has(&["def", "area"], &["The area of a shape."]);
    ws.has(&["def", "shapes.rkt:20"], &["fn grow!  shapes/shapes.rkt:18-20  internal to its package"]);
    ws.has(&["def", "pile-len", "--source"], &["29  (define-fn (pile-len", "30    (field p boxes))"]);
    let missing = ws.run(&["def", "pile-lenn"]).unwrap_err();
    assert!(missing.contains("close names: pile-len"), "{missing}");
}

#[test]
fn a_description_follows_the_code() {
    let ws = shapes();
    fs::write(ws.0.join("shapes/shapes.rkt"), SHAPES.replace("(set-field! p top b)", "(void)")).unwrap();
    ws.has(&["def", "add-box"], &["does: may change p; writes Pile.boxes; performs NoRoom"]);
}

#[test]
fn an_authored_sentence_goes_when_its_code_changes() {
    let ws = shapes();
    let keys = ws.ok(&["verify-index", "--keys"]);
    let key = keys.lines().find(|l| l.ends_with("#pile-len")).unwrap().split('\t').nth(1).unwrap().to_string();
    fs::create_dir_all(ws.0.join("scripts/duplicates")).unwrap();
    // JSONL format with duplicate keys (as produced by `merge=union`) takes the latest entry.
    let text = format!("[\"{key}\",\"Old text.\"]\n[\"{key}\",\"Counts the boxes in a pile.\"]\n");
    fs::write(ws.0.join("scripts/duplicates/descriptions.jsonl"), text).unwrap();
    ws.has(&["def", "pile-len"], &["Counts the boxes in a pile."]);
    // A new local name keeps it, new code does not.
    fs::write(ws.0.join("shapes/shapes.rkt"), SHAPES.replace("[p : (Ref Pile)]) -> u64\n  (field p", "[q : (Ref Pile)]) -> u64\n  (field q")).unwrap();
    ws.has(&["def", "pile-len"], &["Counts the boxes in a pile."]);
    fs::write(ws.0.join("shapes/shapes.rkt"), SHAPES.replace("-> u64\n  (field p boxes)", "-> u64\n  (field p w)")).unwrap();
    assert!(!ws.ok(&["def", "pile-len"]).contains("Counts the boxes"));
}

#[test]
fn the_index_agrees_with_the_compiler() {
    let ws = shapes();
    let entry = ws.0.join("user/user.rkt");
    ws.has(&["verify-index", entry.to_str().unwrap()], &["5 uses in the kernel: 0 missing", "5 uses in the index: 0 not in the kernel"]);
}

#[test]
fn half_written_code_can_be_explored() {
    let ws = shapes();
    let broken = SHAPES.replace("(define-fn (grow! [b : (Mut Box)] [by : u64]) -> Unit\n", "(define-fn (grow! [b : (Mut Box)] [by : u64]) -> Unit\n  (let ([x (((\n");
    fs::write(ws.0.join("shapes/shapes.rkt"), broken).unwrap();
    ws.has(&["callers", "add-box"], &["total  user/user.rkt:8"]);
    ws.has(&["def", "add-box"], &["does: may change p; writes Pile.boxes, Pile.top; performs NoRoom"]);
}

#[test]
fn outline_search_and_graph() {
    let ws = shapes();
    ws.has(&["outline", "shapes.rkt"], &["7+struct Pile  {boxes, top, w}", "13+area  The area of a shape.", "29 pile-len"]);
    assert!(!ws.ok(&["outline", "shapes", "--exports"]).contains("pile-len"));
    let hits = ws.ok(&["search", "surface area of a shape"]);
    assert!(hits.starts_with("fn area  shapes/shapes.rkt:13"), "{hits}");
    // `shapes` cannot use its own user.
    assert!(!ws.ok(&["search", "total", "--from", "shapes"]).contains("fn total"));
    assert_eq!(ws.ok(&["graph"]), "shapes (1 module) -> nothing\nuser (1 module) -> shapes\n");
    ws.has(&["graph", "user", "shapes"], &["user -> shapes", "user uses 6 definitions of shapes: "]);
    ws.has(&["graph", "shapes", "user"], &["shapes does not depend on user"]);
}

const LOOP: &str = "(define-fn (NAME [A : u64] [n : u64]) -> u64
  (loop ([i : u64 0] [sum : u64 0])
    (if (< i n)
        (recur (+ i 1) (+ sum (* A (+ i 7))))
        (if (> sum 100) (- sum 100) sum))))\n";

#[test]
fn copies_are_found_and_the_baseline_allows_them() {
    let copy = |name: &str, a: &str| format!("#lang bedrock\n(provide {name})\n{}", LOOP.replace("NAME", name).replace('A', a));
    let ws = Workspace::new(&[
        ("p/main.rkt", "#lang bedrock/package\n(package p\n  (deps)\n  (unsafe none)\n  (exports (from \"a.rkt\" weigh)))\n"),
        ("p/a.rkt", &copy("weigh", "k")),
        ("p/b.rkt", &copy("measure", "factor")),
        ("p/c.rkt", &copy("tilt", "k").replace("(> sum 100)", "(> sum 99)").replace("(+ i 7)", "(* i n)")),
    ]);
    ws.has(&["similar", "weigh"], &["same code  measure  p/b.rkt:3"]);
    let found = ws.ok(&["similar", "weigh"]);
    assert!(found.contains("% alike  tilt"), "{found}");
    assert!(ws.run(&["similar", "--check"]).unwrap_err().contains("1 group of exact copies"));
    fs::create_dir_all(ws.0.join("scripts/duplicates")).unwrap();
    let baseline = r#"{"intentional": [], "known": [["p/a.rkt#weigh", "p/b.rkt#measure"]]}"#;
    fs::write(ws.0.join("scripts/duplicates/baseline.json"), baseline).unwrap();
    ws.has(&["similar", "--check"], &["no new exact copies among 3 functions"]);
}

#[test]
fn sugar_forms_and_borrow_clauses_are_indexed() {
    let src = r#"#lang bedrock
(provide Item Opt Missing borrow-item unwrap-width try-width try-or-width split-item)

(define-effect Missing #:abort)
(define-struct Item [w : u64] [h : u64])
(define-union Opt #:forall (T)
  (No)
  (Yes [v : T]))

(define-fn (borrow-item [x : (Ref Item)]) -> (Opt (Ref Item))
  #:from (x)
  (Yes x))

(define-fn (unwrap-width [x : (Ref Item)]) -> u64
  (let-else ([(Yes it) (borrow-item x)]) (return 0))
  (if-let ([(Yes inner) (borrow-item it)])
    (field inner w)
    0))

(define-fn (try-width [x : (Ref Item)]) -> (Opt u64)
  (let ([it (try? (borrow-item x))])
    (Yes (field it w))))

(define-fn (try-or-width [x : (Ref Item)]) -> u64
  #:effects (Missing)
  (let ([it (try-or (borrow-item x) Missing)])
    (field it h)))

(define-fn (split-item [x : Item]) -> u64
  (destruct-struct (Item a b) x
    (+ a b)))
"#;
    let ws = Workspace::new(&[("p/m.rkt", src)]);
    let entry = ws.0.join("p/m.rkt");
    ws.has(
        &["verify-index", entry.to_str().unwrap()],
        &["6 uses in the kernel: 0 missing", "6 uses in the index: 0 not in the kernel"],
    );
    ws.has(
        &["def", "borrow-item"],
        &["(borrow-item [x : (Ref Item)]) -> (Opt (Ref Item)) #:from (x)"],
    );
    ws.has(
        &["def", "try-or-width"],
        &["does: performs Missing"],
    );
    ws.has(
        &["refs", "Item.w"],
        &["unwrap-width: read 17", "try-width: read 22"],
    );
    ws.has(
        &["refs", "Item.h"],
        &["try-or-width: read 27"],
    );
    ws.has(
        &["refs", "Missing"],
        &["try-or-width: perform 26; effects 25"],
    );
    ws.has(
        &["refs", "Item", "--kind", "match"],
        &["split-item: match 30"],
    );
}

#[test]
fn def_layout_proofs_and_graph_unsafe() {
    let demo = r#"#lang bedrock
(provide Header Msg check-hdr)

(define-effect BadHdr #:abort)

(define-struct Header #:layout c
  #:invariant (<= len 1024)
  [tag : u8]
  [len : u32]
  [seq : u64])

(define-union Msg
  (Empty)
  (Data [hdr : Header] [code : u32]))

(define-fn (helper [x : u32]) -> u32
  #:inline always
  #:requires (< x 1000)
  #:ensures (= result (+ x 1))
  (+ x 1))

(define-fn (check-hdr [h : (Ref Header)]) -> u32
  #:effects (BadHdr)
  (if (< (field h len) 500)
      (helper (field h len))
      (perform BadHdr)))
"#;
    let ws = Workspace::new(&[
        (
            "safe/main.rkt",
            "#lang bedrock/package\n(package safe\n  (deps)\n  (unsafe none)\n  (exports (from \"demo.rkt\" Header Msg check-hdr)))\n",
        ),
        ("safe/demo.rkt", demo),
        (
            "raw/main.rkt",
            "#lang bedrock/package\n(package raw\n  (deps safe)\n  (unsafe (allow \"ffi.rkt\"))\n  (exports))\n",
        ),
        ("raw/ffi.rkt", "#lang bedrock\n(define-const K : u64 1)\n"),
    ]);

    ws.has(
        &["def", "Header", "--layout", "--no-cache"],
        &[
            "layout: c | size: 16 bytes | align: 8",
            "#:invariant (<= len 1024)",
            "+4    len : u32 (4 B)",
            "+8    seq : u64 (8 B)",
        ],
    );
    ws.has(
        &["def", "Header.len", "--layout", "--proofs", "--no-cache"],
        &["layout: c | size: 16 bytes | align: 8"],
    );
    ws.has(
        &["def", "Msg", "--layout", "--no-cache"],
        &["size: 32 bytes | align: 8 | tag: 1 B", "[0] (Empty)", "[1] (Data "],
    );
    ws.has(
        &["def", "check-hdr", "--proofs", "--no-cache"],
        &["proofs: ", "calls: helper"],
    );
    assert_eq!(ws.ok(&["graph", "--unsafe"]), "raw  unsafe code only in ffi.rkt\n");
}

#[test]
fn half_edited_types_and_cyclic_inline_do_not_panic() {
    let ws = Workspace::new(&[
        (
            "p/unfinished.rkt",
            "#lang bedrock\n\
             (define-struct Incomplete [x :])\n\
             (define-actor Unfinished [s :])\n\
             (define-fn (bare-slice [s : Slice]) -> u64 (slice-at s 0))\n\
             (define-fn (bare-fn [g : Fn]) -> u64 (g 1))\n\
             (define-struct CycA [b : CycB #:inline])\n\
             (define-struct CycB [a : CycA #:inline])\n\
             (define-fn (read-cyc [x : (Ref CycA)]) -> u64 (field x missing))\n",
        ),
    ]);
    ws.has(&["def", "Incomplete"], &["struct Incomplete"]);
    ws.has(&["def", "Unfinished"], &["actor Unfinished"]);
    ws.has(&["def", "bare-slice"], &["fn bare-slice"]);
    ws.has(&["def", "bare-fn"], &["fn bare-fn"]);
    ws.has(&["def", "read-cyc"], &["fn read-cyc"]);
}

#[test]
fn define_test_define_dst_and_query_edge_cases() {
    let ws = Workspace::new(&[
        (
            "p/main.rkt",
            "#lang bedrock/package\n(package p\n  (deps)\n  (unsafe none)\n  (exports (from \"./code.rkt\" is-zero is-root Inner Pair Outer rec outer)))\n",
        ),
        (
            "p/code.rkt",
            "#lang bedrock\n\
             (provide is-zero is-root Inner Pair Outer rec outer)\n\
             (define-fn (is-zero [x : u64]) -> bool (= x 0))\n\
             (define-fn (is-root [id : u64]) -> bool (= id 0))\n\
             (define-struct Inner [x : u64])\n\
             (define-struct Pair #:forall (A B) [a : A] [b : B])\n\
             (define-struct Outer #:invariant (= (sizeof Inner) 8) [pair : (Pair Inner Inner)])\n\
             (define-fn (rec [n : u64]) -> u64 (rec n))\n\
             (define-fn (outer [x : u64]) -> u64 x)\n\
             (define-fn (use-loop) -> u64 (loop #:mut outer ([i : u64 0]) (outer i)))\n\
             (define-test (check-zero [x : u64]) (is-zero x))\n\
             (define-dst (dst-check [x : u64]) (is-root x))\n",
        ),
    ]);

    // Short functions with identical bodies keep distinct search entries.
    ws.has(&["search", "root"], &["fn is-root  p/code.rkt:4"]);
    ws.has(&["search", "zero"], &["fn is-zero  p/code.rkt:3"]);

    // Non-canonical `./code.rkt` in package manifest still exports symbols.
    ws.has(&["def", "is-root"], &["fn is-root  p/code.rkt:4  exported by its package"]);

    // `define-test` and `define-dst` show Kind::Test, non-empty signatures, and callees.
    ws.has(&["def", "check-zero"], &["test check-zero", "(check-zero [x : u64])", "calls: is-zero"]);
    ws.has(&["def", "dst-check"], &["test dst-check", "(dst-check [x : u64])", "calls: is-root"]);
    ws.has(&["outline", "code.rkt"], &["11-test check-zero", "12-test dst-check"]);

    // Self-recursive functions do not print contradictory "no callers" / "calls nothing" lines.
    let callers = ws.ok(&["callers", "rec"]);
    assert!(callers.contains("rec  p/code.rkt:8") && !callers.contains("no callers"), "{callers}");
    let callees = ws.ok(&["callees", "rec"]);
    assert!(callees.contains("rec  p/code.rkt:8") && !callees.contains("calls nothing"), "{callees}");

    // `tree` deduplicates repeated field type references and ignores non-member type refs.
    let inner_tree = ws.ok(&["tree", "Inner"]);
    assert!(inner_tree.contains("Outer.pair  p/code.rkt:7"), "{inner_tree}");
    assert!(!inner_tree.contains("Outer.pair/pair"), "{inner_tree}");

    // `loop #:mut outer` binds `outer` locally rather than calling the top-level `outer`.
    let outer_refs = ws.ok(&["refs", "outer"]);
    assert!(!outer_refs.contains("use-loop"), "{outer_refs}");
}

#[test]
fn verify_index_agrees_with_kernel_on_all_bridge_roots() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut bridges: Vec<String> = vec![
        "sqlite/core_bridge.rkt".into(),
        "sqlite/s3_bridge.rkt".into(),
        "daemon/bridge.rkt".into(),
        "daemon/server_bridge.rkt".into(),
        "raft/bridge.rkt".into(),
    ];
    if let Ok(entries) = std::fs::read_dir(root) {
        let mut extra = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            for name in ["bridge.rkt", "server_bridge.rkt"] {
                if path.join(name).is_file() {
                    let rel = format!("{dir_name}/{name}");
                    if !bridges.contains(&rel) {
                        extra.push(rel);
                    }
                }
            }
        }
        extra.sort();
        bridges.extend(extra);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_bedrockc"))
        .arg("verify-index")
        .args(&bridges)
        .current_dir(root)
        .output()
        .expect("run bedrockc verify-index");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "verify-index failed:\n{stdout}\n{stderr}");
    for b in &bridges {
        assert!(stdout.contains(&format!("=== {b} ===")), "missing bridge {b} in output:\n{stdout}");
    }
}
