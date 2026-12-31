use super::*;
use IxBinOp::*;
use IxCmpOp::*;

const W: u32 = 3;
fn var(name: &str) -> Ix {
    Ix::Var(name.into(), W, false)
}
fn lit(i: i128) -> Ix {
    Ix::Lit(i, W)
}
fn op(kind: IxBinOp, x: &Ix, y: &Ix) -> Ix {
    Ix::BinOp(kind, Box::new(x.clone()), Box::new(y.clone()), W)
}
fn cmp(kind: IxCmpOp, x: &Ix, y: &Ix) -> Ip {
    Ip::Cmp(kind, x.clone(), y.clone(), false)
}

// Every valuation of the three-bit variables is cheap to check concretely.
// Each negative test must also have a real counterexample.
fn check(facts: &[Ip], goal: Ip, expected: bool) {
    let index = FactIndex::build(facts);
    assert_eq!(
        index.is_implied(&goal, 0),
        expected,
        "proof of {goal} from {facts:?}"
    );
    let mut vars = HashSet::new();
    goal.collect_vars(&mut vars);
    for f in facts {
        f.collect_vars(&mut vars);
    }
    let mut witnesses = 0;
    let mut holds = true;
    for bits in 0..1_u32 << (W * vars.len() as u32) {
        let env = vars
            .iter()
            .enumerate()
            .map(|(i, v)| {
                (
                    v.clone(),
                    lit(((bits >> (i as u32 * W)) & ((1 << W) - 1)) as i128),
                )
            })
            .collect();
        if facts
            .iter()
            .all(|p| eval_const_ip(&p.subst_ix(&env)).unwrap())
        {
            witnesses += 1;
            holds &= eval_const_ip(&goal.subst_ix(&env)).unwrap();
        }
    }
    assert!(witnesses > 0);
    assert_eq!(holds, expected, "concrete check of {goal} from {facts:?}");
}

#[test]
fn unsigned_steps_and_gaps() {
    let (i, j, n) = (var("i"), var("j"), var("n"));
    let (i1, j1, j2) = (
        op(Add, &i, &lit(1)),
        op(Add, &j, &lit(1)),
        op(Add, &j, &lit(2)),
    );
    let avail = op(Sub, &n, &j);
    let facts = [cmp(Le, &i, &j), cmp(Le, &j, &n), cmp(Ge, &avail, &lit(3))];
    check(&facts, cmp(Le, &i1, &j2), true);
    check(&facts[..2], cmp(Le, &i1, &j2), false);
    check(&facts, cmp(Le, &j2, &op(Sub, &n, &lit(1))), true);
    check(&facts, cmp(Lt, &j2, &op(Sub, &n, &lit(1))), false);
    check(&facts[2..], cmp(Lt, &j2, &n), false);
    check(
        &[
            cmp(Ne, &avail, &lit(0)),
            cmp(Ne, &avail, &lit(1)),
            cmp(Le, &j, &n),
        ],
        cmp(Lt, &j1, &n),
        true,
    );
    check(
        &[cmp(Ne, &avail, &lit(1)), cmp(Le, &j, &n)],
        cmp(Lt, &j1, &n),
        false,
    );
    check(
        &[Ip::Cmp(Lt, j.clone(), n.clone(), true)],
        cmp(Le, &j1, &n),
        false,
    );
    let vector = [cmp(Le, &j, &op(Sub, &n, &lit(2))), cmp(Ge, &n, &lit(2))];
    check(&vector, cmp(Le, &j2, &n), true);
    check(&vector[..1], cmp(Le, &j2, &n), false);
    check(&[cmp(Lt, &j, &Ix::Lit(9, 4))], cmp(Ge, &j1, &j), false);
}

#[test]
fn remaining_slice_after_a_fixed_prefix() {
    let (i, n) = (var("i"), var("n"));
    let start = op(Add, &i, &lit(2));
    let remaining = op(Sub, &n, &start);
    let facts = [cmp(Le, &i, &n), cmp(Ge, &op(Sub, &n, &i), &lit(5))];
    check(&facts, cmp(Ge, &remaining, &lit(3)), true);
    check(&facts, cmp(Gt, &remaining, &lit(3)), false);
    check(&facts[..1], cmp(Ge, &remaining, &lit(3)), false);
    let index = FactIndex::build(&facts);
    assert!(!index.room(&start, &n, 6));
    assert!(!index.room(&start, &n, u128::MAX));
    assert!(!FactIndex::build(&facts[1..]).room(&start, &n, 3));
}

#[test]
fn sub_slices_and_search() {
    let (i, j, n, x) = (var("i"), var("j"), var("n"), var("x"));
    let len = op(Sub, &j, &i);
    let remaining = op(Sub, &n, &i);
    let facts = [cmp(Eq, &x, &len), cmp(Le, &j, &n), cmp(Le, &i, &j)];
    check(&facts, cmp(Le, &x, &remaining), true);
    check(&facts[..2], cmp(Le, &x, &remaining), false);
    let mid = op(Add, &i, &op(LShr, &len, &lit(1)));
    let search = [cmp(Eq, &x, &mid), cmp(Le, &j, &n), cmp(Lt, &i, &j)];
    check(&search, cmp(Lt, &x, &n), true);
    check(&search, cmp(Le, &op(Add, &x, &lit(1)), &n), true);
    check(&search[..2], cmp(Lt, &x, &n), false);
    check(&[cmp(Le, &i, &j)], cmp(Lt, &mid, &j), false);
    let load = op(Add, &j, &op(Mul, &i, &lit(2)));
    let bounds = [
        cmp(Le, &j, &n),
        cmp(Ge, &op(Sub, &n, &j), &lit(6)),
        cmp(Lt, &i, &lit(3)),
    ];
    check(&bounds, cmp(Le, &load, &op(Sub, &n, &lit(2))), true);
    check(&bounds[..2], cmp(Le, &load, &op(Sub, &n, &lit(2))), false);
    let prefix = [
        cmp(Le, &i, &op(Sub, &n, &j)),
        cmp(Lt, &x, &j),
        cmp(Le, &j, &n),
    ];
    check(&prefix, cmp(Lt, &op(Add, &i, &x), &n), true);
    check(&prefix[..2], cmp(Lt, &op(Add, &i, &x), &n), false);
}

#[test]
fn branch_bounds_require_both_alternatives() {
    let (a, b, r, n) = (var("a"), var("b"), var("r"), var("n"));
    let min = [
        Ip::Or(vec![cmp(Ge, &a, &b), cmp(Eq, &r, &a)]),
        Ip::Or(vec![cmp(Lt, &a, &b), cmp(Eq, &r, &b)]),
        cmp(Le, &n, &a),
        cmp(Le, &n, &b),
    ];
    check(&min, cmp(Le, &r, &b), true);
    check(&min[..1], cmp(Le, &r, &b), false);
    check(&min, cmp(Le, &n, &r), true);
    check(&min[..3], cmp(Le, &n, &r), false);
    let both = Ip::Or(vec![cmp(Eq, &r, &a), cmp(Eq, &r, &b)]);
    check(
        &[both.clone(), cmp(Le, &a, &n), cmp(Le, &b, &n)],
        cmp(Le, &r, &n),
        true,
    );
    check(&[both, cmp(Le, &a, &n)], cmp(Le, &r, &n), false);
}

#[test]
fn test_tier1_linear_bv_extensions_and_soundness() {
    let u64_var = |name: &str| Ix::Var(name.to_string(), 64, false);
    let u64_lit = |v: u64| Ix::Lit(v as i128, 64);
    let u64_bin = |op: IxBinOp, l: Ix, r: Ix| Ix::BinOp(op, Box::new(l), Box::new(r), 64);

    // 1. sha256-transform-slice! shape: off <= blen, blen - off >= 64, i < 16, pos = off + i*4 => pos <= blen - 4
    let off = u64_var("off");
    let blen = u64_var("blen");
    let i = u64_var("i");
    let pos = u64_var("pos");
    let sha_facts = vec![
        Ip::Cmp(IxCmpOp::Le, off.clone(), blen.clone(), false),
        Ip::Cmp(IxCmpOp::Ge, u64_bin(IxBinOp::Sub, blen.clone(), off.clone()), u64_lit(64), false),
        Ip::Cmp(IxCmpOp::Lt, i.clone(), u64_lit(16), false),
        Ip::Cmp(
            IxCmpOp::Eq,
            pos.clone(),
            u64_bin(IxBinOp::Add, off.clone(), u64_bin(IxBinOp::Mul, i.clone(), u64_lit(4))),
            false,
        ),
    ];
    let sha_goal = Ip::Cmp(IxCmpOp::Le, pos.clone(), u64_bin(IxBinOp::Sub, blen.clone(), u64_lit(4)), false);
    assert!(matches!(tier1_check_flat(&sha_facts, &sha_goal), Tier1Result::Proven));

    let mut sha_bad = sha_facts.clone();
    sha_bad[2] = Ip::Cmp(IxCmpOp::Lt, i.clone(), u64_lit(17), false);
    assert!(matches!(tier1_check_flat(&sha_bad, &sha_goal), Tier1Result::Inconclusive));

    // 2. slice-replace-into! shape: olen > 0, olen <= slen, pos <= slen - olen, next = pos + 1 => next <= slen
    let slen = u64_var("slen");
    let olen = u64_var("olen");
    let max_pos = u64_var("max_pos");
    let next = u64_var("next");
    let rep_facts = vec![
        Ip::Cmp(IxCmpOp::Gt, olen.clone(), u64_lit(0), false),
        Ip::Cmp(IxCmpOp::Le, olen.clone(), slen.clone(), false),
        Ip::Cmp(IxCmpOp::Eq, max_pos.clone(), u64_bin(IxBinOp::Sub, slen.clone(), olen.clone()), false),
        Ip::Cmp(IxCmpOp::Le, pos.clone(), max_pos.clone(), false),
        Ip::Cmp(IxCmpOp::Eq, next.clone(), u64_bin(IxBinOp::Add, pos.clone(), u64_lit(1)), false),
    ];
    let rep_goal = Ip::Cmp(IxCmpOp::Le, next.clone(), slen.clone(), false);
    assert!(matches!(tier1_check_flat(&rep_facts, &rep_goal), Tier1Result::Proven));

    let rep_bad = rep_facts[1..].to_vec();
    assert!(matches!(tier1_check_flat(&rep_bad, &rep_goal), Tier1Result::Inconclusive));

    // 3. bv-like-slices shape: so <= si, si < se => so <= si + 1
    let so = u64_var("so");
    let si = u64_var("si");
    let se = u64_var("se");
    let like_facts = vec![
        Ip::Cmp(IxCmpOp::Ge, si.clone(), so.clone(), false),
        Ip::Cmp(IxCmpOp::Lt, si.clone(), se.clone(), false),
    ];
    let like_goal = Ip::Cmp(IxCmpOp::Ge, u64_bin(IxBinOp::Add, si.clone(), u64_lit(1)), so.clone(), false);
    assert!(matches!(tier1_check_flat(&like_facts, &like_goal), Tier1Result::Proven));

    let like_bad = vec![Ip::Cmp(IxCmpOp::Ge, si.clone(), so.clone(), false)];
    assert!(matches!(tier1_check_flat(&like_bad, &like_goal), Tier1Result::Inconclusive));

    // 4. pf-pad! shape: pad <= (n - at) => ((n - at) - pad) <= ((n - at) - 0)
    let n = u64_var("n");
    let at = u64_var("at");
    let pad = u64_var("pad");
    let rem = u64_bin(IxBinOp::Sub, n.clone(), at.clone());
    let pf_facts = vec![
        Ip::Cmp(IxCmpOp::Le, at, n, false),
        Ip::Cmp(IxCmpOp::Le, pad.clone(), rem.clone(), false),
    ];
    let pf_goal = Ip::Cmp(
        IxCmpOp::Le,
        u64_bin(IxBinOp::Sub, rem.clone(), pad),
        u64_bin(IxBinOp::Sub, rem, u64_lit(0)),
        false,
    );
    assert!(matches!(tier1_check_flat(&pf_facts, &pf_goal), Tier1Result::Proven));
}

// ============================================================================
// Exhaustive 3-bit & 4-bit Bitvector Soundness Oracle Tests for IntervalDbm
// ============================================================================

/// Evaluate a formula concretely over ALL bit-pattern valuations of its variables (and Ix::Field
/// atoms) at their declared bitwidths. Returns `(witnesses, all_hold)`.
fn exhaustive_eval(facts: &[Ip], goal: &Ip) -> (usize, bool) {
    // Collect distinct (var_name, width) and (field_key, width) atoms.
    fn collect_atoms_ix(ix: &Ix, out: &mut Vec<(Ix, u32)>) {
        match ix {
            Ix::Var(_, w, _) => {
                if !out.iter().any(|(k, _)| k == ix) {
                    out.push((ix.clone(), *w));
                }
            }
            Ix::Field(f) => {
                if !out.iter().any(|(k, _)| k == ix) {
                    out.push((ix.clone(), f.width));
                }
            }
            Ix::BinOp(_, l, r, _) => {
                collect_atoms_ix(l, out);
                collect_atoms_ix(r, out);
            }
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => collect_atoms_ix(a, out),
            Ix::Lit(_, _) | Ix::SizeOf(_) => {}
        }
    }
    fn collect_atoms_ip(ip: &Ip, out: &mut Vec<(Ix, u32)>) {
        match ip {
            Ip::Bool(_) => {}
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                collect_atoms_ix(l, out);
                collect_atoms_ix(r, out);
            }
            Ip::And(ps) | Ip::Or(ps) => {
                for p in ps {
                    collect_atoms_ip(p, out);
                }
            }
            Ip::Not(p) => collect_atoms_ip(p, out),
        }
    }
    fn subst_atoms_ix(ix: &Ix, vals: &[(Ix, i128, u32)]) -> Ix {
        for (k, v, w) in vals {
            if ix == k {
                return Ix::Lit(*v, *w);
            }
        }
        match ix {
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(subst_atoms_ix(l, vals)),
                Box::new(subst_atoms_ix(r, vals)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(subst_atoms_ix(a, vals)), *w),
            Ix::Cast(op, a, fw, tw) => {
                Ix::Cast(*op, Box::new(subst_atoms_ix(a, vals)), *fw, *tw)
            }
            _ => ix.clone(),
        }
    }
    fn subst_atoms_ip(ip: &Ip, vals: &[(Ix, i128, u32)]) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                subst_atoms_ix(l, vals),
                subst_atoms_ix(r, vals),
                *s,
            ),
            Ip::And(ps) => Ip::And(ps.iter().map(|p| subst_atoms_ip(p, vals)).collect()),
            Ip::Or(ps) => Ip::Or(ps.iter().map(|p| subst_atoms_ip(p, vals)).collect()),
            Ip::Not(p) => Ip::Not(Box::new(subst_atoms_ip(p, vals))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                subst_atoms_ix(l, vals),
                subst_atoms_ix(r, vals),
                *w,
                *s,
            ),
        }
    }

    // Deduplicate variables that share a name (e.g. same var referenced with signed=true and false).
    let mut raw_atoms = Vec::new();
    for f in facts {
        collect_atoms_ip(f, &mut raw_atoms);
    }
    collect_atoms_ip(goal, &mut raw_atoms);

    // Group atoms by canonical bitvector identity: (key_str, width) -> list of matching Ix forms.
    let mut groups: Vec<(String, u32, Vec<Ix>)> = Vec::new();
    for (atom, w) in raw_atoms {
        let key = match &atom {
            Ix::Var(n, _, _) => format!("v:{}:{}", n, w),
            Ix::Field(f) => format!("f:{}:{}:{}", f.root, f.fields.join("."), w),
            _ => unreachable!(),
        };
        if let Some(g) = groups.iter_mut().find(|(k, _, _)| k == &key) {
            g.2.push(atom);
        } else {
            groups.push((key, w, vec![atom]));
        }
    }

    let total_bits: u32 = groups.iter().map(|(_, w, _)| *w).sum();
    assert!(
        total_bits <= 16,
        "exhaustive oracle bit budget exceeded: {} bits",
        total_bits
    );

    let mut witnesses = 0usize;
    let mut all_hold = true;
    for bits in 0..(1u32 << total_bits) {
        let mut shift = 0u32;
        let mut vals: Vec<(Ix, i128, u32)> = Vec::new();
        for (_, w, forms) in &groups {
            let v = ((bits >> shift) & ((1u32 << *w) - 1)) as i128;
            shift += *w;
            for f in forms {
                vals.push((f.clone(), v, *w));
            }
        }
        if facts
            .iter()
            .all(|f| eval_const_ip(&subst_atoms_ip(f, &vals)).unwrap())
        {
            witnesses += 1;
            all_hold &= eval_const_ip(&subst_atoms_ip(goal, &vals)).unwrap();
        }
    }
    (witnesses, all_hold)
}

fn oracle_check(facts: &[Ip], goal: Ip, expect_proven: bool, allow_unsat: bool) {
    let flat = flatten_facts(facts);
    let proven = matches!(tier1_check_flat(&flat, &goal), Tier1Result::Proven);
    let filtered = tier1_filter_proven(facts, std::slice::from_ref(&goal));
    assert_eq!(
        proven, filtered[0],
        "tier1_check_flat vs tier1_filter_proven mismatch on {goal} from {facts:?}"
    );
    let (witnesses, all_hold) = exhaustive_eval(facts, &goal);
    if proven {
        assert!(
            all_hold,
            "SOUNDNESS VIOLATION: Tier-1 proved {goal} from {facts:?}, but concrete oracle found counterexample!"
        );
    }
    if !allow_unsat {
        assert!(
            witnesses > 0,
            "expected satisfiable facts for {goal}, got UNSAT: {facts:?}"
        );
    } else if witnesses == 0 {
        assert!(all_hold);
    }
    assert_eq!(
        proven, expect_proven,
        "unexpected Tier-1 result for {goal} from {facts:?} (oracle holds={all_hold}, witnesses={witnesses})"
    );
    if !expect_proven && !allow_unsat {
        assert!(
            !all_hold,
            "negative test had no concrete counterexample for {goal} from {facts:?}"
        );
    }
}

#[test]
fn dbm_signed_and_unsigned_comparisons_and_congruence() {
    let w = 4u32; // signed [-8, 7], unsigned [0, 15]
    let sv = |n: &str| Ix::Var(n.into(), w, true);
    let uv = |n: &str| Ix::Var(n.into(), w, false);
    let lit4 = |v: i128| Ix::Lit(v, w);
    let bin4 = |k: IxBinOp, a: &Ix, b: &Ix| Ix::BinOp(k, Box::new(a.clone()), Box::new(b.clone()), w);
    let scmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), true);
    let ucmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), false);

    let (a, b, c, d) = (sv("a"), sv("b"), sv("c"), sv("d"));
    // Multi-hop signed equality congruence & transitivity
    let eq_chain = [scmp(Eq, &a, &b), scmp(Eq, &b, &c), scmp(Lt, &c, &d)];
    oracle_check(&eq_chain, scmp(Eq, &a, &c), true, false);
    oracle_check(&eq_chain, scmp(Lt, &a, &d), true, false);
    oracle_check(&eq_chain, scmp(Ne, &a, &d), true, false);
    oracle_check(&eq_chain, Ip::Not(Box::new(scmp(Ge, &a, &d))), true, false);
    oracle_check(&eq_chain, scmp(Lt, &d, &a), false, false);

    // Multi-hop unsigned equality congruence with Ix::Field opaque terms
    let f1 = Ix::field("s".into(), vec!["a".into(), "len".into()], w, false);
    let f2 = Ix::field("s".into(), vec!["b".into(), "len".into()], w, false);
    let (u1, u2) = (uv("u1"), uv("u2"));
    let field_facts = [
        ucmp(Eq, &u1, &f1),
        ucmp(Eq, &f1, &f2),
        ucmp(Lt, &f2, &u2),
    ];
    oracle_check(&field_facts, ucmp(Lt, &u1, &u2), true, false);
    oracle_check(&field_facts, ucmp(Le, &bin4(Add, &u1, &lit4(1)), &u2), true, false);
    oracle_check(&field_facts[..2], ucmp(Lt, &u1, &u2), false, false);

    // Negated comparisons & Ne boundary tightening (signed and unsigned)
    let neg_facts = [
        Ip::Not(Box::new(scmp(Lt, &a, &lit4(-2)))), // a >= -2
        scmp(Ne, &a, &lit4(-2)),                    // a != -2 => a >= -1
        scmp(Ne, &a, &lit4(-1)),                    // a != -1 => a >= 0
        scmp(Le, &a, &lit4(2)),                     // a <= 2
        scmp(Ne, &a, &lit4(2)),                     // a != 2 => a <= 1
    ];
    oracle_check(&neg_facts, scmp(Ge, &a, &lit4(0)), true, false);
    oracle_check(&neg_facts, scmp(Le, &a, &lit4(1)), true, false);
    oracle_check(&neg_facts, scmp(Ge, &a, &lit4(1)), false, false);

    // Signed step without wrap: 0 <= a < b <= 7 => a + 1 <= b, a + 1 >= 1
    let sstep = [scmp(Ge, &a, &lit4(0)), scmp(Lt, &a, &b)];
    oracle_check(&sstep, scmp(Le, &bin4(Add, &a, &lit4(1)), &b), true, false);
    oracle_check(&sstep, scmp(Ge, &bin4(Add, &a, &lit4(1)), &lit4(1)), true, false);
    oracle_check(&sstep, scmp(Lt, &bin4(Add, &a, &lit4(1)), &b), false, false);

    // Signed negative step without wrap: -8 <= b < a => a - 1 >= b
    let sdec = [scmp(Lt, &b, &a)];
    oracle_check(&sdec, scmp(Ge, &bin4(Sub, &a, &lit4(1)), &b), true, false);
    oracle_check(&sdec, scmp(Gt, &bin4(Sub, &a, &lit4(1)), &b), false, false);
}

#[test]
fn dbm_wraparound_traps_must_not_prove() {
    let w = 3u32; // signed [-4, 3], unsigned [0, 7]
    let sv = |n: &str| Ix::Var(n.into(), w, true);
    let uv = |n: &str| Ix::Var(n.into(), w, false);
    let lit3 = |v: i128| Ix::Lit(v, w);
    let bin3 = |k: IxBinOp, a: &Ix, b: &Ix| Ix::BinOp(k, Box::new(a.clone()), Box::new(b.clone()), w);
    let scmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), true);
    let ucmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), false);

    let (x, n) = (uv("x"), uv("n"));
    // Classic unsigned wrap trap: (<= (+ x 4) n) MUST NOT imply x <= n or NoOvf(Add, x, 4)!
    oracle_check(
        &[ucmp(Le, &bin3(Add, &x, &lit3(4)), &n)],
        ucmp(Le, &x, &n),
        false,
        false,
    );
    oracle_check(
        &[ucmp(Le, &bin3(Add, &x, &lit3(4)), &n)],
        Ip::NoOvf(NoOvfOp::Add, x.clone(), lit3(4), w, false),
        false,
        false,
    );
    // Unsigned sub underflow trap: (- x 2) >= 5 MUST NOT imply x >= 7 (x=0 => 6 >= 5)!
    oracle_check(
        &[ucmp(Ge, &bin3(Sub, &x, &lit3(2)), &lit3(5))],
        ucmp(Ge, &x, &lit3(7)),
        false,
        false,
    );
    // Unsigned sub slack without x <= n: (- n x) >= 3 MUST NOT imply x + 3 <= n (n=0, x=5 => 3)!
    oracle_check(
        &[ucmp(Ge, &bin3(Sub, &n, &x), &lit3(3))],
        ucmp(Le, &bin3(Add, &x, &lit3(3)), &n),
        false,
        false,
    );

    let (sx, sn) = (sv("sx"), sv("sn"));
    // Signed add wrap trap: (+ sx 1) <= 2 MUST NOT imply sx <= 1 (sx=3 => -4 <= 2)!
    oracle_check(
        &[scmp(Le, &bin3(Add, &sx, &lit3(1)), &lit3(2))],
        scmp(Le, &sx, &lit3(1)),
        false,
        false,
    );
    // Signed sub underflow trap: (- sx 1) >= 0 MUST NOT imply sx >= 1 (sx=-4 => 3 >= 0)!
    oracle_check(
        &[scmp(Ge, &bin3(Sub, &sx, &lit3(1)), &lit3(0))],
        scmp(Ge, &sx, &lit3(1)),
        false,
        false,
    );
    // Signed Sub(n, x) overflow trap: sx <= sn MUST NOT imply (- sn sx) >= 0 (sn=0, sx=-4 => -4)!
    oracle_check(
        &[scmp(Le, &sx, &sn)],
        scmp(Ge, &bin3(Sub, &sn, &sx), &lit3(0)),
        false,
        false,
    );
    // Signed Neg(MIN) trap: sx <= 0 MUST NOT imply (neg sx) >= 0 (sx=-4 => -4)!
    oracle_check(
        &[scmp(Le, &sx, &lit3(0))],
        scmp(Ge, &Ix::UnOp(IxUnOp::Neg, Box::new(sx.clone()), w), &lit3(0)),
        false,
        false,
    );
    // Signed Neg safe when sx > MIN: -3 <= sx <= 0 => 0 <= (neg sx) <= 3!
    oracle_check(
        &[scmp(Ge, &sx, &lit3(-3)), scmp(Le, &sx, &lit3(0))],
        scmp(Ge, &Ix::UnOp(IxUnOp::Neg, Box::new(sx.clone()), w), &lit3(0)),
        true,
        false,
    );
    // Signed Shl wrap trap: -4 <= sx <= 0 => (shl sx 1) wraps when sx=-3 (101 << 1 = 010 = +2 > 0)!
    oracle_check(
        &[scmp(Le, &sx, &lit3(0))],
        scmp(Le, &bin3(Shl, &sx, &lit3(1)), &lit3(0)),
        false,
        false,
    );
    // Safe Shl: -2 <= sx <= 0 => (shl sx 1) in [-4, 0]
    oracle_check(
        &[scmp(Ge, &sx, &lit3(-2)), scmp(Le, &sx, &lit3(0))],
        scmp(Le, &bin3(Shl, &sx, &lit3(1)), &lit3(0)),
        true,
        false,
    );
    // Explicit NoOvf fact unlocks exact non-wrapping Add edge!
    oracle_check(
        &[
            Ip::NoOvf(NoOvfOp::Add, x.clone(), lit3(2), w, false),
            ucmp(Le, &bin3(Add, &x, &lit3(2)), &n),
        ],
        ucmp(Le, &x, &n),
        true,
        false,
    );
}

#[test]
fn dbm_no_ovf_signed_and_unsigned_and_min_div_neg1() {
    let w = 4u32; // signed [-8, 7], unsigned [0, 15]
    let sv = |n: &str| Ix::Var(n.into(), w, true);
    let uv = |n: &str| Ix::Var(n.into(), w, false);
    let lit4 = |v: i128| Ix::Lit(v, w);
    let scmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), true);
    let ucmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), false);

    let (a, b) = (sv("a"), sv("b"));
    // Signed NoOvf Add
    oracle_check(
        &[scmp(Ge, &a, &lit4(-4)), scmp(Le, &a, &lit4(3)), scmp(Ge, &b, &lit4(-4)), scmp(Le, &b, &lit4(4))],
        Ip::NoOvf(NoOvfOp::Add, a.clone(), b.clone(), w, true),
        true,
        false,
    );
    oracle_check(
        &[scmp(Ge, &a, &lit4(-4)), scmp(Le, &a, &lit4(4)), scmp(Ge, &b, &lit4(-4)), scmp(Le, &b, &lit4(4))],
        Ip::NoOvf(NoOvfOp::Add, a.clone(), b.clone(), w, true),
        false,
        false,
    );
    // Signed NoOvf Sub (symbolic difference bound without absolute bounds!)
    oracle_check(
        &[scmp(Le, &b, &a), scmp(Le, &a, &lit4(7)), scmp(Ge, &b, &lit4(0))],
        Ip::NoOvf(NoOvfOp::Sub, a.clone(), b.clone(), w, true),
        true,
        false,
    );
    oracle_check(
        &[scmp(Eq, &a, &b)],
        Ip::NoOvf(NoOvfOp::Sub, a.clone(), b.clone(), w, true),
        true,
        false,
    );
    oracle_check(
        &[scmp(Le, &b, &a)],
        Ip::NoOvf(NoOvfOp::Sub, a.clone(), b.clone(), w, true),
        false,
        false,
    );
    // Signed NoOvf Mul
    oracle_check(
        &[scmp(Ge, &a, &lit4(-2)), scmp(Le, &a, &lit4(2)), scmp(Ge, &b, &lit4(-3)), scmp(Le, &b, &lit4(3))],
        Ip::NoOvf(NoOvfOp::Mul, a.clone(), b.clone(), w, true),
        true,
        false,
    );
    oracle_check(
        &[scmp(Ge, &a, &lit4(-3)), scmp(Le, &a, &lit4(3)), scmp(Ge, &b, &lit4(-3)), scmp(Le, &b, &lit4(3))],
        Ip::NoOvf(NoOvfOp::Mul, a.clone(), b.clone(), w, true),
        false,
        false,
    );
    // Unsigned NoOvf Mul
    let (ua, ub) = (uv("ua"), uv("ub"));
    oracle_check(
        &[ucmp(Le, &ua, &lit4(3)), ucmp(Le, &ub, &lit4(5))],
        Ip::NoOvf(NoOvfOp::Mul, ua.clone(), ub.clone(), w, false),
        true,
        false,
    );
    oracle_check(
        &[ucmp(Le, &ua, &lit4(4)), ucmp(Le, &ub, &lit4(4))],
        Ip::NoOvf(NoOvfOp::Mul, ua.clone(), ub.clone(), w, false),
        false,
        false,
    );

    // Signed MIN / -1 guard: Not(And([Eq(a, -8), Eq(b, -1)]))
    let min_div_goal = Ip::Not(Box::new(Ip::And(vec![
        scmp(Eq, &a, &lit4(-8)),
        scmp(Eq, &b, &lit4(-1)),
    ])));
    oracle_check(&[scmp(Gt, &a, &lit4(-8))], min_div_goal.clone(), true, false);
    oracle_check(&[scmp(Ge, &a, &lit4(0))], min_div_goal.clone(), true, false);
    oracle_check(&[scmp(Gt, &b, &lit4(0))], min_div_goal.clone(), true, false);
    oracle_check(&[scmp(Ne, &b, &lit4(-1))], min_div_goal.clone(), true, false);
    oracle_check(&[scmp(Eq, &a, &b)], min_div_goal.clone(), true, false);
    oracle_check(&[scmp(Ne, &b, &lit4(0))], min_div_goal.clone(), false, false);
}

#[test]
fn dbm_signed_unsigned_bridge_and_casts_and_unsat() {
    let w = 4u32; // signed [-8, 7], unsigned [0, 15]
    let sv = |n: &str| Ix::Var(n.into(), w, true);
    let uv = |n: &str| Ix::Var(n.into(), w, false);
    let lit4 = |v: i128| Ix::Lit(v, w);
    let scmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), true);
    let ucmp = |k: IxCmpOp, a: &Ix, b: &Ix| Ip::Cmp(k, a.clone(), b.clone(), false);

    // Signed -> Unsigned bridge when 0 <= x < y (both in [0, 7])
    let (x, y) = (sv("x"), sv("y"));
    oracle_check(
        &[scmp(Ge, &x, &lit4(0)), scmp(Lt, &x, &y)],
        ucmp(Lt, &x, &y),
        true,
        false,
    );
    // Negative: missing x >= 0 must NOT bridge! (x = -1 = 15u >= 0u = y)
    oracle_check(&[scmp(Lt, &x, &y)], ucmp(Lt, &x, &y), false, false);

    // Unsigned -> Signed bridge when y <= 7 and x < y
    let (ux, uy) = (uv("ux"), uv("uy"));
    oracle_check(
        &[ucmp(Lt, &ux, &uy), ucmp(Le, &uy, &lit4(7))],
        scmp(Lt, &ux, &uy),
        true,
        false,
    );
    // Negative: uy <= 8 straddles sign bit (uy=8=-8s, ux=0 => 0 <s -8 is false)!
    oracle_check(
        &[ucmp(Lt, &ux, &uy), ucmp(Le, &uy, &lit4(8))],
        scmp(Lt, &ux, &uy),
        false,
        false,
    );

    // Cross-width Zext and Sext monotonicity (3-bit -> 4-bit)
    let a3 = Ix::Var("a3".into(), 3, false);
    let b3 = Ix::Var("b3".into(), 3, false);
    let za = Ix::Cast(IxCastOp::Zext, Box::new(a3.clone()), 3, 4);
    let zb = Ix::Cast(IxCastOp::Zext, Box::new(b3.clone()), 3, 4);
    oracle_check(
        &[Ip::Cmp(Lt, a3.clone(), b3.clone(), false)],
        Ip::Cmp(Lt, za.clone(), zb.clone(), false),
        true,
        false,
    );
    oracle_check(
        &[Ip::Cmp(Le, a3.clone(), b3.clone(), false)],
        Ip::Cmp(Le, za.clone(), Ix::Lit(7, 4), false),
        true,
        false,
    );
    oracle_check(
        &[Ip::Cmp(Lt, za.clone(), zb.clone(), false)],
        Ip::Cmp(Lt, a3.clone(), b3.clone(), false),
        true,
        false,
    );

    let sa3 = Ix::Var("sa3".into(), 3, true);
    let sb3 = Ix::Var("sb3".into(), 3, true);
    let sxa = Ix::Cast(IxCastOp::Sext, Box::new(sa3.clone()), 3, 4);
    let sxb = Ix::Cast(IxCastOp::Sext, Box::new(sb3.clone()), 3, 4);
    oracle_check(
        &[Ip::Cmp(Lt, sa3.clone(), sb3.clone(), true)],
        Ip::Cmp(Lt, sxa.clone(), sxb.clone(), true),
        true,
        false,
    );
    oracle_check(
        &[Ip::Cmp(Le, sa3.clone(), sb3.clone(), true)],
        Ip::Cmp(Ge, sxa.clone(), Ix::Lit(-4, 4), true),
        true,
        false,
    );
    // Negative: Sext(sa3) <u Sext(sb3) is NOT implied by sa3 <s sb3 (sa3=-1=15u, sb3=0=0u)!
    oracle_check(
        &[Ip::Cmp(Lt, sa3.clone(), sb3.clone(), true)],
        Ip::Cmp(Lt, sxa.clone(), sxb.clone(), false),
        false,
        false,
    );

    // Negative cycle UNSAT detection -> proves any goal!
    let (p, q, r) = (sv("p"), sv("q"), sv("r"));
    let unsat_cycle = [scmp(Lt, &p, &q), scmp(Lt, &q, &r), scmp(Lt, &r, &p)];
    oracle_check(&unsat_cycle, Ip::Bool(false), true, true);
    // Empty interval UNSAT via Ne tightening
    let unsat_ne = [scmp(Ge, &p, &lit4(3)), scmp(Le, &p, &lit4(3)), scmp(Ne, &p, &lit4(3))];
    oracle_check(&unsat_ne, Ip::Bool(false), true, true);
    // Unit propagation on Or: (or (= y 0) (< x y)) /\ (!= y 0) => (< x y)
    oracle_check(
        &[
            Ip::Or(vec![ucmp(Eq, &uy, &lit4(0)), ucmp(Lt, &ux, &uy)]),
            ucmp(Ne, &uy, &lit4(0)),
        ],
        ucmp(Lt, &ux, &uy),
        true,
        false,
    );
    // BitAnd + LShr + AShr intervals
    oracle_check(
        &[ucmp(Le, &ux, &lit4(12))],
        ucmp(Le, &Ix::BinOp(LShr, Box::new(ux.clone()), Box::new(lit4(2)), w), &lit4(3)),
        true,
        false,
    );
    oracle_check(
        &[scmp(Ge, &x, &lit4(-4)), scmp(Le, &x, &lit4(5))],
        scmp(Ge, &Ix::BinOp(AShr, Box::new(x.clone()), Box::new(lit4(1)), w), &lit4(-2)),
        true,
        false,
    );
    oracle_check(
        &[scmp(Ge, &x, &lit4(-4)), scmp(Le, &x, &lit4(5))],
        scmp(Le, &Ix::BinOp(AShr, Box::new(x.clone()), Box::new(lit4(1)), w), &lit4(2)),
        true,
        false,
    );
    oracle_check(
        &[],
        ucmp(Le, &Ix::BinOp(BitAnd, Box::new(ux.clone()), Box::new(lit4(3)), w), &lit4(3)),
        true,
        false,
    );
}

#[test]
fn dbm_exhaustive_3bit_soundness_sweep() {
    // Systematic sweep of diverse 3-bit signed & unsigned formulas:
    // assert that EVERY formula Tier-1 claims Proven is 100% valid by exhaustive 3-bit truth table!
    let w = 3u32;
    let x = Ix::Var("x".into(), w, true);
    let y = Ix::Var("y".into(), w, true);
    let z = Ix::Var("z".into(), w, true);
    let lits = [Ix::Lit(-4, w), Ix::Lit(-1, w), Ix::Lit(0, w), Ix::Lit(1, w), Ix::Lit(2, w), Ix::Lit(3, w)];
    let exprs: Vec<Ix> = vec![
        x.clone(),
        y.clone(),
        Ix::BinOp(Add, Box::new(x.clone()), Box::new(Ix::Lit(1, w)), w),
        Ix::BinOp(Add, Box::new(x.clone()), Box::new(Ix::Lit(2, w)), w),
        Ix::BinOp(Sub, Box::new(x.clone()), Box::new(Ix::Lit(1, w)), w),
        Ix::BinOp(Sub, Box::new(y.clone()), Box::new(x.clone()), w),
        Ix::BinOp(Mul, Box::new(x.clone()), Box::new(Ix::Lit(2, w)), w),
        Ix::BinOp(BitAnd, Box::new(x.clone()), Box::new(Ix::Lit(3, w)), w),
        Ix::BinOp(LShr, Box::new(x.clone()), Box::new(Ix::Lit(1, w)), w),
        Ix::BinOp(AShr, Box::new(x.clone()), Box::new(Ix::Lit(1, w)), w),
        Ix::BinOp(Shl, Box::new(x.clone()), Box::new(Ix::Lit(1, w)), w),
        Ix::UnOp(IxUnOp::Neg, Box::new(x.clone()), w),
    ];

    let mut checked = 0usize;
    let mut proven_cnt = 0usize;

    for signed in [false, true] {
        let fact_sets: Vec<Vec<Ip>> = vec![
            vec![Ip::Cmp(Le, x.clone(), y.clone(), signed)],
            vec![Ip::Cmp(Lt, x.clone(), y.clone(), signed)],
            vec![
                Ip::Cmp(Ge, x.clone(), Ix::Lit(0, w), signed),
                Ip::Cmp(Lt, x.clone(), y.clone(), signed),
            ],
            vec![
                Ip::Cmp(Le, x.clone(), y.clone(), signed),
                Ip::Cmp(Ge, Ix::BinOp(Sub, Box::new(y.clone()), Box::new(x.clone()), w), Ix::Lit(2, w), signed),
            ],
            vec![
                Ip::Cmp(Le, Ix::BinOp(Add, Box::new(x.clone()), Box::new(Ix::Lit(2, w)), w), y.clone(), signed),
            ],
            vec![
                Ip::Cmp(Ge, x.clone(), Ix::Lit(-2, w), signed),
                Ip::Cmp(Le, x.clone(), Ix::Lit(2, w), signed),
                Ip::Cmp(Le, y.clone(), Ix::Lit(3, w), signed),
            ],
            vec![
                Ip::Cmp(Eq, x.clone(), z.clone(), signed),
                Ip::Cmp(Le, z.clone(), y.clone(), signed),
                Ip::Cmp(Ne, x.clone(), y.clone(), signed),
            ],
            vec![
                Ip::Or(vec![Ip::Cmp(Eq, z.clone(), x.clone(), signed), Ip::Cmp(Eq, z.clone(), y.clone(), signed)]),
                Ip::Cmp(Le, x.clone(), Ix::Lit(2, w), signed),
                Ip::Cmp(Le, y.clone(), Ix::Lit(3, w), signed),
            ],
        ];

        for facts in &fact_sets {
            let mut goals: Vec<Ip> = Vec::new();
            for e in &exprs {
                for l in &lits {
                    for op in [Lt, Le, Gt, Ge, Eq, Ne] {
                        goals.push(Ip::Cmp(op, e.clone(), l.clone(), signed));
                        goals.push(Ip::Cmp(op, e.clone(), l.clone(), !signed));
                    }
                }
                for op in [Lt, Le, Gt, Ge, Eq, Ne] {
                    goals.push(Ip::Cmp(op, e.clone(), y.clone(), signed));
                    goals.push(Ip::Cmp(op, e.clone(), y.clone(), !signed));
                }
            }
            for nop in [NoOvfOp::Add, NoOvfOp::Sub, NoOvfOp::Mul] {
                for l in &lits {
                    goals.push(Ip::NoOvf(nop, x.clone(), l.clone(), w, signed));
                }
                goals.push(Ip::NoOvf(nop, x.clone(), y.clone(), w, signed));
                goals.push(Ip::NoOvf(nop, y.clone(), x.clone(), w, signed));
            }
            let res = tier1_filter_proven(facts, &goals);
            for (g, ok) in goals.iter().zip(res) {
                checked += 1;
                if ok {
                    proven_cnt += 1;
                    let (_w, holds) = exhaustive_eval(facts, g);
                    assert!(
                        holds,
                        "EXHAUSTIVE SWEEP SOUNDNESS VIOLATION (signed={signed}):\n  facts: {facts:?}\n  goal: {g}"
                    );
                }
            }
        }
    }
    assert!(checked > 2000 && proven_cnt > 100, "sweep ran {checked} checks, proved {proven_cnt}");
}

#[test]
fn dbm_exhaustive_4bit_soundness_sweep() {
    // Exhaustive 4-bit bitvector soundness oracle (256 valuations per 2-var query) covering
    // signed/unsigned arithmetic, slack chains, NoOvf(Add/Sub/Mul), MIN / -1, and Zext/Sext/Trunc.
    let w = 4u32;
    let x = Ix::Var("x".into(), w, true);
    let y = Ix::Var("y".into(), w, true);
    let u3x = Ix::Var("u3x".into(), 3, false);
    let u3y = Ix::Var("u3y".into(), 3, false);
    let s3x = Ix::Var("s3x".into(), 3, true);
    let s3y = Ix::Var("s3y".into(), 3, true);
    let zx = Ix::Cast(IxCastOp::Zext, Box::new(u3x.clone()), 3, w);
    let zy = Ix::Cast(IxCastOp::Zext, Box::new(u3y.clone()), 3, w);
    let sx = Ix::Cast(IxCastOp::Sext, Box::new(s3x.clone()), 3, w);
    let sy = Ix::Cast(IxCastOp::Sext, Box::new(s3y.clone()), 3, w);

    let lits4 = [
        Ix::Lit(-8, w),
        Ix::Lit(-4, w),
        Ix::Lit(-1, w),
        Ix::Lit(0, w),
        Ix::Lit(1, w),
        Ix::Lit(4, w),
        Ix::Lit(7, w),
    ];
    let mut checked = 0usize;
    let mut proven_cnt = 0usize;

    for signed in [false, true] {
        let fact_sets: Vec<Vec<Ip>> = vec![
            vec![
                Ip::Cmp(Le, x.clone(), y.clone(), signed),
                Ip::Cmp(
                    Ge,
                    Ix::BinOp(Sub, Box::new(y.clone()), Box::new(x.clone()), w),
                    Ix::Lit(3, w),
                    signed,
                ),
            ],
            vec![
                Ip::Cmp(Ge, x.clone(), Ix::Lit(0, w), signed),
                Ip::Cmp(Le, x.clone(), Ix::Lit(5, w), signed),
                Ip::Cmp(Ge, y.clone(), Ix::Lit(1, w), signed),
                Ip::Cmp(Le, y.clone(), Ix::Lit(7, w), signed),
            ],
            vec![
                Ip::Cmp(Le, x.clone(), Ix::BinOp(Sub, Box::new(y.clone()), Box::new(Ix::Lit(2, w)), w), signed),
                Ip::Cmp(Ge, y.clone(), Ix::Lit(2, w), signed),
            ],
            vec![
                Ip::Cmp(Le, x.clone(), Ix::BinOp(Sub, Box::new(y.clone()), Box::new(Ix::Lit(2, w)), w), signed),
            ],
            vec![
                Ip::Cmp(Gt, x.clone(), Ix::Lit(-8, w), signed),
                Ip::Cmp(Ne, y.clone(), Ix::Lit(-1, w), signed),
            ],
        ];
        let rhs_terms = [
            x.clone(),
            y.clone(),
            Ix::BinOp(Add, Box::new(x.clone()), Box::new(Ix::Lit(1, w)), w),
            Ix::BinOp(Add, Box::new(x.clone()), Box::new(Ix::Lit(2, w)), w),
            Ix::BinOp(Sub, Box::new(y.clone()), Box::new(Ix::Lit(1, w)), w),
            Ix::BinOp(Sub, Box::new(y.clone()), Box::new(x.clone()), w),
            Ix::BinOp(Mul, Box::new(x.clone()), Box::new(Ix::Lit(2, w)), w),
        ];
        for facts in &fact_sets {
            let mut goals = Vec::new();
            for t in &rhs_terms {
                for l in &lits4 {
                    for op in [Lt, Le, Gt, Ge, Eq, Ne] {
                        goals.push(Ip::Cmp(op, t.clone(), l.clone(), signed));
                        goals.push(Ip::Cmp(op, t.clone(), l.clone(), !signed));
                    }
                }
                for op in [Lt, Le, Gt, Ge] {
                    goals.push(Ip::Cmp(op, t.clone(), y.clone(), signed));
                }
            }
            for nop in [NoOvfOp::Add, NoOvfOp::Sub, NoOvfOp::Mul] {
                goals.push(Ip::NoOvf(nop, x.clone(), y.clone(), w, signed));
                goals.push(Ip::NoOvf(nop, y.clone(), x.clone(), w, signed));
                for l in &lits4 {
                    goals.push(Ip::NoOvf(nop, x.clone(), l.clone(), w, signed));
                }
            }
            goals.push(Ip::Not(Box::new(Ip::And(vec![
                Ip::Cmp(Eq, x.clone(), Ix::Lit(-8, w), true),
                Ip::Cmp(Eq, y.clone(), Ix::Lit(-1, w), true),
            ]))));
            let res = tier1_filter_proven(facts, &goals);
            for (g, ok) in goals.iter().zip(res) {
                checked += 1;
                if ok {
                    proven_cnt += 1;
                    let (_w, holds) = exhaustive_eval(facts, g);
                    assert!(
                        holds,
                        "4-BIT EXHAUSTIVE SWEEP SOUNDNESS VIOLATION (signed={signed}):\n  facts: {facts:?}\n  goal: {g}"
                    );
                }
            }
        }
    }

    // Cast sweep (3-bit -> 4-bit Zext / Sext)
    let cast_cases = [
        (vec![Ip::Cmp(Lt, u3x.clone(), u3y.clone(), false)], zx.clone(), zy.clone()),
        (vec![Ip::Cmp(Le, u3x.clone(), u3y.clone(), false)], zx.clone(), zy.clone()),
        (vec![Ip::Cmp(Lt, s3x.clone(), s3y.clone(), true)], sx.clone(), sy.clone()),
        (vec![Ip::Cmp(Le, s3x.clone(), s3y.clone(), true)], sx.clone(), sy.clone()),
    ];
    for (facts, a, b) in &cast_cases {
        let mut goals = Vec::new();
        for s in [false, true] {
            for op in [Lt, Le, Gt, Ge, Eq, Ne] {
                goals.push(Ip::Cmp(op, a.clone(), b.clone(), s));
                for l in &lits4 {
                    goals.push(Ip::Cmp(op, a.clone(), l.clone(), s));
                }
            }
            goals.push(Ip::NoOvf(NoOvfOp::Add, a.clone(), Ix::Lit(1, w), w, s));
            goals.push(Ip::NoOvf(NoOvfOp::Sub, b.clone(), a.clone(), w, s));
        }
        let res = tier1_filter_proven(facts, &goals);
        for (g, ok) in goals.iter().zip(res) {
            checked += 1;
            if ok {
                proven_cnt += 1;
                let (_w, holds) = exhaustive_eval(facts, g);
                assert!(
                    holds,
                    "4-BIT CAST SWEEP SOUNDNESS VIOLATION:\n  facts: {facts:?}\n  goal: {g}"
                );
            }
        }
    }
    assert!(checked > 1500 && proven_cnt > 100, "4-bit sweep ran {checked} checks, proved {proven_cnt}");
}

#[test]
fn ashr_shift_above_u32_max_clamps_instead_of_truncating() {
    // Shifting -8i64 right by 2^32 must sign-fill to -1 (0xFFFF_FFFF_FFFF_FFFF),
    // NOT truncate the shift amount modulo 2^32 to 0 (which would return -8).
    let expr = Ix::BinOp(
        IxBinOp::AShr,
        Box::new(Ix::Lit(-8, 64)),
        Box::new(Ix::Lit(1i128 << 32, 64)),
        64,
    );
    assert_eq!(eval_const_ix(&expr), Some((u64::MAX as u128, 64)));
}

#[test]
fn ix_field_keys_do_not_collide_in_canon_or_z3() {
    let f1 = Ix::field("a_b".to_string(), vec!["c".to_string()], 64, false);
    let f2 = Ix::field("a".to_string(), vec!["b_c".to_string()], 64, false);
    let v = Ix::Var("a_b_c".to_string(), 64, false);
    let (_, goal_canon) = canonicalize_obligation(&[], &Ip::Cmp(IxCmpOp::Eq, f1.clone(), f2.clone(), false));
    // Distinct field paths must map to distinct canonical variables.
    match goal_canon {
        Ip::Cmp(IxCmpOp::Eq, a, b, false) => assert_ne!(a, b),
        other => panic!("unexpected canonical goal: {other:?}"),
    }
    let (_, goal_var) = canonicalize_obligation(&[], &Ip::Cmp(IxCmpOp::Eq, f1.clone(), v.clone(), false));
    match goal_var {
        Ip::Cmp(IxCmpOp::Eq, a, b, false) => assert_ne!(a, b),
        other => panic!("unexpected canonical goal: {other:?}"),
    }
    if let Ok(mut z3) = crate::z3_ffi::Z3Worker::new(5_000_000) {
        let verdict = z3
            .check_obligation(&[], &Ip::Cmp(IxCmpOp::Eq, f1, f2, false))
            .unwrap();
        assert!(
            matches!(verdict, crate::z3_ffi::Z3Verdict::Refuted(_)),
            "distinct field paths a_b.c and a.b_c must not collide in Z3: {verdict:?}"
        );
    }
}
