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
