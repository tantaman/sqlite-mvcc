//! Pass 5: 3-Tier SMT Obligation Discharge.
//!   Tier 1: Constant evaluation + unsigned inequality/equality/bitmask/slack closure
//!   Tier 2: Content-addressed disk proof cache (`.bedrock-proof-cache/`, alpha-canonicalized)
//!   Tier 3: Parallel in-process `libz3` (`QF_BV` direct AST calls, zero subprocess spawning!)

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::kernel::ast::{
    AuditEntry, Ip, Ix, IxBinOp, IxCastOp, IxCmpOp, IxUnOp, NoOvfOp, Obligation, ObligationOutcome,
    ProofTier,
};
use crate::sha256::sha256_hex;
use crate::z3_ffi::{z3_version_string, Z3Verdict, Z3Worker};

#[derive(Clone, Debug, Default)]
pub struct SmtStats {
    pub total: usize,
    pub tier1_proven: usize,
    pub tier2_cache_hits: usize,
    pub tier3_z3_calls: usize,
    pub z3_total_ms: f64,
    pub z3_max_ms: f64,
    pub trapped: usize,
    pub rlimit: u32,
}

impl SmtStats {
    pub fn merge(&mut self, other: &SmtStats) {
        self.total += other.total;
        self.tier1_proven += other.tier1_proven;
        self.tier2_cache_hits += other.tier2_cache_hits;
        self.tier3_z3_calls += other.tier3_z3_calls;
        self.z3_total_ms += other.z3_total_ms;
        if other.z3_max_ms > self.z3_max_ms {
            self.z3_max_ms = other.z3_max_ms;
        }
        self.trapped += other.trapped;
        if other.rlimit > 0 {
            self.rlimit = other.rlimit;
        }
    }
}

fn bv_mask(w: u32) -> u128 {
    if w >= 128 {
        u128::MAX
    } else {
        (1u128 << w) - 1
    }
}

fn bv_unsigned(v: i128, w: u32) -> u128 {
    (v as u128) & bv_mask(w)
}

fn bv_signed(v: i128, w: u32) -> i128 {
    if w == 0 {
        return 0;
    }
    if w >= 128 {
        return v;
    }
    let u = bv_unsigned(v, w);
    let sign = 1u128 << (w - 1);
    if u >= sign {
        (u as i128) - ((1u128 << w) as i128)
    } else {
        u as i128
    }
}

fn ix_signed(ix: &Ix) -> bool {
    match ix {
        Ix::Var(_, _, s) => *s,
        Ix::Field(f) => f.signed,
        Ix::Cast(IxCastOp::Sext, _, _, _) => true,
        Ix::BinOp(IxBinOp::AShr, _, _, _) => true,
        Ix::BinOp(_, l, r, _) => ix_signed(l) || ix_signed(r),
        Ix::UnOp(_, a, _) => ix_signed(a),
        _ => false,
    }
}

fn lit_fits_width(v: i128, w: u32, signed: bool) -> bool {
    if w == 0 {
        return false;
    }
    if signed {
        if w >= 128 {
            true
        } else {
            let half = 1i128 << (w - 1);
            v >= -half && v < half
        }
    } else {
        v >= 0 && (v as u128) <= bv_mask(w)
    }
}

fn same_unsigned_width(a: &Ix, b: &Ix) -> bool {
    !ix_signed(a)
        && !ix_signed(b)
        && (a.width() == b.width()
            || matches!(a, Ix::Lit(v, lw) if lit_fits_width(*v, *lw, false) && lit_fits_width(*v, b.width(), false))
            || matches!(b, Ix::Lit(v, rw) if lit_fits_width(*v, *rw, false) && lit_fits_width(*v, a.width(), false)))
}

fn widens_signed(ix: &Ix, w: u32) -> bool {
    ix.width() < w && ix_signed(ix)
}

pub fn eval_const_ix(ix: &Ix) -> Option<(u128, u32)> {
    match ix {
        Ix::Lit(v, w) => Some((bv_unsigned(*v, *w), *w)),
        Ix::Var(_, _, _) | Ix::Field(_) | Ix::SizeOf(_) => None,
        Ix::UnOp(op, a, w) => {
            let (av, _) = eval_const_ix(a)?;
            let res = match op {
                IxUnOp::BitNot => (!av) & bv_mask(*w),
                IxUnOp::Neg => (0u128.wrapping_sub(av)) & bv_mask(*w),
            };
            Some((res, *w))
        }
        Ix::Cast(op, a, fw, tw) => {
            let (av, _) = eval_const_ix(a)?;
            let res = match op {
                IxCastOp::Zext | IxCastOp::Trunc => av & bv_mask(*tw),
                IxCastOp::Sext => {
                    let s = bv_signed(av as i128, *fw);
                    bv_unsigned(s, *tw)
                }
            };
            Some((res, *tw))
        }
        Ix::BinOp(op, l, r, w) => {
            let (lv, _) = eval_const_ix(l)?;
            let (rv, _) = eval_const_ix(r)?;
            let m = bv_mask(*w);
            let res = match op {
                IxBinOp::Add => lv.wrapping_add(rv) & m,
                IxBinOp::Sub => lv.wrapping_sub(rv) & m,
                IxBinOp::Mul => lv.wrapping_mul(rv) & m,
                IxBinOp::BitAnd => (lv & rv) & m,
                IxBinOp::BitOr => (lv | rv) & m,
                IxBinOp::BitXor => (lv ^ rv) & m,
                IxBinOp::Shl => {
                    if rv >= (*w as u128) {
                        0
                    } else {
                        (lv << (rv as u32)) & m
                    }
                }
                IxBinOp::LShr => {
                    if rv >= (*w as u128) {
                        0
                    } else {
                        lv >> (rv as u32)
                    }
                }
                IxBinOp::AShr => {
                    let s = bv_signed(lv as i128, *w);
                    let sh = (rv as u32).min(*w - 1);
                    bv_unsigned(s >> sh, *w)
                }
            };
            Some((res, *w))
        }
    }
}

pub fn eval_const_ip(ip: &Ip) -> Option<bool> {
    match ip {
        Ip::Bool(b) => Some(*b),
        Ip::Cmp(op, l, r, signed) => {
            let (lv, lw) = eval_const_ix(l)?;
            let (rv, rw) = eval_const_ix(r)?;
            let w = lw.max(rw);
            let res = if *signed {
                let ls = bv_signed(lv as i128, lw);
                let rs = bv_signed(rv as i128, rw);
                match op {
                    IxCmpOp::Eq => ls == rs,
                    IxCmpOp::Ne => ls != rs,
                    IxCmpOp::Lt => ls < rs,
                    IxCmpOp::Le => ls <= rs,
                    IxCmpOp::Gt => ls > rs,
                    IxCmpOp::Ge => ls >= rs,
                }
            } else {
                let lu = lv & bv_mask(w);
                let ru = rv & bv_mask(w);
                match op {
                    IxCmpOp::Eq => lu == ru,
                    IxCmpOp::Ne => lu != ru,
                    IxCmpOp::Lt => lu < ru,
                    IxCmpOp::Le => lu <= ru,
                    IxCmpOp::Gt => lu > ru,
                    IxCmpOp::Ge => lu >= ru,
                }
            };
            Some(res)
        }
        Ip::And(ps) => {
            let mut unknown = false;
            for p in ps {
                match eval_const_ip(p) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => unknown = true,
                }
            }
            if unknown { None } else { Some(true) }
        }
        Ip::Or(ps) => {
            let mut unknown = false;
            for p in ps {
                match eval_const_ip(p) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            if unknown { None } else { Some(false) }
        }
        Ip::Not(p) => eval_const_ip(p).map(|b| !b),
        Ip::NoOvf(op, l, r, w, signed) => {
            let (lv, lw) = eval_const_ix(l)?;
            let (rv, rw) = eval_const_ix(r)?;
            let ok = if *signed {
                let ls = if lw < *w {
                    bv_signed(lv as i128, lw)
                } else {
                    bv_signed(lv as i128, *w)
                };
                let rs = if rw < *w {
                    bv_signed(rv as i128, rw)
                } else {
                    bv_signed(rv as i128, *w)
                };
                let min = -(1i128 << (*w - 1));
                let max = (1i128 << (*w - 1)) - 1;
                let exact = match op {
                    NoOvfOp::Add => ls + rs,
                    NoOvfOp::Sub => ls - rs,
                    NoOvfOp::Mul => ls * rs,
                };
                exact >= min && exact <= max
            } else {
                let m = bv_mask(*w);
                let lu = lv & m;
                let ru = rv & m;
                match op {
                    NoOvfOp::Add => lu + ru <= m,
                    NoOvfOp::Sub => lu >= ru,
                    NoOvfOp::Mul => lu.checked_mul(ru).map(|p| p <= m).unwrap_or(false),
                }
            };
            Some(ok)
        }
    }
}

// ============================================================================
// Tier 1: Fast Unsigned Fact Closure
// ============================================================================

fn flatten_facts(facts: &[Ip]) -> Vec<Ip> {
    let mut out = Vec::with_capacity(facts.len());
    fn go(p: &Ip, out: &mut Vec<Ip>) {
        match p {
            Ip::And(ps) => {
                for sub in ps {
                    go(sub, out);
                }
            }
            Ip::Bool(true) => {}
            other => out.push(other.clone()),
        }
    }
    for f in facts {
        go(f, &mut out);
    }
    out
}

fn complementary_guards(g1: &Ip, g2: &Ip) -> bool {
    match (g1, g2) {
        (Ip::Not(p), q) | (q, Ip::Not(p)) if p.as_ref() == q => true,
        (Ip::Cmp(op1, a1, b1, s1), Ip::Cmp(op2, a2, b2, s2))
            if s1 == s2 && a1 == a2 && b1 == b2 && op1.negate() == *op2 =>
        {
            true
        }
        _ => false,
    }
}

fn strip_zero_arith(mut ix: &Ix) -> &Ix {
    loop {
        match ix {
            Ix::BinOp(IxBinOp::Sub, l, r, w)
                if l.width() == *w
                    && r.width() == *w
                    && ix_signed(l) == ix_signed(ix)
                    && matches!(eval_const_ix(r), Some((0, _))) =>
            {
                ix = l;
            }
            Ix::BinOp(IxBinOp::Add, l, r, w)
                if l.width() == *w
                    && r.width() == *w
                    && ix_signed(l) == ix_signed(ix)
                    && matches!(eval_const_ix(r), Some((0, _))) =>
            {
                ix = l;
            }
            Ix::BinOp(IxBinOp::Add, l, r, w)
                if l.width() == *w
                    && r.width() == *w
                    && ix_signed(r) == ix_signed(ix)
                    && matches!(eval_const_ix(l), Some((0, _))) =>
            {
                ix = r;
            }
            _ => return ix,
        }
    }
}

fn match_add_const(ix: &Ix, w: u32) -> Option<(&Ix, u128)> {
    if let Ix::BinOp(IxBinOp::Add, l, r, w2) = ix {
        if *w2 == w && l.width() == w && r.width() == w && !ix_signed(l) && !ix_signed(r) {
            if let Some((rv, _)) = eval_const_ix(r) {
                return Some((l.as_ref(), rv & bv_mask(w)));
            }
            if let Some((lv, _)) = eval_const_ix(l) {
                return Some((r.as_ref(), lv & bv_mask(w)));
            }
        }
    }
    None
}

// Arithmetic identities below apply to operands in the same bitvector sort.
fn operands(expr: &Ix, op: IxBinOp) -> Option<(&Ix, &Ix)> {
    match expr {
        Ix::BinOp(actual, l, r, w)
            if *actual == op
                && l.width() == *w
                && r.width() == *w
                && !ix_signed(l)
                && !ix_signed(r) =>
        {
            Some((l, r))
        }
        _ => None,
    }
}

struct FactIndex {
    fact_set: HashSet<Ip>,
    eqs: HashMap<Ix, Vec<Ix>>,
    ule_out: HashMap<Ix, HashSet<Ix>>,
    ult_out: HashMap<Ix, HashSet<Ix>>,
    nonzero: HashSet<Ix>,
    branch_choices: HashMap<Ix, Vec<(Ix, Ix)>>,
}

impl FactIndex {
    fn build(flat: &[Ip]) -> Self {
        let mut fact_set = HashSet::with_capacity(flat.len());
        let mut eqs: HashMap<Ix, Vec<Ix>> = HashMap::new();
        let mut ule_out: HashMap<Ix, HashSet<Ix>> = HashMap::new();
        let mut ult_out: HashMap<Ix, HashSet<Ix>> = HashMap::new();
        let mut nonzero: HashSet<Ix> = HashSet::new();
        let mut branch_choices: HashMap<Ix, Vec<(Ix, Ix)>> = HashMap::new();
        let mut guarded_eqs: HashMap<Ix, Vec<(Ip, Ix)>> = HashMap::new();

        for f in flat {
            fact_set.insert(f.clone());
            match f {
                Ip::Cmp(IxCmpOp::Eq, a, b, _) => {
                    if same_unsigned_width(a, b) {
                        eqs.entry(a.clone()).or_default().push(b.clone());
                        eqs.entry(b.clone()).or_default().push(a.clone());
                        ule_out.entry(a.clone()).or_default().insert(b.clone());
                        ule_out.entry(b.clone()).or_default().insert(a.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Le, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ule_out.entry(a.clone()).or_default().insert(b.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Ge, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ule_out.entry(b.clone()).or_default().insert(a.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Lt, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ult_out.entry(a.clone()).or_default().insert(b.clone());
                        ule_out.entry(a.clone()).or_default().insert(b.clone());
                        nonzero.insert(b.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Gt, a, b, false) => {
                    if same_unsigned_width(a, b) {
                        ult_out.entry(b.clone()).or_default().insert(a.clone());
                        ule_out.entry(b.clone()).or_default().insert(a.clone());
                        nonzero.insert(a.clone());
                    }
                }
                Ip::Cmp(IxCmpOp::Ne, a, b, _) => {
                    if !ix_signed(a) && matches!(eval_const_ix(b), Some((0, _))) {
                        nonzero.insert(a.clone());
                    }
                    if !ix_signed(b) && matches!(eval_const_ix(a), Some((0, _))) {
                        nonzero.insert(b.clone());
                    }
                }
                Ip::Not(inner) => match inner.as_ref() {
                    Ip::Cmp(IxCmpOp::Eq, a, b, _) => {
                        if !ix_signed(a) && matches!(eval_const_ix(b), Some((0, _))) {
                            nonzero.insert(a.clone());
                        }
                        if !ix_signed(b) && matches!(eval_const_ix(a), Some((0, _))) {
                            nonzero.insert(b.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Gt, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ule_out.entry(a.clone()).or_default().insert(b.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Lt, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ule_out.entry(b.clone()).or_default().insert(a.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Ge, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ult_out.entry(a.clone()).or_default().insert(b.clone());
                            ule_out.entry(a.clone()).or_default().insert(b.clone());
                            nonzero.insert(b.clone());
                        }
                    }
                    Ip::Cmp(IxCmpOp::Le, a, b, false) => {
                        if same_unsigned_width(a, b) {
                            ult_out.entry(b.clone()).or_default().insert(a.clone());
                            ule_out.entry(b.clone()).or_default().insert(a.clone());
                            nonzero.insert(a.clone());
                        }
                    }
                    _ => {}
                },
                Ip::Or(ps) if ps.len() == 2 => {
                    match (&ps[0], &ps[1]) {
                        (Ip::Cmp(IxCmpOp::Eq, v1, t, _), Ip::Cmp(IxCmpOp::Eq, v2, f_ix, _))
                            if v1 == v2 && same_unsigned_width(v1, t) && same_unsigned_width(v1, f_ix) =>
                        {
                            branch_choices
                                .entry(v1.clone())
                                .or_default()
                                .push((t.clone(), f_ix.clone()));
                        }
                        (g, Ip::Cmp(IxCmpOp::Eq, v, val, _))
                        | (Ip::Cmp(IxCmpOp::Eq, v, val, _), g)
                            if same_unsigned_width(v, val) =>
                        {
                            guarded_eqs
                                .entry(v.clone())
                                .or_default()
                                .push((g.clone(), val.clone()));
                            if matches!(val, Ix::Var(_, _, _)) {
                                guarded_eqs
                                    .entry(val.clone())
                                    .or_default()
                                    .push((g.clone(), v.clone()));
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        // Complementary guarded equalities: (or ~c (= v t)) /\ (or c (= v f)) => v = ite(c, t, f)
        for (v, gvs) in &guarded_eqs {
            for i in 0..gvs.len() {
                let (ref g1, ref val1) = gvs[i];
                for (g2, val2) in &gvs[i + 1..] {
                    if complementary_guards(g1, g2) {
                        branch_choices
                            .entry(v.clone())
                            .or_default()
                            .push((val1.clone(), val2.clone()));
                        // When g2 holds, g1 (= ~g2) is false so v = val1; when g1 holds, v = val2.
                        let mut add_ite_bounds = |cond: &Ip, tval: &Ix, fval: &Ix| {
                            if let Ip::Cmp(op, a, b, false) = cond {
                                if same_unsigned_width(a, b) {
                                    match op {
                                        IxCmpOp::Lt | IxCmpOp::Le => {
                                            if tval == a && fval == b {
                                                ule_out.entry(v.clone()).or_default().insert(a.clone());
                                                ule_out.entry(v.clone()).or_default().insert(b.clone());
                                            } else if tval == b && fval == a {
                                                ule_out.entry(a.clone()).or_default().insert(v.clone());
                                                ule_out.entry(b.clone()).or_default().insert(v.clone());
                                            }
                                        }
                                        IxCmpOp::Gt | IxCmpOp::Ge => {
                                            if tval == b && fval == a {
                                                ule_out.entry(v.clone()).or_default().insert(a.clone());
                                                ule_out.entry(v.clone()).or_default().insert(b.clone());
                                            } else if tval == a && fval == b {
                                                ule_out.entry(a.clone()).or_default().insert(v.clone());
                                                ule_out.entry(b.clone()).or_default().insert(v.clone());
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        };
                        add_ite_bounds(g2, val1, val2);
                        add_ite_bounds(g1, val2, val1);
                    }
                }
            }
        }
        Self {
            fact_set,
            eqs,
            ule_out,
            ult_out,
            nonzero,
            branch_choices,
        }
    }

    fn ule_reachable(&self, start: &Ix, target: &Ix) -> bool {
        if start == target {
            return true;
        }
        let mut visited = HashSet::new();
        let mut stack = vec![start];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(nexts) = self.ule_out.get(cur) {
                for n in nexts {
                    if n == target {
                        return true;
                    }
                    if !visited.contains(n) {
                        stack.push(n);
                    }
                }
            }
        }
        false
    }

    fn ult_reachable(&self, start: &Ix, target: &Ix) -> bool {
        // BFS tracking whether we took at least one strict `<` edge
        let mut visited_le = HashSet::new();
        let mut visited_lt = HashSet::new();
        let mut stack = vec![(start, false)];
        while let Some((cur, strict)) = stack.pop() {
            let set = if strict { &mut visited_lt } else { &mut visited_le };
            if !set.insert(cur) {
                continue;
            }
            if let Some(strict_nexts) = self.ult_out.get(cur) {
                for n in strict_nexts {
                    if n == target {
                        return true;
                    }
                    if !visited_lt.contains(n) {
                        stack.push((n, true));
                    }
                }
            }
            if let Some(le_nexts) = self.ule_out.get(cur) {
                for n in le_nexts {
                    if strict && n == target {
                        return true;
                    }
                    let next_set = if strict { &visited_lt } else { &visited_le };
                    if !next_set.contains(n) {
                        stack.push((n, strict));
                    }
                }
            }
        }
        false
    }

    fn is_nonzero(&self, x: &Ix) -> bool {
        let w = x.width();
        if let Some((v, _)) = eval_const_ix(x) {
            return (v & bv_mask(w)) != 0;
        }
        if self.nonzero.contains(x) {
            return true;
        }
        if let Some(al) = self.eqs.get(x) {
            for eq in al {
                if self.nonzero.contains(eq) {
                    return true;
                }
                if let Some((v, _)) = eval_const_ix(eq) {
                    if (v & bv_mask(w)) != 0 {
                        return true;
                    }
                }
            }
        }
        self.const_ule(1, x, w)
    }

    /// Check whether facts establish `need <=u rhs` (at width `w`, unsigned).
    fn const_ule(&self, need: u128, rhs: &Ix, w: u32) -> bool {
        if rhs.width() != w || ix_signed(rhs) {
            return false;
        }
        if need == 0 {
            return true;
        }
        if let Some((rv, _)) = eval_const_ix(rhs) {
            if (rv & bv_mask(w)) >= need {
                return true;
            }
        }
        for (k, _) in &self.ule_out {
            if let Ix::Lit(kv, kw) = k {
                if *kw == w && bv_unsigned(*kv, w) >= need && self.ule_reachable(k, rhs) {
                    return true;
                }
            }
        }
        for (k, _) in &self.ult_out {
            if let Ix::Lit(kv, kw) = k {
                if *kw == w
                    && bv_unsigned(*kv, w).saturating_add(1) >= need
                    && self.ult_reachable(k, rhs)
                {
                    return true;
                }
            }
        }
        false
    }

    fn ule_or_const(&self, a: &Ix, b: &Ix, w: u32) -> bool {
        if a.width() != w || b.width() != w || ix_signed(a) || ix_signed(b) {
            return false;
        }
        if self.ule_reachable(a, b) {
            return true;
        }
        if let Some((av, _)) = eval_const_ix(a) {
            return self.const_ule(av & bv_mask(w), b, w);
        }
        false
    }

    /// Sound constant unsigned upper bound of `ix` (always <= bv_mask(ix.width())).
    fn const_ub(&self, ix: &Ix, depth: usize) -> u128 {
        let w = ix.width();
        let max_u = bv_mask(w);
        if ix_signed(ix) {
            return max_u;
        }
        if let Some((cv, _)) = eval_const_ix(ix) {
            return cv & max_u;
        }
        if depth > 2 {
            return max_u;
        }
        let structural = match ix {
            Ix::BinOp(IxBinOp::BitAnd, l, r, bw) if *bw == w && l.width() == w && r.width() == w => {
                self.const_ub(l, depth + 1).min(self.const_ub(r, depth + 1))
            }
            Ix::BinOp(IxBinOp::Add, l, r, bw)
                if *bw == w && l.width() == w && r.width() == w && !ix_signed(l) && !ix_signed(r) =>
            {
                self.const_ub(l, depth + 1)
                    .checked_add(self.const_ub(r, depth + 1))
                    .filter(|&s| s <= max_u)
                    .unwrap_or(max_u)
            }
            Ix::BinOp(IxBinOp::Mul, l, r, bw)
                if *bw == w && l.width() == w && r.width() == w && !ix_signed(l) && !ix_signed(r) =>
            {
                self.const_ub(l, depth + 1)
                    .checked_mul(self.const_ub(r, depth + 1))
                    .filter(|&p| p <= max_u)
                    .unwrap_or(max_u)
            }
            Ix::BinOp(IxBinOp::Shl, l, r, bw) if *bw == w && l.width() == w && !ix_signed(l) => {
                if let Some((sv, _)) = eval_const_ix(r) {
                    if sv < (w as u128) {
                        let lu = self.const_ub(l, depth + 1);
                        let sh = sv as u32;
                        lu.checked_shl(sh)
                            .filter(|&p| p <= max_u && (p >> sh) == lu)
                            .unwrap_or(max_u)
                    } else {
                        max_u
                    }
                } else {
                    max_u
                }
            }
            Ix::BinOp(IxBinOp::LShr, l, r, bw) if *bw == w && l.width() == w => {
                let lu = self.const_ub(l, depth + 1);
                if let Some((sv, _)) = eval_const_ix(r) {
                    if sv < (w as u128) {
                        lu >> (sv as u32)
                    } else {
                        lu
                    }
                } else {
                    lu
                }
            }
            Ix::Cast(IxCastOp::Zext, a, fw, _) => {
                self.const_ub(a, depth + 1).min(bv_mask(*fw))
            }
            Ix::Cast(IxCastOp::Trunc, _, _, tw) => bv_mask(*tw),
            _ => max_u,
        };
        let mut best = structural;
        let mut cands = vec![ix];
        if let Some(al) = self.eqs.get(ix) {
            cands.extend(al.iter());
        }
        for &cand in &cands {
            if cand != ix && cand.width() == w && !ix_signed(cand) {
                best = best.min(self.const_ub(cand, depth + 1));
            }
            if let Some(us) = self.ule_out.get(cand) {
                for u in us {
                    if u.width() == w && !ix_signed(u) {
                        if let Some((uv, _)) = eval_const_ix(u) {
                            best = best.min(uv & max_u);
                        }
                    }
                }
            }
            if let Some(us) = self.ult_out.get(cand) {
                for u in us {
                    if u.width() == w && !ix_signed(u) {
                        if let Some((uv, _)) = eval_const_ix(u) {
                            let uu = uv & max_u;
                            if uu > 0 {
                                best = best.min(uu - 1);
                            }
                        }
                    }
                }
            }
        }
        if let Some(pairs) = self.branch_choices.get(ix) {
            for (t, f_ix) in pairs {
                if t.width() == w && f_ix.width() == w && !ix_signed(t) && !ix_signed(f_ix) {
                    let tu = self.const_ub(t, depth + 1);
                    let fu = self.const_ub(f_ix, depth + 1);
                    best = best.min(tu.max(fu));
                }
            }
        }
        best
    }

    /// Largest known non-negative constant S such that `x <=u n /\ S <=u (n - x)` (no wrap).
    fn const_slack(&self, x: &Ix, n: &Ix, w: u32) -> Option<u128> {
        if x.width() != w || n.width() != w || ix_signed(x) || ix_signed(n) {
            return None;
        }
        let max_u = bv_mask(w);
        let mut best: Option<u128> = None;
        fn bump(best: &mut Option<u128>, s: u128) {
            *best = Some(match *best {
                Some(cur) => cur.max(s),
                None => s,
            });
        }
        if self.ult_reachable(x, n) {
            bump(&mut best, 1);
        }
        if self.ule_reachable(x, n) {
            bump(&mut best, 0);
        }
        if let Some((nv, _)) = eval_const_ix(n) {
            let nu = nv & max_u;
            let xu = self.const_ub(x, 0);
            if xu <= nu {
                bump(&mut best, nu - xu);
            }
        }
        if best.is_some() {
            let diff = Ix::BinOp(IxBinOp::Sub, Box::new(n.clone()), Box::new(x.clone()), w);
            for (k, _) in &self.ule_out {
                if let Ix::Lit(kv, kw) = k {
                    if *kw == w && self.ule_reachable(k, &diff) {
                        bump(&mut best, bv_unsigned(*kv, w));
                    }
                }
            }
            for (k, _) in &self.ult_out {
                if let Ix::Lit(kv, kw) = k {
                    if *kw == w && self.ult_reachable(k, &diff) {
                        let ku = bv_unsigned(*kv, w);
                        if ku < max_u {
                            bump(&mut best, ku + 1);
                        }
                    }
                }
            }
        }
        // Pre-subtracted limits: x <=u (n - k) or x <u (n - k) when k <=u n (no underflow)
        let mut n_cands: HashSet<&Ix> = HashSet::new();
        n_cands.insert(n);
        if let Some(al) = self.eqs.get(n) {
            for e in al {
                n_cands.insert(e);
            }
        }
        let scan_sub = |m: &Ix, strict: bool, best: &mut Option<u128>| {
            let mut mcands = vec![m];
            if let Some(al) = self.eqs.get(m) {
                mcands.extend(al.iter());
            }
            for mc in mcands {
                if let Ix::BinOp(IxBinOp::Sub, n2, k, w2) = mc {
                    if *w2 == w && n_cands.contains(n2.as_ref()) && k.width() == w && !ix_signed(k)
                    {
                        if let Some((kv, _)) = eval_const_ix(k) {
                            let ku = kv & max_u;
                            if self.const_ule(ku, n, w) {
                                if strict {
                                    if ku < max_u {
                                        bump(best, ku + 1);
                                    }
                                } else {
                                    bump(best, ku);
                                }
                            }
                        } else if self.ule_or_const(k, n, w) {
                            if self.is_nonzero(k) {
                                bump(best, if strict { 2u128.min(max_u) } else { 1 });
                            } else if strict {
                                bump(best, 1);
                            } else {
                                bump(best, 0);
                            }
                        }
                    }
                }
            }
        };
        // Walk all ule/ult targets reachable from x (1-hop + eq aliases)
        let mut x_cands = vec![x];
        if let Some(al) = self.eqs.get(x) {
            x_cands.extend(al.iter());
        }
        for xc in x_cands {
            if let Some(us) = self.ule_out.get(xc) {
                for m in us {
                    scan_sub(m, false, &mut best);
                }
            }
            if let Some(us) = self.ult_out.get(xc) {
                for m in us {
                    scan_sub(m, true, &mut best);
                }
            }
        }
        best
    }

    // Each candidate is equal to the argument in this proof context.
    fn aliases<'a>(&'a self, x: &'a Ix) -> impl Iterator<Item = &'a Ix> {
        std::iter::once(x).chain(self.eqs.get(x).into_iter().flatten())
    }

    // Prove start + need <= end over mathematical unsigned integers. A
    // lower bound on the BITVECTOR end - start only carries this meaning
    // once we independently know that the subtraction does not wrap.
    fn gap(&self, start: &Ix, end: &Ix, need: u128) -> bool {
        let w = start.width();
        if w != end.width() || ix_signed(start) || ix_signed(end) || need > bv_mask(w) {
            return false;
        }
        if need == 0 {
            return self.ule_reachable(start, end);
        }
        if need == 1 && self.ult_reachable(start, end) {
            return true;
        }
        // The SIMD loop form checks n >= k and i <= n - k. Without
        // the first guard the subtracted limit might itself have wrapped.
        if self.ule_out.get(start).is_some_and(|limits| {
            limits.iter().any(|limit| {
                let Some((n, k @ Ix::Lit(v, _))) = operands(limit, IxBinOp::Sub) else {
                    return false;
                };
                n == end && bv_unsigned(*v, w) >= need && self.ule_reachable(k, n)
            })
        }) {
            return true;
        }
        if !self.ule_reachable(start, end) {
            return false;
        }
        let diff = Ix::BinOp(
            IxBinOp::Sub,
            Box::new(end.clone()),
            Box::new(start.clone()),
            w,
        );
        if need == 1
            && (self.is_nonzero(&diff)
                || self
                    .fact_set
                    .contains(&Ip::Cmp(IxCmpOp::Ne, start.clone(), end.clone(), false)))
        {
            return true;
        }
        // A vector tail often excludes 0, 1, ..., need-1 explicitly.
        if need <= 8
            && self.aliases(&diff).any(|x| {
                (0..need).all(|k| {
                    self.fact_set.contains(&Ip::Cmp(
                        IxCmpOp::Ne,
                        x.clone(),
                        Ix::Lit(k as i128, w),
                        false,
                    ))
                })
            })
        {
            return true;
        }
        self.ule_out.keys().any(|k| match k {
            Ix::Lit(v, kw) if *kw == w => {
                let lower = bv_unsigned(*v, w);
                (lower >= need && self.ule_reachable(k, &diff))
                    || (lower == need - 1 && self.ult_reachable(k, &diff))
            }
            _ => false,
        })
    }

    // A gap established up to an intermediate end remains valid when
    // widening the slice. Do not feed derived facts back into the index.
    fn room(&self, start: &Ix, end: &Ix, need: u128) -> bool {
        // A decoded prefix of known length consumes part of a proven
        // gap. Check the whole span before advancing the start, so that
        // neither the addition nor the remaining length can wrap.
        if let Some((base, Ix::Lit(step, w))) = operands(start, IxBinOp::Add) {
            if *w == start.width()
                && *w == end.width()
                && need
                    .checked_add(bv_unsigned(*step, *w))
                    .is_some_and(|span| self.gap(base, end, span))
            {
                return true;
            }
        }
        self.gap(start, end, need)
            || self.ule_out.get(start).is_some_and(|ends| {
                ends.iter()
                    .any(|e| e != end && self.ule_reachable(e, end) && self.gap(start, e, need))
            })
    }

    fn can_advance(&self, x: &Ix, by: u128) -> bool {
        self.ule_out
            .get(x)
            .is_some_and(|ends| ends.iter().any(|end| self.gap(x, end, by)))
            || self.aliases(x).any(|e| {
                if let Some((n, k)) = operands(e, IxBinOp::Sub) {
                    return self.ule_reachable(k, n) && by == 1 && self.is_nonzero(k);
                }
                false
            })
    }

    // Bound the offset of an unrolled load such as off + i * 4.
    fn offset_bound(&self, x: &Ix) -> Option<u128> {
        if let Ix::Lit(v, w) = x {
            return Some(bv_unsigned(*v, *w));
        }
        let (index, stride) = operands(x, IxBinOp::Mul)?;
        let Ix::Lit(k, w) = stride else { return None };
        self.ult_out
            .get(index)?
            .iter()
            .filter_map(|limit| {
                let Ix::Lit(v, _) = limit else { return None };
                bv_unsigned(*v, *w)
                    .checked_sub(1)?
                    .checked_mul(bv_unsigned(*k, *w))
            })
            .min()
    }

    fn unsigned_bound(&self, a: &Ix, b: &Ix, strict: bool, depth: usize) -> bool {
        if a.width() != b.width() || ix_signed(a) || ix_signed(b) || depth > 5 {
            return false;
        }
        let prove = |x: &Ix, y: &Ix, lt: bool| {
            let op = if lt { IxCmpOp::Lt } else { IxCmpOp::Le };
            self.is_implied(&Ip::Cmp(op, x.clone(), y.clone(), false), depth + 1)
        };
        for lhs in self.aliases(a) {
            if let Some((end, off)) = operands(lhs, IxBinOp::Sub) {
                // A sub-slice can be widened at either end.
                for rhs in self.aliases(b) {
                    if let Some((n, start)) = operands(rhs, IxBinOp::Sub) {
                        if (self.ule_reachable(start, off) || matches!(start, Ix::Lit(0, _)))
                            && prove(end, n, strict)
                            && prove(off, end, false)
                        {
                            return true;
                        }
                    }
                }
                if self.ule_reachable(end, b)
                    && (!strict || self.is_nonzero(off) || self.ult_reachable(end, b))
                    && (self.ule_reachable(off, end)
                        || (matches!(off, Ix::Lit(1, _)) && self.is_nonzero(end)))
                {
                    return true;
                }
            }
            let (start, inc) = if let Some((x, y)) = operands(lhs, IxBinOp::Add) {
                // Loop over a bounded prefix: start <= n - len, len <= n,
                // i < len imply start + i < n.
                if self.ule_out.get(x).is_some_and(|limits| {
                    limits.iter().any(|limit| {
                        let Some((n, len)) = operands(limit, IxBinOp::Sub) else {
                            return false;
                        };
                        self.ule_reachable(n, b)
                            && self.ule_reachable(len, n)
                            && self.ult_reachable(y, len)
                    })
                }) {
                    return true;
                }
                if let Some((delta, Ix::Lit(1, _))) = operands(y, IxBinOp::LShr) {
                    // Binary search: lo + ((hi - lo) >> 1) < hi.
                    if let Some((hi, lo)) = operands(delta, IxBinOp::Sub) {
                        if x == lo && self.ult_reachable(lo, hi) && self.ule_reachable(hi, b) {
                            return true;
                        }
                    }
                }
                let Some(k) = self.offset_bound(y) else {
                    continue;
                };
                if k == 1 && !strict && prove(x, b, true) {
                    return true;
                }
                (x, k)
            } else {
                (lhs, 0)
            };
            let Some(need) = inc.checked_add(u128::from(strict)) else {
                continue;
            };
            for rhs in self.aliases(b) {
                if let Some((n, k)) = operands(rhs, IxBinOp::Sub) {
                    if let Ix::Lit(v, w) = k {
                        if need
                            .checked_add(bv_unsigned(*v, *w))
                            .is_some_and(|d| self.room(start, n, d))
                        {
                            return true;
                        }
                    }
                    if let Ix::Lit(v, w) = lhs {
                        let len = bv_unsigned(*v, *w);
                        if len
                            .checked_add(u128::from(strict))
                            .is_some_and(|d| self.room(k, n, d))
                        {
                            return true;
                        }
                    }
                }
                if let Some((x, Ix::Lit(v, w))) = operands(rhs, IxBinOp::Add) {
                    // Monotonicity requires room for the *right* addition.
                    let step = bv_unsigned(*v, *w);
                    if need <= step && self.ule_reachable(start, x) && self.can_advance(x, step) {
                        return true;
                    }
                }
                if need > 0 && self.room(start, rhs, need) {
                    return true;
                }
            }
        }
        false
    }

    fn is_implied(&self, goal: &Ip, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        if eval_const_ip(goal) == Some(true) || self.fact_set.contains(goal) {
            return true;
        }
        match goal {
            Ip::And(ps) => ps.iter().all(|p| self.is_implied(p, depth + 1)),
            Ip::Or(ps) => ps.iter().any(|p| self.is_implied(p, depth + 1)),
            Ip::Cmp(IxCmpOp::Eq, a, b, _) => a == b || self.eqs.get(a).map_or(false, |v| v.contains(b)),
            Ip::Cmp(IxCmpOp::Le, a, b, false) => {
                let a_norm = strip_zero_arith(a);
                let b_norm = strip_zero_arith(b);
                if a_norm != a || b_norm != b {
                    if self.is_implied(
                        &Ip::Cmp(IxCmpOp::Le, a_norm.clone(), b_norm.clone(), false),
                        depth + 1,
                    ) {
                        return true;
                    }
                }
                let cw = a.width().max(b.width());
                if widens_signed(a, cw) || widens_signed(b, cw) {
                    return false;
                }
                if let Some((0, _)) = eval_const_ix(a) {
                    return true;
                }
                if self.ule_reachable(a, b) {
                    return true;
                }
                let mut a_cands = vec![a];
                if let Some(al) = self.eqs.get(a) {
                    a_cands.extend(al.iter());
                }
                if a.width() == cw && b.width() == cw && !ix_signed(a) && !ix_signed(b) {
                    if let Some((bv, _)) = eval_const_ix(b) {
                        if self.const_ub(a, 0) <= (bv & bv_mask(cw)) {
                            return true;
                        }
                    }
                    if let Some((av, _)) = eval_const_ix(a) {
                        if self.const_ule(av & bv_mask(cw), b, cw) {
                            return true;
                        }
                    }
                    // Bounded-step addition (following `=` aliases):
                    // `(+ x d) <=u b` when `const_ub(d) <= slack(x, b)`
                    for &ac in &a_cands {
                        if let Ix::BinOp(IxBinOp::Add, x, y, wa) = ac {
                            if *wa == cw
                                && x.width() == cw
                                && y.width() == cw
                                && !ix_signed(ac)
                            {
                                for (base, delta) in [(x.as_ref(), y.as_ref()), (y.as_ref(), x.as_ref())] {
                                    let du = self.const_ub(delta, 0);
                                    if let Some(sl) = self.const_slack(base, b, cw) {
                                        if du <= sl {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // `(+ x d) <=u (- n k2)` / `a <=u (- n k2)` / `k <=u (- n x)`
                    if let Ix::BinOp(IxBinOp::Sub, n, k2, wb) = b {
                        if *wb == cw && n.width() == cw && k2.width() == cw && !ix_signed(n) && !ix_signed(k2) {
                            if let Some((k2v, _)) = eval_const_ix(k2) {
                                let k2u = k2v & bv_mask(cw);
                                if let Some(sl) = self.const_slack(a, n, cw) {
                                    if k2u <= sl {
                                        return true;
                                    }
                                }
                                for &ac in &a_cands {
                                    if let Ix::BinOp(IxBinOp::Add, x, y, wa) = ac {
                                        if *wa == cw
                                            && x.width() == cw
                                            && y.width() == cw
                                            && !ix_signed(ac)
                                        {
                                            for (base, delta) in [(x.as_ref(), y.as_ref()), (y.as_ref(), x.as_ref())] {
                                                let du = self.const_ub(delta, 0);
                                                if let Some(need) = du.checked_add(k2u) {
                                                    if need <= bv_mask(cw) {
                                                        if let Some(sl) = self.const_slack(base, n, cw) {
                                                            if need <= sl {
                                                                return true;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if let Some((av, _)) = eval_const_ix(a) {
                                if let Some(sl) = self.const_slack(k2, n, cw) {
                                    if (av & bv_mask(cw)) <= sl {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                    // Monotone non-overflowing addition on RHS: `a <=u x` /\ `no-ovf(+u, x, y)` => `a <=u (+ x y)`
                    let mut b_cands = vec![b];
                    if let Some(bl) = self.eqs.get(b) {
                        b_cands.extend(bl.iter());
                    }
                    for &bc in &b_cands {
                        if let Ix::BinOp(IxBinOp::Add, x, y, wb) = bc {
                            if *wb == cw
                                && x.width() == cw
                                && y.width() == cw
                                && !ix_signed(bc)
                                && (self.ule_reachable(a, x) || self.ule_reachable(a, y))
                                && self.is_implied(
                                    &Ip::NoOvf(
                                        NoOvfOp::Add,
                                        x.as_ref().clone(),
                                        y.as_ref().clone(),
                                        cw,
                                        false,
                                    ),
                                    depth + 1,
                                )
                            {
                                return true;
                            }
                        }
                    }
                }
                // `a < b` implies `a + 1 <= b` (unsigned)
                // and `x <= b /\ y <= (b - x)` implies `x + y <= b` (unsigned, no wrap)
                for &ac in &a_cands {
                    if let Ix::BinOp(IxBinOp::Add, x, y, w) = ac {
                        if b.width() == *w
                            && x.width() == *w
                            && y.width() == *w
                            && !ix_signed(ac)
                            && !ix_signed(b)
                        {
                            if let Some((1, _)) = eval_const_ix(y) {
                                if self.ult_reachable(x, b) {
                                    return true;
                                }
                            }
                            if let Some((1, _)) = eval_const_ix(x) {
                                if self.ult_reachable(y, b) {
                                    return true;
                                }
                            }
                            let sub_bx = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), x.clone(), *w);
                            if self.ule_reachable(x, b) && self.ule_reachable(y, &sub_bx) {
                                return true;
                            }
                            let sub_by = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), y.clone(), *w);
                            if self.ule_reachable(y, b) && self.ule_reachable(x, &sub_by) {
                                return true;
                            }
                        }
                    }
                }
                // Reverse-step subtraction: (- x y) <=u b when y <=u x and x <=u b (same width, unsigned)
                if !ix_signed(a) && !ix_signed(b) {
                    let mut cands = vec![a];
                    if let Some(al) = self.eqs.get(a) {
                        cands.extend(al.iter());
                    }
                    for cand in &cands {
                        if let Ix::BinOp(IxBinOp::Sub, x, y, w) = cand {
                            if b.width() == *w
                                && x.width() == *w
                                && y.width() == *w
                                && !ix_signed(cand)
                                && self.ule_or_const(y, x, *w)
                                && self.ule_reachable(x, b)
                            {
                                return true;
                            }
                        }
                        // `(bitand x m) <= m` and `(bitand x m) <= x`
                        if let Ix::BinOp(IxBinOp::BitAnd, l, r, w) = cand {
                            if b.width() == *w
                                && l.width() == *w
                                && r.width() == *w
                                && !ix_signed(cand)
                                && (self.ule_reachable(l, b) || self.ule_reachable(r, b))
                            {
                                return true;
                            }
                        }
                    }
                    // Monotone subtraction: (- end s) <=u (- n s) when s <=u end <=u n (same width, unsigned)
                    if let Ix::BinOp(IxBinOp::Sub, n, s, wb) = b {
                        if n.width() == *wb && s.width() == *wb && !ix_signed(n) && !ix_signed(s) {
                            for cand in &cands {
                                if let Ix::BinOp(IxBinOp::Sub, end, s2, w2) = cand {
                                    if *w2 == *wb
                                        && end.width() == *wb
                                        && s2.width() == *wb
                                        && !ix_signed(end)
                                        && !ix_signed(s2)
                                        && (s2 == s
                                            || self
                                                .eqs
                                                .get(s.as_ref())
                                                .map_or(false, |v| v.contains(s2.as_ref())))
                                        && self.ule_reachable(s, end)
                                        && self.ule_reachable(end, n)
                                    {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
                // `(bitand x m) <= m` and `(bitand x m) <= x`
                if let Ix::BinOp(IxBinOp::BitAnd, l, r, w) = a {
                    if b.width() == *w
                        && l.width() == *w
                        && r.width() == *w
                        && !ix_signed(a)
                        && !ix_signed(b)
                        && (self.ule_reachable(l, b) || self.ule_reachable(r, b))
                    {
                        return true;
                    }
                }
                // Branch choices for `<=u`
                if depth < 2 {
                    if let Some(pairs) = self.branch_choices.get(a) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, t.clone(), b.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, f_ix.clone(), b.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                    if let Some(pairs) = self.branch_choices.get(b) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, a.clone(), t.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Le, a.clone(), f_ix.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                }
                self.unsigned_bound(a, b, false, depth)
            }
            Ip::Cmp(IxCmpOp::Ge, a, b, false) => {
                self.is_implied(&Ip::Cmp(IxCmpOp::Le, b.clone(), a.clone(), false), depth + 1)
            }
            Ip::Cmp(IxCmpOp::Lt, a, b, false) => {
                let cw = a.width().max(b.width());
                if widens_signed(a, cw) || widens_signed(b, cw) {
                    return false;
                }
                if self.ult_reachable(a, b) {
                    return true;
                }
                if let Some((0, _)) = eval_const_ix(a) {
                    if !ix_signed(b) && self.is_nonzero(b) {
                        return true;
                    }
                }
                if a.width() == cw && b.width() == cw && !ix_signed(a) && !ix_signed(b) {
                    let max_u = bv_mask(cw);
                    if let Some((bv, _)) = eval_const_ix(b) {
                        let bu = bv & max_u;
                        if bu > 0 && self.const_ub(a, 0) < bu {
                            return true;
                        }
                    }
                    if let Some((av, _)) = eval_const_ix(a) {
                        let au = av & max_u;
                        if au < max_u && self.const_ule(au + 1, b, cw) {
                            return true;
                        }
                    }
                    if let Some((x, k)) = match_add_const(a, cw) {
                        if k < max_u {
                            if let Some(sl) = self.const_slack(x, b, cw) {
                                if k + 1 <= sl {
                                    return true;
                                }
                            }
                        }
                    }
                    if let Ix::BinOp(IxBinOp::Sub, n, k2, wb) = b {
                        if *wb == cw && n.width() == cw && k2.width() == cw && !ix_signed(n) && !ix_signed(k2) {
                            if let Some((k2v, _)) = eval_const_ix(k2) {
                                let k2u = k2v & max_u;
                                if k2u < max_u {
                                    if let Some(sl) = self.const_slack(a, n, cw) {
                                        if k2u + 1 <= sl {
                                            return true;
                                        }
                                    }
                                }
                                if let Some((x, k1u)) = match_add_const(a, cw) {
                                    if let Some(need) = k1u.checked_add(k2u).and_then(|s| s.checked_add(1)) {
                                        if need <= max_u {
                                            if let Some(sl) = self.const_slack(x, n, cw) {
                                                if need <= sl {
                                                    return true;
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if let Some((av, _)) = eval_const_ix(a) {
                                let au = av & max_u;
                                if au < max_u {
                                    if let Some(sl) = self.const_slack(k2, n, cw) {
                                        if au + 1 <= sl {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // `x <= b /\ y < (b - x)` implies `x + y < b` (unsigned, exact modular identity!)
                if let Ix::BinOp(IxBinOp::Add, x, y, w) = a {
                    if b.width() == *w
                        && x.width() == *w
                        && y.width() == *w
                        && !ix_signed(a)
                        && !ix_signed(b)
                    {
                        let sub_bx = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), x.clone(), *w);
                        if self.ule_reachable(x, b) && self.ult_reachable(y, &sub_bx) {
                            return true;
                        }
                        let sub_by = Ix::BinOp(IxBinOp::Sub, Box::new(b.clone()), y.clone(), *w);
                        if self.ule_reachable(y, b) && self.ult_reachable(x, &sub_by) {
                            return true;
                        }
                    }
                }
                // Non-wrapping positive step on RHS: `a <u (+ a d)` when `d != 0` and
                //   - `d == 1` with any strict upper bound `a <u u` (so `a < MAX`), or
                //   - `a <=u n` and `d <=u (- n a)` for some `n` (so `a + d <= n <= MAX`).
                if !ix_signed(a) && !ix_signed(b) {
                    let mut b_cands = vec![b];
                    if let Some(bl) = self.eqs.get(b) {
                        b_cands.extend(bl.iter());
                    }
                    for &bc in &b_cands {
                        if let Ix::BinOp(IxBinOp::Add, x, y, w) = bc {
                            if a.width() != *w
                                || x.width() != *w
                                || y.width() != *w
                                || ix_signed(bc)
                            {
                                continue;
                            }
                            let eq_a = |t: &Ix| {
                                t == a || self.eqs.get(a).map_or(false, |v| v.contains(t))
                            };
                            for (base, delta) in [(x.as_ref(), y.as_ref()), (y.as_ref(), x.as_ref())]
                            {
                                if !eq_a(base) || !self.is_nonzero(delta) {
                                    continue;
                                }
                                if let Some((dv, _)) = eval_const_ix(delta) {
                                    let has_same_w_ult = |src: &Ix| {
                                        self.ult_out.get(src).map_or(false, |v| {
                                            v.iter().any(|u| u.width() == *w && !ix_signed(u))
                                        })
                                    };
                                    if (dv & bv_mask(*w)) == 1
                                        && (has_same_w_ult(a) || has_same_w_ult(base))
                                    {
                                        return true;
                                    }
                                }
                                let mut upper_n: Vec<&Ix> = Vec::new();
                                for src in [a, base] {
                                    if let Some(us) = self.ule_out.get(src) {
                                        upper_n.extend(us.iter());
                                    }
                                    if let Some(us) = self.ult_out.get(src) {
                                        upper_n.extend(us.iter());
                                    }
                                }
                                for u in upper_n {
                                    if u.width() == *w && !ix_signed(u) {
                                        let sub_ub = Ix::BinOp(
                                            IxBinOp::Sub,
                                            Box::new(u.clone()),
                                            Box::new(base.clone()),
                                            *w,
                                        );
                                        let sub_ua = Ix::BinOp(
                                            IxBinOp::Sub,
                                            Box::new(u.clone()),
                                            Box::new(a.clone()),
                                            *w,
                                        );
                                        if self.ule_reachable(delta, &sub_ub)
                                            || self.ule_reachable(delta, &sub_ua)
                                        {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Reverse-step subtraction: (- x y) <u b when y <=u x <=u b and y != 0
                if !ix_signed(a) && !ix_signed(b) {
                    let mut cands = vec![a];
                    if let Some(al) = self.eqs.get(a) {
                        cands.extend(al.iter());
                    }
                    let mut b_cands = vec![b];
                    if let Some(bl) = self.eqs.get(b) {
                        b_cands.extend(bl.iter());
                    }
                    for cand in &cands {
                        if let Ix::BinOp(IxBinOp::Sub, x, y, w) = cand {
                            if b.width() == *w
                                && x.width() == *w
                                && y.width() == *w
                                && !ix_signed(cand)
                                && self.ule_or_const(y, x, *w)
                                && self.ule_reachable(x, b)
                                && self.is_nonzero(y)
                            {
                                return true;
                            }
                            // Antitone/monotone subtraction (key for `#:decreases (- limit i)`):
                            //   (- n y) <u (- n x)  when x <u y <=u n
                            //   (- n1 y) <u (- n2 y) when y <=u n1 <u n2
                            if depth < 2
                                && b.width() == *w
                                && x.width() == *w
                                && y.width() == *w
                                && !ix_signed(cand)
                            {
                                for bcand in &b_cands {
                                    if let Ix::BinOp(IxBinOp::Sub, bx, by, bw) = bcand {
                                        if *bw != *w
                                            || bx.width() != *w
                                            || by.width() != *w
                                            || ix_signed(bcand)
                                        {
                                            continue;
                                        }
                                        let same_hi = x == bx
                                            || self
                                                .eqs
                                                .get(x.as_ref())
                                                .map_or(false, |v| v.contains(bx.as_ref()));
                                        if same_hi
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Lt, (**by).clone(), (**y).clone(), false),
                                                depth + 1,
                                            )
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Le, (**y).clone(), (**x).clone(), false),
                                                depth + 1,
                                            )
                                        {
                                            return true;
                                        }
                                        let same_lo = y == by
                                            || self
                                                .eqs
                                                .get(y.as_ref())
                                                .map_or(false, |v| v.contains(by.as_ref()));
                                        if same_lo
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Le, (**y).clone(), (**x).clone(), false),
                                                depth + 1,
                                            )
                                            && self.is_implied(
                                                &Ip::Cmp(IxCmpOp::Lt, (**x).clone(), (**bx).clone(), false),
                                                depth + 1,
                                            )
                                        {
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Bitmask bound: (bitand l r) < b if l < b, r < b, or mask = b - 1 with b != 0
                if !ix_signed(a) && !ix_signed(b) {
                    let mut cands = vec![a];
                    if let Some(al) = self.eqs.get(a) {
                        cands.extend(al.iter());
                    }
                    for cand in cands {
                        if let Ix::BinOp(IxBinOp::BitAnd, l, r, w) = cand {
                            if b.width() != *w
                                || l.width() != *w
                                || r.width() != *w
                                || ix_signed(cand)
                            {
                                continue;
                            }
                            if self.ult_reachable(l, b) || self.ult_reachable(r, b) {
                                return true;
                            }
                            let is_b_minus_1 = |m: &Ix| {
                                let check = |mc: &Ix| match mc {
                                    Ix::BinOp(IxBinOp::Sub, n, k, sw) if *sw == *w => {
                                        eval_const_ix(k)
                                            .map_or(false, |(kv, _)| (kv & bv_mask(*w)) == 1)
                                            && (n.as_ref() == b
                                                || self
                                                    .eqs
                                                    .get(b)
                                                    .map_or(false, |v| v.contains(n)))
                                    }
                                    _ => false,
                                };
                                check(m) || self.eqs.get(m).map_or(false, |v| v.iter().any(check))
                            };
                            if (is_b_minus_1(l) || is_b_minus_1(r)) && self.is_nonzero(b) {
                                return true;
                            }
                        }
                    }
                }
                // Branch choices for `<u`
                if depth < 2 {
                    if let Some(pairs) = self.branch_choices.get(a) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, t.clone(), b.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, f_ix.clone(), b.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                    if let Some(pairs) = self.branch_choices.get(b) {
                        for (t, f_ix) in pairs {
                            if self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, a.clone(), t.clone(), false),
                                depth + 1,
                            ) && self.is_implied(
                                &Ip::Cmp(IxCmpOp::Lt, a.clone(), f_ix.clone(), false),
                                depth + 1,
                            ) {
                                return true;
                            }
                        }
                    }
                }
                self.unsigned_bound(a, b, true, depth)
            }
            Ip::Cmp(IxCmpOp::Gt, a, b, false) => {
                self.is_implied(&Ip::Cmp(IxCmpOp::Lt, b.clone(), a.clone(), false), depth + 1)
            }
            Ip::Cmp(IxCmpOp::Ne, a, b, _) => {
                if let Some((0, _)) = eval_const_ix(b) {
                    return !ix_signed(a) && self.is_nonzero(a);
                }
                if let Some((0, _)) = eval_const_ix(a) {
                    return !ix_signed(b) && self.is_nonzero(b);
                }
                false
            }
            Ip::NoOvf(NoOvfOp::Sub, x, y, w, false) => self.ule_or_const(y, x, *w),
            Ip::NoOvf(NoOvfOp::Add, x, y, w, false) => {
                if x.width() != *w || y.width() != *w || ix_signed(x) || ix_signed(y) {
                    return false;
                }
                let max_u = bv_mask(*w);
                if self
                    .const_ub(x, 0)
                    .checked_add(self.const_ub(y, 0))
                    .map_or(false, |s| s <= max_u)
                {
                    return true;
                }
                let yv = eval_const_ix(y).map(|(v, _)| v & max_u);
                let xv = eval_const_ix(x).map(|(v, _)| v & max_u);
                // x < n (at width *w) and y == 1 => x + 1 no-ovf
                if yv == Some(1) {
                    if self
                        .ult_out
                        .get(x)
                        .map_or(false, |s| s.iter().any(|n| n.width() == *w))
                    {
                        return true;
                    }
                }
                if xv == Some(1) {
                    if self
                        .ult_out
                        .get(y)
                        .map_or(false, |s| s.iter().any(|n| n.width() == *w))
                    {
                        return true;
                    }
                }
                // x <= n /\ (y <= (n - x) \/ const y <= slack(x, n)) => no-ovf(+u, x, y)
                if let Some(ubs) = self.ule_out.get(x) {
                    for n in ubs {
                        if n.width() != *w {
                            continue;
                        }
                        let sub_nx =
                            Ix::BinOp(IxBinOp::Sub, Box::new(n.clone()), Box::new(x.clone()), *w);
                        if self.ule_reachable(y, &sub_nx) {
                            return true;
                        }
                        if let Some(yu) = yv {
                            if let Some(sl) = self.const_slack(x, n, *w) {
                                if yu <= sl {
                                    return true;
                                }
                            }
                        }
                    }
                }
                if let Some(ubs) = self.ule_out.get(y) {
                    for n in ubs {
                        if n.width() != *w {
                            continue;
                        }
                        let sub_ny =
                            Ix::BinOp(IxBinOp::Sub, Box::new(n.clone()), Box::new(y.clone()), *w);
                        if self.ule_reachable(x, &sub_ny) {
                            return true;
                        }
                        if let Some(xu) = xv {
                            if let Some(sl) = self.const_slack(y, n, *w) {
                                if xu <= sl {
                                    return true;
                                }
                            }
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }
}

enum Tier1Result {
    Proven,
    Refuted,
    Inconclusive,
}

fn facts_contradictory(flat: &[Ip]) -> bool {
    let mut fset: HashSet<&Ip> = HashSet::with_capacity(flat.len());
    for f in flat {
        if eval_const_ip(f) == Some(false) {
            return true;
        }
        fset.insert(f);
    }
    for f in flat {
        if let Ip::Not(inner) = f {
            if fset.contains(inner.as_ref()) {
                return true;
            }
        }
    }
    false
}

fn tier1_check_flat(flat: &[Ip], goal: &Ip) -> Tier1Result {
    if facts_contradictory(flat) {
        return Tier1Result::Proven;
    }
    let idx = FactIndex::build(flat);
    if idx.is_implied(goal, 0) {
        return Tier1Result::Proven;
    }
    if flat.is_empty() && eval_const_ip(goal) == Some(false) {
        return Tier1Result::Refuted;
    }
    Tier1Result::Inconclusive
}

pub fn tier1_filter_proven(facts: &[Ip], goals: &[Ip]) -> Vec<bool> {
    if goals.is_empty() {
        return Vec::new();
    }
    let flat = flatten_facts(facts);
    if facts_contradictory(&flat) {
        return vec![true; goals.len()];
    }
    let idx = FactIndex::build(&flat);
    goals.iter().map(|g| idx.is_implied(g, 0)).collect()
}

fn tier1_check(obl: &Obligation) -> Tier1Result {
    let flat = flatten_facts(&obl.facts);
    tier1_check_flat(&flat, &obl.goal)
}

// ============================================================================
// Cone-of-Influence (COI) Fact Slicing & Alpha-Canonical Cache Key
// ============================================================================

fn slice_relevant_facts_flat(flat: &[Ip], goal: &Ip) -> Vec<Ip> {
    let mut relevant_vars = HashSet::new();
    goal.collect_vars(&mut relevant_vars);
    let fact_vars: Vec<HashSet<String>> = flat
        .iter()
        .map(|f| {
            let mut s = HashSet::new();
            f.collect_vars(&mut s);
            s
        })
        .collect();
    let mut kept = vec![false; flat.len()];
    loop {
        let mut changed = false;
        for (i, fvs) in fact_vars.iter().enumerate() {
            if kept[i] {
                continue;
            }
            if fvs.is_empty() || fvs.iter().any(|v| relevant_vars.contains(v)) {
                kept[i] = true;
                for v in fvs {
                    if relevant_vars.insert(v.clone()) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    flat.iter()
        .enumerate()
        .filter(|(i, _)| kept[*i])
        .map(|(_, f)| f.clone())
        .collect()
}

fn format_refutation_facts(obl: &Obligation) -> String {
    let flat = flatten_facts(&obl.facts);
    if flat.is_empty() {
        return "(none)".to_string();
    }
    let rel = slice_relevant_facts_flat(&flat, &obl.goal);
    if rel.is_empty() {
        return format!(
            "(none relevant to goal; {} unrelated fact(s) in scope)",
            flat.len()
        );
    }
    let limit = 8usize;
    let shown = &rel[..rel.len().min(limit)];
    let base = shown
        .iter()
        .map(|f| f.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if rel.len() > limit {
        format!("{}, ... (+{} more)", base, rel.len() - limit)
    } else {
        base
    }
}

fn parse_ce_unsigned(ce: &str) -> HashMap<String, u128> {
    let mut map = HashMap::new();
    for part in ce.split(',') {
        let p = part.trim();
        if let Some((lhs, rhs)) = p.split_once("->") {
            let name = lhs.trim().trim_matches('|');
            let val_s = rhs.trim();
            let parsed = if let Some(hex) = val_s.strip_prefix("#x") {
                u128::from_str_radix(hex.trim(), 16).ok()
            } else if let Some(bin) = val_s.strip_prefix("#b") {
                u128::from_str_radix(bin.trim(), 2).ok()
            } else {
                val_s.parse::<u128>().ok()
            };
            if let Some(u) = parsed {
                map.insert(name.to_string(), u);
            }
        } else if let Some((lhs, rhs)) = p.split_once('=') {
            let name = lhs.trim().trim_matches('|');
            let parsed = if let Some(idx) = rhs.find("#x") {
                let hex_tail: String = rhs[idx + 2..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                u128::from_str_radix(&hex_tail, 16).ok()
            } else {
                rhs.trim().parse::<u128>().ok()
            };
            if let Some(u) = parsed {
                map.insert(name.to_string(), u);
            }
        }
    }
    map
}

fn format_refutation_hint(obl: &Obligation, ce: &str) -> Option<String> {
    if obl.reason.contains("is compiled with #:target") {
        return None;
    }
    let flat = flatten_facts(&obl.facts);
    let rel = slice_relevant_facts_flat(&flat, &obl.goal);
    let ce_u = parse_ce_unsigned(ce);

    // Check for unsigned addition wrap in COI facts
    for f in &rel {
        let add_ix = match f {
            Ip::Cmp(IxCmpOp::Lt | IxCmpOp::Le, lhs, _, false) => Some(lhs),
            Ip::Cmp(IxCmpOp::Gt | IxCmpOp::Ge, _, rhs, false) => Some(rhs),
            _ => None,
        };
        if let Some(Ix::BinOp(IxBinOp::Add, l, r, _)) = add_ix {
            if let (Ix::Var(x, w, false), Ix::Lit(k, _)) = (l.as_ref(), r.as_ref()) {
                if let Some(&xu) = ce_u.get(x) {
                    let ku = bv_unsigned(*k, *w);
                    if xu.saturating_add(ku) > bv_mask(*w) {
                        return Some(format!(
                            "unsigned addition `(+ {} {})` wraps modulo 2^{}; write `(and (>= n {}) (<= {} (- n {})))` instead of `(<= (+ {} {}) n)`",
                            x, k, w, k, x, k, x, k
                        ));
                    }
                }
            }
        }
    }

    // Check for ctz/clz zero-input guard
    for f in &rel {
        if let Ip::Or(ps) = f {
            if ps.len() == 2 {
                if let (
                    Ip::Cmp(IxCmpOp::Eq, Ix::Var(x, _, _), Ix::Lit(0, _), _),
                    Ip::Cmp(IxCmpOp::Lt, _, _, _),
                ) = (&ps[0], &ps[1])
                {
                    if ce_u.get(x) == Some(&0) {
                        return Some(format!(
                            "guard with `(if (!= {} 0) ...)` before indexing with `ctz`/`clz`",
                            x
                        ));
                    }
                }
            }
        }
    }

    // Check for unconstrained fresh `expr_N` variable in goal
    let mut goal_vars = HashSet::new();
    obl.goal.collect_vars(&mut goal_vars);
    let mut rel_vars = HashSet::new();
    for f in &rel {
        f.collect_vars(&mut rel_vars);
    }
    for v in &goal_vars {
        if v.strip_prefix("expr_")
            .map_or(false, |d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            && !rel_vars.contains(v)
        {
            return Some(
                "an index subexpression is opaque to the solver; bind it with `let` and guard it with `if`, or add `#:ensures` to the callee"
                    .to_string(),
            );
        }
    }

    if obl.reason.contains("loop invariant holds on entry") {
        return Some(
            "ensure the initial loop values satisfy `#:invariant` (check `#:requires` or an enclosing `if` guard)"
                .to_string(),
        );
    }
    if obl.reason.contains("loop invariant preserved by recur") {
        return Some(
            "strengthen `#:invariant` to carry the bounds needed after `recur`, or guard the `recur` branch"
                .to_string(),
        );
    }
    if obl.reason.contains("loop termination measure (#:decreases)") {
        return Some(
            "ensure the `#:decreases` measure strictly decreases on every `recur` (and stays non-negative for signed measures), or strengthen `#:invariant` / branch guards"
                .to_string(),
        );
    }
    if obl.reason.contains("struct invariant (#:invariant)") {
        return Some(
            "ensure all fields satisfy the struct's `#:invariant` on construction and before using the struct, crossing a branch/loop, or exiting the `Mut` borrow"
                .to_string(),
        );
    }
    if let Ip::NoOvf(op, _, _, _, signed) = &obl.goal {
        let msg = match op {
            NoOvfOp::Sub => {
                if *signed {
                    "guard signed subtraction bounds, or use wrapping `-` if wrap is intended"
                } else {
                    "prove `lhs >= rhs` before `-!`, or use wrapping `-` if wrap is intended"
                }
            }
            NoOvfOp::Add => {
                if *signed {
                    "bound both operands to prevent signed overflow, or use wrapping `+`"
                } else {
                    "prove `rhs <= (- n lhs)` (or an upper bound) before `+!`, or use wrapping `+`"
                }
            }
            NoOvfOp::Mul => "add upper bounds on operands before `*!`, or use wrapping `*`",
        };
        return Some(msg.to_string());
    }
    if obl.reason.contains("divisor must not be zero") || obl.reason.contains("MIN / -1") {
        return Some(
            "guard with `(if (!= divisor 0) ...)` (and check for `INT_MIN / -1` on signed division) or add to `#:requires`"
                .to_string(),
        );
    }
    if obl.reason.contains("shift amount") {
        return Some(
            "mask the shift amount with `(bitand k (- width 1))`, guard with `(if (< k width) ...)`, or add to `#:requires`"
                .to_string(),
        );
    }
    if obl.reason.contains("offset must satisfy")
        || obl.reason.contains("range must satisfy")
        || obl.reason.contains("requires buffer length")
        || obl.reason.contains("requires slice length")
    {
        return Some(
            "guard with `(if (and (<= off n) (>= (- n off) k)) ...)` (avoid `(<= (+ off k) n)`, which can wrap)"
                .to_string(),
        );
    }
    if obl.reason.contains("postcondition (#:ensures)") {
        return Some(
            "add the missing branch guard or intermediate `(assert ...)` before returning"
                .to_string(),
        );
    }
    Some(format!(
        "guard with `(if {} ...)`, strengthen `#:requires` / `#:invariant`, or add `#:ensures` to a callee",
        obl.goal
    ))
}

fn canonicalize_obligation(facts: &[Ip], goal: &Ip) -> (Vec<Ip>, Ip) {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut next_id = 0usize;
    fn canon_ix(ix: &Ix, map: &mut HashMap<String, String>, next_id: &mut usize) -> Ix {
        match ix {
            Ix::Var(n, w, s) => {
                let cn = map.entry(n.clone()).or_insert_with(|| {
                    let id = *next_id;
                    *next_id += 1;
                    format!("v{}", id)
                });
                Ix::Var(cn.clone(), *w, *s)
            }
            Ix::Field(f) => {
                let key = format!("__fld_{}_{}", f.root, f.fields.join("_"));
                let cn = map.entry(key).or_insert_with(|| {
                    let id = *next_id;
                    *next_id += 1;
                    format!("v{}", id)
                });
                Ix::Var(cn.clone(), f.width, f.signed)
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(canon_ix(l, map, next_id)),
                Box::new(canon_ix(r, map, next_id)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(canon_ix(a, map, next_id)), *w),
            Ix::Cast(op, a, fw, tw) => {
                Ix::Cast(*op, Box::new(canon_ix(a, map, next_id)), *fw, *tw)
            }
            _ => ix.clone(),
        }
    }
    fn canon_ip(ip: &Ip, map: &mut HashMap<String, String>, next_id: &mut usize) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                canon_ix(l, map, next_id),
                canon_ix(r, map, next_id),
                *s,
            ),
            Ip::And(ps) => Ip::And(ps.iter().map(|p| canon_ip(p, map, next_id)).collect()),
            Ip::Or(ps) => Ip::Or(ps.iter().map(|p| canon_ip(p, map, next_id)).collect()),
            Ip::Not(p) => Ip::Not(Box::new(canon_ip(p, map, next_id))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                canon_ix(l, map, next_id),
                canon_ix(r, map, next_id),
                *w,
                *s,
            ),
        }
    }
    let cg = canon_ip(goal, &mut map, &mut next_id);
    let mut cfs: Vec<Ip> = facts.iter().map(|f| canon_ip(f, &mut map, &mut next_id)).collect();
    // Deduplicate canonical facts preserving order
    let mut seen = HashSet::new();
    cfs.retain(|f| seen.insert(f.clone()));
    (cfs, cg)
}

fn resolve_proof_cache_dir(cache_path: Option<&Path>) -> Option<PathBuf> {
    // Explicit `None` (e.g. `--no-cache` or tests) ALWAYS disables the disk proof cache.
    let p = cache_path?;
    if p.file_name().and_then(|n| n.to_str()) == Some(".bedrock-proof-cache") || p.is_dir() {
        Some(p.to_path_buf())
    } else {
        let dir = p.parent().unwrap_or_else(|| Path::new("."));
        Some(dir.join(".bedrock-proof-cache"))
    }
}

fn proof_cache_file(dir: &Path, key: &str) -> PathBuf {
    dir.join(&key[..2]).join(&key[2..])
}

fn proof_cache_hit(dir: Option<&Path>, key: &str) -> bool {
    dir.map_or(false, |d| proof_cache_file(d, key).is_file())
}

fn proof_cache_store(dir: Option<&Path>, key: &str) {
    let Some(d) = dir else { return };
    let dest = proof_cache_file(d, key);
    if let Some(sub) = dest.parent() {
        if std::fs::create_dir_all(sub).is_ok() {
            let tmp = sub.join(format!(".tmp-{}-{}", std::process::id(), &key[..8]));
            if std::fs::write(&tmp, b"proven\n").is_ok() {
                if std::fs::rename(&tmp, &dest).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
    }
}

// ============================================================================
// Batch Discharge (Tier 1 -> Tier 2 -> Parallel In-Process libz3)
// ============================================================================

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ProvenRecord {
    pub canon_key: String,
    pub solver_ver: String,
    pub rlimit: u32,
    pub z3_ms: f64,
    pub fn_name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct ProofStore {
    pub known_keys: HashSet<String>,
    pub newly_proven: Vec<ProvenRecord>,
    pub record_all_canon_keys: bool,
}

/// Solver-independent alpha-canonicalized SHA-256 hash of `(facts, goal)`.
pub fn canonical_obligation_hash(facts: &[Ip], goal: &Ip) -> String {
    let flat = flatten_facts(facts);
    let sliced = slice_relevant_facts_flat(&flat, goal);
    let (cfacts, cgoal) = canonicalize_obligation(&sliced, goal);
    let key_str = format!("bedrockc-canon/v1|{:?}|{:?}", cfacts, cgoal);
    sha256_hex(key_str.as_bytes())
}

fn make_proof_key(solver_ver: &str, rlimit: u32, facts: &[Ip], goal: &Ip) -> String {
    let (cfacts, cgoal) = canonicalize_obligation(facts, goal);
    let key_str = format!(
        "bedrockc-proof/v2|{}|{}|{:?}|{:?}",
        solver_ver, rlimit, cfacts, cgoal
    );
    sha256_hex(key_str.as_bytes())
}

pub fn discharge_obligations(
    obls: &mut [Obligation],
    cache_path: Option<&Path>,
    unknown_trap: bool,
    rlimit: u32,
) -> Result<(Vec<AuditEntry>, SmtStats, String), String> {
    discharge_obligations_with_store(obls, cache_path, unknown_trap, rlimit, None)
}

pub fn discharge_obligations_with_store(
    obls: &mut [Obligation],
    cache_path: Option<&Path>,
    unknown_trap: bool,
    rlimit: u32,
    mut proof_store: Option<&mut ProofStore>,
) -> Result<(Vec<AuditEntry>, SmtStats, String), String> {
    let effective_rlimit = if rlimit == 0 || rlimit == 5_000_000 {
        std::env::var("BEDROCK_RLIMIT")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(if rlimit == 0 { 5_000_000 } else { rlimit })
    } else {
        rlimit
    };
    let effective_unknown_trap = unknown_trap
        || std::env::var("BEDROCK_UNKNOWN_MODE")
            .map(|v| v.trim().eq_ignore_ascii_case("trap"))
            .unwrap_or(false);

    let mut stats = SmtStats {
        rlimit: effective_rlimit,
        ..Default::default()
    };
    let mut trapped_audits = Vec::new();
    let cache_dir = resolve_proof_cache_dir(cache_path);

    // Lazy solver version: only touch libz3 if at least one obligation escapes Tier 1!
    let mut solver_ver: Option<String> = None;

    enum Plan {
        Deferred,
        Tier1Proven,
        Tier1Refuted,
        CacheHit(String),
        Job(usize),
        DupJob(usize),
    }

    struct Z3Job {
        sliced_facts: Vec<Ip>,
        full_facts: Vec<Ip>,
        goal: Ip,
        full_key: String,
        sliced_key: Option<String>,
        fn_name: String,
        reason: String,
    }

    fn ix_has_nonlinear_mul(ix: &Ix) -> bool {
        match ix {
            Ix::BinOp(IxBinOp::Mul, l, r, _) => {
                (eval_const_ix(l).is_none() && eval_const_ix(r).is_none())
                    || ix_has_nonlinear_mul(l)
                    || ix_has_nonlinear_mul(r)
            }
            Ix::BinOp(_, l, r, _) => ix_has_nonlinear_mul(l) || ix_has_nonlinear_mul(r),
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => ix_has_nonlinear_mul(a),
            _ => false,
        }
    }

    fn ip_has_nonlinear_mul(ip: &Ip) -> bool {
        match ip {
            Ip::Bool(_) => false,
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                ix_has_nonlinear_mul(l) || ix_has_nonlinear_mul(r)
            }
            Ip::And(ps) | Ip::Or(ps) => ps.iter().any(ip_has_nonlinear_mul),
            Ip::Not(p) => ip_has_nonlinear_mul(p),
        }
    }

    fn run_z3_single_goal(
        worker: &mut Z3Worker,
        sliced: &[Ip],
        full_facts: &[Ip],
        goal: &Ip,
    ) -> Result<(Z3Verdict, bool), String> {
        if !ip_has_nonlinear_mul(goal) && sliced.iter().any(ip_has_nonlinear_mul) {
            let lin_facts: Vec<Ip> = sliced
                .iter()
                .filter(|f| !ip_has_nonlinear_mul(f))
                .cloned()
                .collect();
            if let Ok(Z3Verdict::Proven) = worker.check_obligation(&lin_facts, goal) {
                return Ok((Z3Verdict::Proven, true));
            }
        }
        let v = worker.check_obligation(sliced, goal)?;
        if matches!(v, Z3Verdict::Proven) {
            return Ok((v, true));
        }
        if full_facts.len() > sliced.len() {
            if !ip_has_nonlinear_mul(goal) && full_facts.iter().any(ip_has_nonlinear_mul) {
                let lin_full: Vec<Ip> = full_facts
                    .iter()
                    .filter(|f| !ip_has_nonlinear_mul(f))
                    .cloned()
                    .collect();
                if let Ok(Z3Verdict::Proven) = worker.check_obligation(&lin_full, goal) {
                    return Ok((Z3Verdict::Proven, false));
                }
            }
            let vf = worker.check_obligation(full_facts, goal)?;
            return Ok((vf, false));
        }
        Ok((v, false))
    }

    fn run_z3_job(worker: &mut Z3Worker, j: &Z3Job) -> Result<(Z3Verdict, bool), String> {
        // Decompose conjunctive goals (and g1 g2 ...) so each conjunct gets its own tight COI!
        let sub_goals = flatten_facts(std::slice::from_ref(&j.goal));
        if sub_goals.is_empty() {
            return Ok((Z3Verdict::Proven, true));
        }
        if sub_goals.len() == 1 {
            return run_z3_single_goal(worker, &j.sliced_facts, &j.full_facts, &sub_goals[0]);
        }
        let mut all_proved_by_sliced = true;
        for sg in &sub_goals {
            let sub_sliced = slice_relevant_facts_flat(&j.full_facts, sg);
            if matches!(tier1_check_flat(&sub_sliced, sg), Tier1Result::Proven) {
                continue;
            }
            if j.full_facts.len() > sub_sliced.len()
                && matches!(tier1_check_flat(&j.full_facts, sg), Tier1Result::Proven)
            {
                all_proved_by_sliced = false;
                continue;
            }
            let (v, sub_by_sliced) = run_z3_single_goal(worker, &sub_sliced, &j.full_facts, sg)?;
            match v {
                Z3Verdict::Proven => {
                    if !sub_by_sliced {
                        all_proved_by_sliced = false;
                    }
                }
                other => return Ok((other, false)),
            }
        }
        Ok((Z3Verdict::Proven, all_proved_by_sliced))
    }

    let mut plan = Vec::with_capacity(obls.len());
    let mut jobs: Vec<Z3Job> = Vec::new();
    let mut jobs_by_key: HashMap<String, usize> = HashMap::new();
    let mut hit_keys: HashSet<String> = HashSet::new();

    for obl in obls.iter() {
        if obl.deferred {
            plan.push(Plan::Deferred);
            continue;
        }
        match tier1_check(obl) {
            Tier1Result::Proven => plan.push(Plan::Tier1Proven),
            Tier1Result::Refuted => plan.push(Plan::Tier1Refuted),
            Tier1Result::Inconclusive => {
                if solver_ver.is_none() {
                    solver_ver = Some(z3_version_string()?);
                }
                let sv = solver_ver.as_deref().unwrap_or("");
                let full_facts = flatten_facts(&obl.facts);
                let sliced = slice_relevant_facts_flat(&full_facts, &obl.goal);
                let full_key = make_proof_key(sv, effective_rlimit, &full_facts, &obl.goal);
                let sliced_key = if sliced.len() < full_facts.len() {
                    Some(make_proof_key(sv, effective_rlimit, &sliced, &obl.goal))
                } else {
                    None
                };
                let store_hit = |k: &str, ps: &Option<&mut ProofStore>| -> bool {
                    ps.as_ref().map_or(false, |s| s.known_keys.contains(k))
                };
                if let Some(&ji) = jobs_by_key.get(&full_key) {
                    plan.push(Plan::DupJob(ji));
                } else if hit_keys.contains(&full_key)
                    || store_hit(&full_key, &proof_store)
                    || proof_cache_hit(cache_dir.as_deref(), &full_key)
                {
                    hit_keys.insert(full_key.clone());
                    plan.push(Plan::CacheHit(full_key));
                } else if let Some(sk) = sliced_key.as_ref().filter(|sk| {
                    hit_keys.contains(sk.as_str())
                        || store_hit(sk.as_str(), &proof_store)
                        || proof_cache_hit(cache_dir.as_deref(), sk.as_str())
                }) {
                    hit_keys.insert(sk.clone());
                    hit_keys.insert(full_key);
                    plan.push(Plan::CacheHit(sk.clone()));
                } else {
                    let ji = jobs.len();
                    jobs_by_key.insert(full_key.clone(), ji);
                    jobs.push(Z3Job {
                        sliced_facts: sliced,
                        full_facts,
                        goal: obl.goal.clone(),
                        full_key,
                        sliced_key,
                        fn_name: obl.fn_name.clone(),
                        reason: obl.reason.clone(),
                    });
                    plan.push(Plan::Job(ji));
                }
            }
        }
    }

    // Run Tier-3 jobs in parallel across in-process libz3 worker contexts!
    let mut job_results: Vec<Option<(Result<(Z3Verdict, bool), String>, f64)>> =
        (0..jobs.len()).map(|_| None).collect();
    if !jobs.is_empty() {
        let max_workers = std::env::var("BEDROCK_SMT_JOBS")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 8))
                    .unwrap_or(4)
            });
        let worker_count = jobs.len().min(max_workers);
        let next = AtomicUsize::new(0);
        let results_mtx = Mutex::new(Vec::with_capacity(jobs.len()));
        let cache_dir_ref = cache_dir.as_deref();

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| {
                    let mut worker = match Z3Worker::new(effective_rlimit) {
                        Ok(w) => w,
                        Err(e) => {
                            let mut r = results_mtx.lock().unwrap();
                            loop {
                                let idx = next.fetch_add(1, Ordering::Relaxed);
                                if idx >= jobs.len() {
                                    break;
                                }
                                r.push((idx, Err(e.clone()), 0.0));
                            }
                            return;
                        }
                    };
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= jobs.len() {
                            break;
                        }
                        let j = &jobs[idx];
                        let t0 = Instant::now();
                        let verdict = run_z3_job(&mut worker, j);
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        if let Ok((Z3Verdict::Proven, proved_by_sliced)) = &verdict {
                            proof_cache_store(cache_dir_ref, &j.full_key);
                            if *proved_by_sliced {
                                if let Some(ref sk) = j.sliced_key {
                                    proof_cache_store(cache_dir_ref, sk);
                                }
                            }
                        }
                        results_mtx.lock().unwrap().push((idx, verdict, ms));
                    }
                });
            }
        });
        for (idx, v, ms) in results_mtx.into_inner().unwrap() {
            if let Ok((Z3Verdict::Proven, proved_by_sliced)) = &v {
                if let Some(ps) = proof_store.as_deref_mut() {
                    let sv = solver_ver.as_deref().unwrap_or("Z3 (in-process)");
                    let j = &jobs[idx];
                    if ps.known_keys.insert(j.full_key.clone()) {
                        ps.newly_proven.push(ProvenRecord {
                            canon_key: j.full_key.clone(),
                            solver_ver: sv.to_string(),
                            rlimit: effective_rlimit,
                            z3_ms: ms,
                            fn_name: j.fn_name.clone(),
                            reason: j.reason.clone(),
                        });
                    }
                    if *proved_by_sliced {
                        if let Some(ref sk) = j.sliced_key {
                            if ps.known_keys.insert(sk.clone()) {
                                ps.newly_proven.push(ProvenRecord {
                                    canon_key: sk.clone(),
                                    solver_ver: sv.to_string(),
                                    rlimit: effective_rlimit,
                                    z3_ms: ms,
                                    fn_name: j.fn_name.clone(),
                                    reason: j.reason.clone(),
                                });
                            }
                        }
                    }
                }
            }
            job_results[idx] = Some((v, ms));
        }
    }

    let record_all_keys = proof_store
        .as_ref()
        .map_or(false, |ps| ps.record_all_canon_keys);

    // Report results in deterministic source order
    for (obl, p) in obls.iter_mut().zip(plan.into_iter()) {
        if matches!(p, Plan::Deferred) {
            continue;
        }
        stats.total += 1;
        let verdict = match p {
            Plan::Deferred => unreachable!(),
            Plan::Tier1Proven => {
                stats.tier1_proven += 1;
                obl.tier = ProofTier::Tier1;
                obl.z3_ms = 0.0;
                if record_all_keys {
                    obl.canon_key = format!("t1:{}", canonical_obligation_hash(&obl.facts, &obl.goal));
                }
                Z3Verdict::Proven
            }
            Plan::Tier1Refuted => {
                obl.tier = ProofTier::Tier1;
                Z3Verdict::Refuted("(constant false)".to_string())
            }
            Plan::CacheHit(ck) => {
                stats.tier2_cache_hits += 1;
                obl.tier = ProofTier::Cache;
                obl.canon_key = ck;
                obl.z3_ms = 0.0;
                Z3Verdict::Proven
            }
            Plan::DupJob(ji) => {
                let (res, _) = job_results[ji].as_ref().unwrap();
                obl.canon_key = jobs[ji].full_key.clone();
                match res {
                    Ok((Z3Verdict::Proven, _)) => {
                        stats.tier2_cache_hits += 1;
                        obl.tier = ProofTier::Cache;
                        obl.z3_ms = 0.0;
                        Z3Verdict::Proven
                    }
                    Ok((v, _)) => {
                        stats.tier3_z3_calls += 1;
                        obl.tier = ProofTier::Z3;
                        v.clone()
                    }
                    Err(e) => return Err(e.clone()),
                }
            }
            Plan::Job(ji) => {
                let (res, ms) = job_results[ji].as_ref().unwrap();
                stats.tier3_z3_calls += 1;
                stats.z3_total_ms += *ms;
                if *ms > stats.z3_max_ms {
                    stats.z3_max_ms = *ms;
                }
                obl.canon_key = jobs[ji].full_key.clone();
                obl.tier = ProofTier::Z3;
                obl.z3_ms = *ms;
                match res {
                    Ok((v, _)) => v.clone(),
                    Err(e) => return Err(e.clone()),
                }
            }
        };

        match verdict {
            Z3Verdict::Proven => obl.outcome = ObligationOutcome::Proven,
            Z3Verdict::Refuted(cex) => {
                obl.outcome = ObligationOutcome::Refuted;
                let facts_str = format_refutation_facts(obl);
                let hint_suffix = match format_refutation_hint(obl, &cex) {
                    Some(h) => format!("\n  hint: {}", h),
                    None => String::new(),
                };
                return Err(format!(
                    "bedrock [smt]: {}: obligation refuted in `{}`: {}\n  goal: {}\n  counterexample: {}\n  facts: {}{}",
                    obl.loc, obl.fn_name, obl.reason, obl.goal, cex, facts_str, hint_suffix
                ));
            }
            Z3Verdict::Unknown => {
                if effective_unknown_trap {
                    obl.outcome = ObligationOutcome::Trapped;
                    obl.tier = ProofTier::Trapped;
                    stats.trapped += 1;
                    let detail = format!(
                        "fn {}: {} (goal: {})",
                        obl.fn_name, obl.reason, obl.goal
                    );
                    eprintln!(
                        "bedrock warning [smt]: unknown obligation compiled as trap at {}: {}",
                        obl.loc, detail
                    );
                    trapped_audits.push(AuditEntry {
                        kind: "trapped-unknown".to_string(),
                        detail,
                        loc: obl.loc.clone(),
                    });
                } else {
                    obl.outcome = ObligationOutcome::Unknown;
                    return Err(format!(
                        "bedrock [smt]: {}: solver returned unknown for obligation in `{}`: {}\n  goal: {}\n  hint: add an intermediate (assert ...) or explicit runtime check (or build with --unknown=trap during development)",
                        obl.loc, obl.fn_name, obl.reason, obl.goal
                    ));
                }
            }
        }
    }

    Ok((
        trapped_audits,
        stats,
        solver_ver.unwrap_or_else(|| "Z3 (in-process)".to_string()),
    ))
}

#[cfg(test)]
mod tests;
