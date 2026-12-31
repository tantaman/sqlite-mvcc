//! Built-in `QF_BV` solver: bit-blasting to CNF plus a small CDCL SAT search.
//!
//! Used only when `bedrockc` itself is compiled to WebAssembly (the checker on the Bedrock
//! web page), where there is no `libz3` to load and no `z3` process to start. Native builds
//! always prove with Z3. The tests below compare this solver's verdicts and models with Z3's.

use std::collections::HashMap;

use crate::kernel::ast::{Ip, Ix, IxBinOp, IxCastOp, IxCmpOp, IxUnOp, NoOvfOp};
use crate::z3_ffi::{cmp_width, ix_is_signed, Z3Verdict};

/// Variable index times two, plus one when negated. Variable 0 is the constant true.
type Lit = u32;
const TRUE: Lit = 0;
const FALSE: Lit = 1;
const NO_REASON: u32 = u32::MAX;

fn constant(b: bool) -> Lit {
    if b {
        TRUE
    } else {
        FALSE
    }
}

/// Decide `facts => goal`. `rlimit` is on Z3's scale and becomes a cap on SAT conflicts;
/// reaching it returns `Unknown`, as Z3 does.
pub fn check_obligation(facts: &[Ip], goal: &Ip, rlimit: u32) -> Result<Z3Verdict, String> {
    let max_conflicts = (rlimit as u64 / 100).max(MIN_CONFLICTS);
    let (b, satisfiable) = search(facts, &[], goal, max_conflicts)?;
    Ok(match satisfiable {
        Some(false) => Z3Verdict::Proven,
        Some(true) => Z3Verdict::Refuted(small_counterexample(facts, goal, b)?),
        None => Z3Verdict::Unknown,
    })
}

const MIN_CONFLICTS: u64 = 1_000;

/// Look for values that satisfy `facts` and `extra` but not `goal`.
fn search(
    facts: &[Ip],
    extra: &[Ip],
    goal: &Ip,
    max_conflicts: u64,
) -> Result<(Blaster, Option<bool>), String> {
    let mut b = Blaster::new();
    for f in facts.iter().chain(extra) {
        let l = b.prop(f)?;
        b.sat.add_clause(vec![l]);
    }
    let g = b.prop(goal)?;
    b.sat.add_clause(vec![g ^ 1]);
    let satisfiable = b.sat.solve(max_conflicts);
    Ok((b, satisfiable))
}

/// The first model found is arbitrary. Retry with one variable after another held below a
/// small bound, keeping each bound that still leaves a counterexample, so people can read it.
fn small_counterexample(facts: &[Ip], goal: &Ip, first: Blaster) -> Result<String, String> {
    let entries = first.var_order.clone();
    let mut best = first;
    let mut bounds: Vec<Ip> = Vec::new();
    if entries.len() <= 16 {
        for ((_, w), _, atom) in entries {
            for bound in [1, 2, 16, 256, 65_536] {
                bounds.push(Ip::Cmp(
                    IxCmpOp::Lt,
                    atom.clone(),
                    Ix::Lit(bound, 32.max(w)),
                    false,
                ));
                let (b, satisfiable) = search(facts, &bounds, goal, MIN_CONFLICTS)?;
                if satisfiable == Some(true) {
                    best = b;
                    break;
                }
                bounds.pop();
            }
        }
    }
    Ok(best.model())
}

// ----------------------------------------------------------------------------
// Bit-blasting. A bitvector is its literals, least significant bit first.
// ----------------------------------------------------------------------------

struct Blaster {
    sat: Sat,
    vars: HashMap<(String, u32), Vec<Lit>>,
    /// `((injective_key, width), display_name, original_ix_atom)` in encounter order.
    var_order: Vec<((String, u32), String, Ix)>,
    and_gates: HashMap<(Lit, Lit), Lit>,
    xor_gates: HashMap<(Lit, Lit), Lit>,
}

impl Blaster {
    fn new() -> Self {
        Blaster {
            sat: Sat::new(),
            vars: HashMap::new(),
            var_order: Vec::new(),
            and_gates: HashMap::new(),
            xor_gates: HashMap::new(),
        }
    }

    fn and(&mut self, a: Lit, b: Lit) -> Lit {
        if a == FALSE || b == FALSE || a == b ^ 1 {
            return FALSE;
        }
        if a == TRUE || a == b {
            return b;
        }
        if b == TRUE {
            return a;
        }
        let key = (a.min(b), a.max(b));
        if let Some(&o) = self.and_gates.get(&key) {
            return o;
        }
        let o = self.sat.new_var();
        self.sat.add_clause(vec![o ^ 1, a]);
        self.sat.add_clause(vec![o ^ 1, b]);
        self.sat.add_clause(vec![o, a ^ 1, b ^ 1]);
        self.and_gates.insert(key, o);
        o
    }

    fn or(&mut self, a: Lit, b: Lit) -> Lit {
        self.and(a ^ 1, b ^ 1) ^ 1
    }

    fn xor(&mut self, a: Lit, b: Lit) -> Lit {
        // Pull negations out so that a^b, !a^b, a^!b and !a^!b share one gate.
        let flip = (a & 1) ^ (b & 1);
        let (a, b) = (a & !1, b & !1);
        if a == b {
            return FALSE ^ flip;
        }
        if a == TRUE {
            return b ^ 1 ^ flip;
        }
        if b == TRUE {
            return a ^ 1 ^ flip;
        }
        let key = (a.min(b), a.max(b));
        if let Some(&o) = self.xor_gates.get(&key) {
            return o ^ flip;
        }
        let o = self.sat.new_var();
        self.sat.add_clause(vec![o ^ 1, a, b]);
        self.sat.add_clause(vec![o ^ 1, a ^ 1, b ^ 1]);
        self.sat.add_clause(vec![o, a ^ 1, b]);
        self.sat.add_clause(vec![o, a, b ^ 1]);
        self.xor_gates.insert(key, o);
        o ^ flip
    }

    fn mux(&mut self, sel: Lit, then: Lit, otherwise: Lit) -> Lit {
        let t = self.and(sel, then);
        let e = self.and(sel ^ 1, otherwise);
        self.or(t, e)
    }

    /// `a + b + carry`, as the sum bits and the carry out.
    fn add(&mut self, a: &[Lit], b: &[Lit], mut carry: Lit) -> (Vec<Lit>, Lit) {
        let mut out = Vec::with_capacity(a.len());
        for (&x, &y) in a.iter().zip(b) {
            let half = self.xor(x, y);
            out.push(self.xor(half, carry));
            let both = self.and(x, y);
            let through = self.and(half, carry);
            carry = self.or(both, through);
        }
        (out, carry)
    }

    fn sub(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        let not_b: Vec<Lit> = b.iter().map(|l| l ^ 1).collect();
        self.add(a, &not_b, TRUE).0
    }

    fn mul(&mut self, a: &[Lit], b: &[Lit]) -> Vec<Lit> {
        // Fewer rows first; then any fixed order, so that `x * y` and `y * x` share all gates.
        let ones = |v: &[Lit]| v.iter().filter(|&&l| l != FALSE).count();
        let (a, b) = if (ones(a), a) < (ones(b), b) { (b, a) } else { (a, b) };
        let w = a.len();
        let mut acc = vec![FALSE; w];
        for (i, &bit) in b.iter().enumerate() {
            if bit == FALSE {
                continue;
            }
            let mut row = vec![FALSE; w];
            for j in i..w {
                row[j] = self.and(bit, a[j - i]);
            }
            acc = self.add(&acc, &row, FALSE).0;
        }
        acc
    }

    /// Shift by a variable amount. Amounts of the width or more give all `fill` bits.
    fn shift(&mut self, a: &[Lit], amount: &[Lit], left: bool, fill: Lit) -> Vec<Lit> {
        let w = a.len();
        let mut cur = a.to_vec();
        let mut too_far = FALSE;
        for (k, &bit) in amount.iter().enumerate() {
            if k >= 32 || (1usize << k) >= w {
                too_far = self.or(too_far, bit);
                continue;
            }
            let by = 1usize << k;
            cur = (0..w)
                .map(|i| {
                    let from = if left { i.checked_sub(by) } else { Some(i + by) };
                    let moved = from.and_then(|j| cur.get(j)).copied().unwrap_or(fill);
                    self.mux(bit, moved, cur[i])
                })
                .collect();
        }
        cur.into_iter().map(|l| self.mux(too_far, fill, l)).collect()
    }

    fn equal(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        let mut all = TRUE;
        for (&x, &y) in a.iter().zip(b) {
            let differ = self.xor(x, y);
            all = self.and(all, differ ^ 1);
        }
        all
    }

    fn less(&mut self, a: &[Lit], b: &[Lit], signed: bool) -> Lit {
        let mut lt = FALSE;
        for (i, (&x, &y)) in a.iter().zip(b).enumerate() {
            let differ = self.xor(x, y);
            // The highest differing bit decides. On a sign bit, 1 is the smaller side.
            let smaller = if signed && i + 1 == a.len() { x } else { y };
            lt = self.mux(differ, smaller, lt);
        }
        lt
    }

    fn resize(bits: Vec<Lit>, to: u32, signed: bool) -> Vec<Lit> {
        let mut bits = bits;
        let ext = if signed { bits.last().copied().unwrap_or(FALSE) } else { FALSE };
        bits.resize(to as usize, ext);
        bits
    }

    fn variable(&mut self, name: String, display: String, atom: Ix, width: u32) -> Vec<Lit> {
        let key = (name, width);
        if let Some(bits) = self.vars.get(&key) {
            return bits.clone();
        }
        let bits: Vec<Lit> = (0..width).map(|_| self.sat.new_var()).collect();
        self.var_order.push((key.clone(), display, atom));
        self.vars.insert(key, bits.clone());
        bits
    }

    /// The bits of `ix` at `target_w`, with the same widening rules as the Z3 encoding.
    fn term(&mut self, ix: &Ix, target_w: u32, signed_hint: bool) -> Result<Vec<Lit>, String> {
        let bits = match ix {
            Ix::Lit(v, _) => {
                return Ok((0..target_w).map(|i| constant((v >> i.min(127)) & 1 == 1)).collect())
            }
            Ix::Var(name, w, _) => self.variable(
                crate::kernel::ast::ix_var_key(name),
                name.clone(),
                Ix::Var(name.clone(), *w, false),
                *w,
            ),
            Ix::Field(f) => self.variable(
                crate::kernel::ast::ix_field_key(f),
                format!("{}.{}", f.root, f.fields.join(".")),
                Ix::Field(f.clone()),
                f.width,
            ),
            Ix::BinOp(op, l, r, w) => {
                let a = self.term(l, *w, signed_hint)?;
                let b = self.term(r, *w, signed_hint)?;
                match op {
                    IxBinOp::Add => self.add(&a, &b, FALSE).0,
                    IxBinOp::Sub => self.sub(&a, &b),
                    IxBinOp::Mul => self.mul(&a, &b),
                    IxBinOp::BitAnd => a.iter().zip(&b).map(|(&x, &y)| self.and(x, y)).collect(),
                    IxBinOp::BitOr => a.iter().zip(&b).map(|(&x, &y)| self.or(x, y)).collect(),
                    IxBinOp::BitXor => a.iter().zip(&b).map(|(&x, &y)| self.xor(x, y)).collect(),
                    IxBinOp::Shl => self.shift(&a, &b, true, FALSE),
                    IxBinOp::LShr => self.shift(&a, &b, false, FALSE),
                    IxBinOp::AShr => {
                        let sign = a.last().copied().unwrap_or(FALSE);
                        self.shift(&a, &b, false, sign)
                    }
                }
            }
            Ix::UnOp(op, a, w) => {
                let a = self.term(a, *w, signed_hint)?;
                match op {
                    IxUnOp::BitNot => a.iter().map(|l| l ^ 1).collect(),
                    IxUnOp::Neg => self.sub(&vec![FALSE; a.len()], &a),
                }
            }
            Ix::Cast(op, a, from_w, to_w) => {
                let signed = matches!(op, IxCastOp::Sext);
                let a = self.term(a, *from_w, signed)?;
                Self::resize(a, *to_w, signed)
            }
            Ix::SizeOf(_) => return Err("unresolved symbolic sizeof reached the solver".to_string()),
        };
        Ok(Self::resize(bits, target_w, ix_is_signed(ix) || signed_hint))
    }

    fn prop(&mut self, ip: &Ip) -> Result<Lit, String> {
        Ok(match ip {
            Ip::Bool(b) => constant(*b),
            Ip::Not(p) => self.prop(p)? ^ 1,
            Ip::And(ps) => {
                let mut all = TRUE;
                for p in ps {
                    let l = self.prop(p)?;
                    all = self.and(all, l);
                }
                all
            }
            Ip::Or(ps) => {
                let mut any = FALSE;
                for p in ps {
                    let l = self.prop(p)?;
                    any = self.or(any, l);
                }
                any
            }
            Ip::Cmp(op, l, r, signed) => {
                let w = cmp_width(l, r, *signed);
                let a = self.term(l, w, *signed)?;
                let b = self.term(r, w, *signed)?;
                match op {
                    IxCmpOp::Eq => self.equal(&a, &b),
                    IxCmpOp::Ne => self.equal(&a, &b) ^ 1,
                    IxCmpOp::Lt => self.less(&a, &b, *signed),
                    IxCmpOp::Ge => self.less(&a, &b, *signed) ^ 1,
                    IxCmpOp::Gt => self.less(&b, &a, *signed),
                    IxCmpOp::Le => self.less(&b, &a, *signed) ^ 1,
                }
            }
            Ip::NoOvf(op, l, r, w, signed) => {
                // Compute in a width where the result is exact, then ask whether it fits in `w`.
                let wide = if matches!(op, NoOvfOp::Mul) { 2 * *w } else { *w + 1 };
                let a = Self::resize(self.term(l, *w, *signed)?, wide, *signed);
                let b = Self::resize(self.term(r, *w, *signed)?, wide, *signed);
                let exact = match op {
                    NoOvfOp::Add => self.add(&a, &b, FALSE).0,
                    NoOvfOp::Sub => self.sub(&a, &b),
                    NoOvfOp::Mul => self.mul(&a, &b),
                };
                let kept = Self::resize(exact[..*w as usize].to_vec(), wide, *signed);
                self.equal(&exact, &kept)
            }
        })
    }

    /// The counterexample as `name = value, ...`, in the form the Z3 backend reports.
    fn model(&self) -> String {
        let show = |(key, display, _): &((String, u32), String, Ix)| {
            let value = self.vars[key]
                .iter()
                .enumerate()
                .filter(|(_, &l)| self.sat.value(l) == Some(true))
                .fold(0u128, |acc, (i, _)| acc | (1u128 << i));
            format!("{} = {}", display, value)
        };
        self.var_order.iter().map(show).collect::<Vec<_>>().join(", ")
    }
}

// ----------------------------------------------------------------------------
// CDCL SAT: two watched literals, first-UIP learning, activity order, restarts.
// ----------------------------------------------------------------------------

struct Sat {
    clauses: Vec<Vec<Lit>>,
    watches: Vec<Vec<u32>>,
    assigned: Vec<Option<bool>>,
    level: Vec<u32>,
    reason: Vec<u32>,
    trail: Vec<Lit>,
    trail_lim: Vec<usize>,
    head: usize,
    activity: Vec<f64>,
    bump: f64,
    saved_phase: Vec<bool>,
    seen: Vec<bool>,
    contradiction: bool,
}

impl Sat {
    fn new() -> Self {
        let mut s = Sat {
            clauses: Vec::new(),
            watches: Vec::new(),
            assigned: Vec::new(),
            level: Vec::new(),
            reason: Vec::new(),
            trail: Vec::new(),
            trail_lim: Vec::new(),
            head: 0,
            activity: Vec::new(),
            bump: 1.0,
            saved_phase: Vec::new(),
            seen: Vec::new(),
            contradiction: false,
        };
        let t = s.new_var();
        s.assign(t, NO_REASON);
        s
    }

    fn new_var(&mut self) -> Lit {
        let v = self.assigned.len() as u32;
        self.assigned.push(None);
        self.level.push(0);
        self.reason.push(NO_REASON);
        self.activity.push(0.0);
        self.saved_phase.push(false);
        self.seen.push(false);
        self.watches.push(Vec::new());
        self.watches.push(Vec::new());
        v * 2
    }

    fn value(&self, l: Lit) -> Option<bool> {
        self.assigned[(l >> 1) as usize].map(|v| v != (l & 1 == 1))
    }

    fn assign(&mut self, l: Lit, reason: u32) {
        let v = (l >> 1) as usize;
        self.assigned[v] = Some(l & 1 == 0);
        self.level[v] = self.trail_lim.len() as u32;
        self.reason[v] = reason;
        self.trail.push(l);
    }

    /// Add a clause before the search starts (no decisions made yet).
    fn add_clause(&mut self, mut c: Vec<Lit>) {
        c.sort_unstable();
        c.dedup();
        let tautology = c.windows(2).any(|p| p[0] ^ 1 == p[1]);
        if tautology || c.iter().any(|&l| self.value(l) == Some(true)) {
            return;
        }
        c.retain(|&l| self.value(l).is_none());
        match c.len() {
            0 => self.contradiction = true,
            1 => self.assign(c[0], NO_REASON),
            _ => {
                self.watch(c);
            }
        }
    }

    fn watch(&mut self, c: Vec<Lit>) -> u32 {
        let id = self.clauses.len() as u32;
        self.watches[c[0] as usize].push(id);
        self.watches[c[1] as usize].push(id);
        self.clauses.push(c);
        id
    }

    /// Unit propagation. Returns the clause that became false, if any.
    fn propagate(&mut self) -> Option<u32> {
        while self.head < self.trail.len() {
            let false_lit = self.trail[self.head] ^ 1;
            self.head += 1;
            let watching = std::mem::take(&mut self.watches[false_lit as usize]);
            let mut kept = Vec::with_capacity(watching.len());
            for (at, &id) in watching.iter().enumerate() {
                let c = &mut self.clauses[id as usize];
                if c[0] == false_lit {
                    c.swap(0, 1);
                }
                let first = c[0];
                let val = |assigned: &[Option<bool>], l: Lit| {
                    assigned[(l >> 1) as usize].map(|v| v != (l & 1 == 1))
                };
                if val(&self.assigned, first) == Some(true) {
                    kept.push(id);
                    continue;
                }
                let next = (2..c.len()).find(|&k| val(&self.assigned, c[k]) != Some(false));
                if let Some(k) = next {
                    c.swap(1, k);
                    let moved_to = c[1] as usize;
                    self.watches[moved_to].push(id);
                    continue;
                }
                kept.push(id);
                if val(&self.assigned, first) == Some(false) {
                    kept.extend_from_slice(&watching[at + 1..]);
                    self.watches[false_lit as usize] = kept;
                    return Some(id);
                }
                self.assign(first, id);
            }
            self.watches[false_lit as usize] = kept;
        }
        None
    }

    fn bump_var(&mut self, v: usize) {
        self.activity[v] += self.bump;
        if self.activity[v] > 1e100 {
            self.activity.iter_mut().for_each(|a| *a *= 1e-100);
            self.bump *= 1e-100;
        }
    }

    /// First-UIP conflict analysis: the learned clause (asserting literal first) and the
    /// level to return to.
    fn analyze(&mut self, mut conflict: u32) -> (Vec<Lit>, u32) {
        let here = self.trail_lim.len() as u32;
        let mut learned = vec![TRUE];
        let mut open = 0usize;
        let mut at = self.trail.len();
        let mut resolved_on = None;
        loop {
            for l in self.clauses[conflict as usize].clone() {
                let v = (l >> 1) as usize;
                if Some(l) == resolved_on || self.seen[v] || self.level[v] == 0 {
                    continue;
                }
                self.seen[v] = true;
                self.bump_var(v);
                if self.level[v] == here {
                    open += 1;
                } else {
                    learned.push(l);
                }
            }
            loop {
                at -= 1;
                if self.seen[(self.trail[at] >> 1) as usize] {
                    break;
                }
            }
            let l = self.trail[at];
            let v = (l >> 1) as usize;
            self.seen[v] = false;
            open -= 1;
            if open == 0 {
                learned[0] = l ^ 1;
                break;
            }
            resolved_on = Some(l);
            conflict = self.reason[v];
        }
        for &l in &learned[1..] {
            self.seen[(l >> 1) as usize] = false;
        }
        let mut back = 0;
        for i in 1..learned.len() {
            let lv = self.level[(learned[i] >> 1) as usize];
            if lv > back {
                back = lv;
                learned.swap(1, i);
            }
        }
        (learned, back)
    }

    fn undo_to(&mut self, level: u32) {
        if self.trail_lim.len() as u32 <= level {
            return;
        }
        let keep = self.trail_lim[level as usize];
        for l in self.trail.drain(keep..) {
            let v = (l >> 1) as usize;
            self.saved_phase[v] = l & 1 == 0;
            self.assigned[v] = None;
        }
        self.trail_lim.truncate(level as usize);
        self.head = keep;
    }

    /// The unassigned variable with the most recent conflict activity, preferring false.
    fn decide(&self) -> Option<Lit> {
        let mut best: Option<usize> = None;
        for v in 0..self.assigned.len() {
            if self.assigned[v].is_none()
                && best.map_or(true, |b| self.activity[v] > self.activity[b])
            {
                best = Some(v);
            }
        }
        best.map(|v| v as u32 * 2 + (!self.saved_phase[v]) as u32)
    }

    /// `Some(true)` satisfiable, `Some(false)` unsatisfiable, `None` when out of budget.
    fn solve(&mut self, max_conflicts: u64) -> Option<bool> {
        if self.contradiction {
            return Some(false);
        }
        let mut conflicts = 0u64;
        let mut until_restart = 128u64;
        let mut interval = 128u64;
        loop {
            if let Some(conflict) = self.propagate() {
                if self.trail_lim.is_empty() {
                    return Some(false);
                }
                conflicts += 1;
                if conflicts > max_conflicts {
                    return None;
                }
                let (learned, back) = self.analyze(conflict);
                self.undo_to(back);
                let asserting = learned[0];
                let reason = if learned.len() == 1 { NO_REASON } else { self.watch(learned) };
                self.assign(asserting, reason);
                self.bump *= 1.0 / 0.95;
                until_restart -= 1;
                if until_restart == 0 {
                    interval += interval / 2;
                    until_restart = interval;
                    self.undo_to(0);
                }
            } else if let Some(l) = self.decide() {
                self.trail_lim.push(self.trail.len());
                self.assign(l, NO_REASON);
            } else {
                return Some(true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::z3_ffi::Z3Worker;

    /// Deterministic generator of small random obligations over a few shared variables.
    struct Gen(u64);

    impl Gen {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % n
        }

        fn term(&mut self, w: u32, depth: u32) -> Ix {
            if depth == 0 || self.below(4) == 0 {
                return match self.below(4) {
                    0 => Ix::Lit(self.below(12) as i128, w),
                    1 => Ix::Lit((1i128 << (w - 1)) - 1 + self.below(3) as i128, w),
                    _ => Ix::Var(format!("v{}", self.below(3)), w, false),
                };
            }
            match self.below(12) {
                0 => {
                    let op = if self.below(2) == 0 { IxUnOp::BitNot } else { IxUnOp::Neg };
                    Ix::UnOp(op, Box::new(self.term(w, depth - 1)), w)
                }
                1 if w > 8 => {
                    let op = if self.below(2) == 0 { IxCastOp::Zext } else { IxCastOp::Sext };
                    Ix::Cast(op, Box::new(self.term(8, depth - 1)), 8, w)
                }
                2 if w < 64 => Ix::Cast(IxCastOp::Trunc, Box::new(self.term(64, depth - 1)), 64, w),
                k => {
                    let op = [
                        IxBinOp::Add,
                        IxBinOp::Sub,
                        IxBinOp::BitAnd,
                        IxBinOp::BitOr,
                        IxBinOp::BitXor,
                        IxBinOp::Shl,
                        IxBinOp::LShr,
                        IxBinOp::AShr,
                        IxBinOp::Mul,
                    ][(k as usize + self.below(9) as usize) % 9];
                    let r = if matches!(op, IxBinOp::Mul) && w > 8 {
                        Ix::Lit(self.below(40) as i128, w)
                    } else {
                        self.term(w, depth - 1)
                    };
                    Ix::BinOp(op, Box::new(self.term(w, depth - 1)), Box::new(r), w)
                }
            }
        }

        fn prop(&mut self, w: u32, depth: u32) -> Ip {
            let cmps = [IxCmpOp::Eq, IxCmpOp::Ne, IxCmpOp::Lt, IxCmpOp::Le, IxCmpOp::Gt, IxCmpOp::Ge];
            match self.below(if depth == 0 { 6 } else { 9 }) {
                0 => {
                    let op = [NoOvfOp::Add, NoOvfOp::Sub, NoOvfOp::Mul][self.below(3) as usize];
                    let r = if matches!(op, NoOvfOp::Mul) && w > 8 {
                        Ix::Lit(self.below(40) as i128, w)
                    } else {
                        self.term(w, 1)
                    };
                    Ip::NoOvf(op, self.term(w, 1), r, w, self.below(2) == 0)
                }
                6 => Ip::And(vec![self.prop(w, depth - 1), self.prop(w, depth - 1)]),
                7 => Ip::Or(vec![self.prop(w, depth - 1), self.prop(w, depth - 1)]),
                8 => Ip::Not(Box::new(self.prop(w, depth - 1))),
                _ => {
                    let op = cmps[self.below(6) as usize];
                    Ip::Cmp(op, self.term(w, 2), self.term(w, 2), self.below(3) == 0)
                }
            }
        }
    }

    fn var_widths(facts: &[Ip], goal: &Ip) -> HashMap<String, Vec<u32>> {
        let mut b = Blaster::new();
        for p in facts.iter().chain([goal]) {
            b.prop(p).unwrap();
        }
        let mut out: HashMap<String, Vec<u32>> = HashMap::new();
        for ((_, w), display, _) in b.var_order {
            out.entry(display).or_default().push(w);
        }
        out
    }

    #[test]
    fn test_verdicts_and_models_agree_with_z3() {
        let Ok(mut z3) = Z3Worker::new(5_000_000) else {
            return; // skip if z3 is unavailable in unit-test environment
        };
        let mut g = Gen(0x9e37_79b9_7f4a_7c15);
        let (mut proven, mut refuted) = (0, 0);
        for case in 0..200 {
            let w = [8, 16, 32, 64][g.below(4) as usize];
            let facts: Vec<Ip> = (0..g.below(4)).map(|_| g.prop(w, 1)).collect();
            let goal = g.prop(w, 1);
            let theirs = z3.check_obligation(&facts, &goal).unwrap();
            let ours = check_obligation(&facts, &goal, 5_000_000).unwrap();
            match (&ours, &theirs) {
                (Z3Verdict::Proven, Z3Verdict::Proven) => proven += 1,
                (Z3Verdict::Refuted(model), Z3Verdict::Refuted(_)) => {
                    refuted += 1;
                    // Pin every variable to our model: Z3 must still find the goal false.
                    let widths = var_widths(&facts, &goal);
                    let mut pinned = facts.clone();
                    for part in model.split(", ").filter(|p| !p.is_empty()) {
                        let (name, v) = part.split_once(" = ").unwrap();
                        if let [w] = widths[name][..] {
                            let v = v.parse::<u128>().unwrap() as i128;
                            pinned.push(Ip::Cmp(
                                IxCmpOp::Eq,
                                Ix::Var(name.to_string(), w, false),
                                Ix::Lit(v, w),
                                false,
                            ));
                        }
                    }
                    assert!(
                        matches!(z3.check_obligation(&pinned, &goal).unwrap(), Z3Verdict::Refuted(_)),
                        "case {case}: `{model}` is not a counterexample to {goal} given {facts:?}"
                    );
                }
                _ => panic!("case {case}: ours {ours:?}, Z3 {theirs:?}\ngoal {goal}\nfacts {facts:?}"),
            }
        }
        assert!(proven > 20 && refuted > 20, "unbalanced sample: {proven} proven, {refuted} refuted");
    }

    #[test]
    fn test_conflict_budget_returns_unknown() {
        // Factoring a 60-bit semiprime is far beyond the minimum budget.
        let var = |n: &str| Ix::Var(n.to_string(), 64, false);
        let small = |n: &str| Ip::Cmp(IxCmpOp::Lt, var(n), Ix::Lit(1 << 31, 64), false);
        let above_one = |n: &str| Ip::Cmp(IxCmpOp::Gt, var(n), Ix::Lit(1, 64), false);
        let facts = [small("p"), small("q"), above_one("p"), above_one("q")];
        let product = Ix::BinOp(IxBinOp::Mul, Box::new(var("p")), Box::new(var("q")), 64);
        let goal = Ip::Cmp(IxCmpOp::Ne, product, Ix::Lit(1_073_741_789 * 1_073_741_783, 64), false);
        assert_eq!(check_obligation(&facts, &goal, 1).unwrap(), Z3Verdict::Unknown);
    }
}
