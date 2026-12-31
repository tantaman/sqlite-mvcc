//! Specialized functions, and how a recording keeps them.

use std::ops::{Deref, Range};
use std::sync::{Arc, OnceLock};

use super::has_handler;
use crate::kernel::ast::*;
use crate::kernel::codec::{encode, Codec, Reader, Writer};
use crate::kernel::name::Name;
use crate::kernel::saved_module::{digest, Digest};
use crate::sexpr::Loc;

#[derive(Clone, Debug)]
pub struct SpecFn {
    pub name: String,
    pub is_export: bool,
    pub is_lifted_callable: bool,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub abort_effects: Vec<KRef>,
    pub loc: Loc,
    pub attrs: FnAttrs,
    pub requires: Vec<Ip>,
    /// Of everything else here, down to locations. Set only in a run that records what it does.
    pub digest: Option<Digest>,
    pub body: SpecBody,
}

/// The body of a function. One that comes from a recording is read when something needs it.
#[derive(Clone, Debug)]
pub struct SpecBody {
    expr: OnceLock<Expr>,
    saved: Option<Arc<SavedFn>>,
}

impl From<Expr> for SpecBody {
    fn from(body: Expr) -> Self {
        Self { expr: OnceLock::from(body), saved: None }
    }
}

impl Deref for SpecBody {
    type Target = Expr;

    fn deref(&self) -> &Expr {
        self.expr.get_or_init(|| {
            let saved = self.saved.as_ref().expect("a body is there or saved");
            // Its file had the right checksum, and was written by this compiler.
            saved.body().expect("a recorded function can be read")
        })
    }
}

impl SpecBody {
    pub fn into_expr(self) -> Expr {
        let _ = &*self;
        self.expr.into_inner().expect("it was read above")
    }

    pub fn has_handler(&self) -> bool {
        self.saved.as_ref().map_or_else(|| has_handler(self), |saved| saved.has_handler)
    }
}

/// The body goes last, so that the rest can be read without it.
impl Codec for SpecFn {
    fn put(&self, w: &mut Writer) {
        let SpecFn {
            name, is_export, is_lifted_callable, params, ret_ty, abort_effects, loc, attrs,
            requires, digest: _, body,
        } = self;
        name.put(w);
        is_export.put(w);
        is_lifted_callable.put(w);
        params.put(w);
        ret_ty.put(w);
        abort_effects.put(w);
        loc.put(w);
        attrs.put(w);
        requires.put(w);
        body.put(w);
    }

    fn get(r: &mut Reader) -> Option<Self> {
        let mut f = Self::get_all_but_body(r)?;
        f.body = Expr::get(r)?.into();
        Some(f)
    }
}

impl SpecFn {
    fn get_all_but_body(r: &mut Reader) -> Option<Self> {
        Some(SpecFn {
            name: Codec::get(r)?,
            is_export: Codec::get(r)?,
            is_lifted_callable: Codec::get(r)?,
            params: Codec::get(r)?,
            ret_ty: Codec::get(r)?,
            abort_effects: Codec::get(r)?,
            loc: Codec::get(r)?,
            attrs: Codec::get(r)?,
            requires: Codec::get(r)?,
            digest: None,
            body: SpecBody { expr: OnceLock::new(), saved: None },
        })
    }

    /// Bring `digest` up to date with the rest.
    pub fn set_digest(&mut self) {
        self.digest = Some(digest(&encode(self)));
    }
}

/// A function that a unit made, before what depends on the whole program is filled in.
#[derive(Debug)]
pub struct SavedFn {
    pub name: Name,
    digest: Digest,
    has_handler: bool,
    /// Backing bytes containing an encoded `SpecFn` at `range`.
    slab: Arc<[u8]>,
    range: Range<usize>,
}

impl SavedFn {
    pub fn new(f: &SpecFn) -> Self {
        let text = encode(f);
        let len = text.len();
        Self {
            name: Name::new(&f.name),
            digest: digest(&text),
            has_handler: f.body.has_handler(),
            slab: text.into(),
            range: 0..len,
        }
    }

    pub fn from_slab(
        name: Name,
        digest: Digest,
        has_handler: bool,
        slab: Arc<[u8]>,
        range: Range<usize>,
    ) -> Self {
        Self { name, digest, has_handler, slab, range }
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub fn has_handler(&self) -> bool {
        self.has_handler
    }

    pub fn bytes(&self) -> &[u8] {
        &self.slab[self.range.clone()]
    }

    /// The function, with its body yet to be read.
    pub fn open(self: &Arc<Self>) -> Option<SpecFn> {
        let mut f = SpecFn::get_all_but_body(&mut Reader::new(self.bytes()))?;
        f.digest = Some(self.digest);
        f.body.saved = Some(self.clone());
        Some(f)
    }

    fn body(&self) -> Option<Expr> {
        let mut r = Reader::new(self.bytes());
        SpecFn::get_all_but_body(&mut r)?;
        Expr::get(&mut r)
    }
}
