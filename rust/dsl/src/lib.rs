// SPDX-License-Identifier: MIT
//! The clear-signing DSL: decode a descriptor (IR, `spec/ir.md`) and interpret
//! it against a preimage sequence (`eth/preimage`).
//!
//! `no_std` (with `alloc`) so a device (pico-evm) can link it.
//!
//! Interpretation: parse the preimage sequence (root + side preimages, keyed by
//! hash), verify the root digest if supplied, evaluate the descriptor's
//! predicates (any failure refuses), then walk each field's path and format its
//! value. A nested descriptor is interpreted by the same code recursively.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use preimage::{decode_exact, encode, leaf_slice, keccak256, Node, Store};

// ------------------------------------------------------------------ errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    BadTag(u8),
    BadType(u8),
    BadPath,
    BadScope,
    SliceOutOfBounds(usize, usize),
    PathNotFound,
    PredicateFailed(String),
    /// the preimage's root hash does not match the digest asserted
    RootDigestMismatch([u8; 32]),
    /// the store does not contain the required preimage
    NeedPreimage([u8; 32]),
    /// a preimage supplied for a hash does not hash to it
    BadPreimage([u8; 32]),
    /// a bare 32-byte hash where a preimage was required
    HashWithoutPreimage([u8; 32]),
    /// a descriptor whose hash we cannot fetch
    MissingDescriptor([u8; 32]),
    /// a hash repeated on the resolution stack
    Cycle([u8; 32]),
    DescriptorCycle,
    /// the descriptor is the wrong one for its scope
    DescriptorMismatch { expected: [u8; 32], got: [u8; 32] },
    /// a digest in the data is not the target contract's identity
    DigestMismatch { expected: [u8; 32], got: [u8; 32] },
    BadRoot(u8),
    Hidden,
}

// ------------------------------------------------------------------ types (IR)

pub const TYPE_UINT: u8 = 0;
pub const TYPE_INT: u8 = 1;
pub const TYPE_ADDRESS: u8 = 2;
pub const TYPE_BOOL: u8 = 3;
pub const TYPE_BYTES: u8 = 4;
pub const TYPE_STRING: u8 = 5;
pub const TYPE_TOKEN: u8 = 6;
pub const TYPE_DATE: u8 = 7;
pub const TYPE_ENUM: u8 = 8;
pub const TYPE_AMOUNT: u8 = 9;
pub const TYPE_STRUCT: u8 = 10;
pub const TYPE_LIST: u8 = 11;
pub const TYPE_DESCRIPTOR: u8 = 12;
pub const TYPE_LEN: u8 = 13;

pub const VISIBLE_ALWAYS: u8 = 0;
pub const VISIBLE_OPTIONAL: u8 = 1;
pub const VISIBLE_HIDDEN: u8 = 2;

pub const WHAT_CODEHASH: u8 = 0;
pub const WHAT_DESCRIPTORHASH: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    Name(String),
    Index(i64),
    Slice { flags: u8, start: u32, end: u32 },
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// 0 = # (structured data), 1 = $ (descriptor file), 2 = @ (container)
    pub root: u8,
    pub segs: Vec<Segment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    This,
    Address([u8; 20]),
    Path(Path),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestTarget {
    Address([u8; 20]),
    Path(Path),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    Eq(Path, Path),
    Sentinel(Path, Vec<u8>),
    Units(Path, String, u8),
    Domain(u8),
    DescriptorOf(Scope),
    DigestOf(Path, u8, DigestTarget),
    Len(Path),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Nested {
    None,
    Inline(Box<Descriptor>),
    Contract(Scope),
    ByHash(Path),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub path: Path,
    pub ty: u8,
    pub label: String,
    pub visible: u8,
    pub params: Vec<(String, String)>,
    pub nested: Nested,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format {
    pub intent: String,
    pub intent_interpolated: String,
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub root: Path,
    pub schemas: Vec<Vec<String>>,
    pub predicates: Vec<Predicate>,
    pub format: Format,
}

// ------------------------------------------------------------------ decoder

struct R<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> R<'a> {
        R { b, i: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.i + n > self.b.len() {
            return Err(Error::Truncated);
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn i64(&mut self) -> Result<i64, Error> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(i64::from_le_bytes(a))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn str(&mut self) -> Result<String, Error> {
        let b = self.bytes()?;
        String::from_utf8(b).map_err(|_| Error::BadType(0))
    }
    fn path(&mut self) -> Result<Path, Error> {
        let root = self.u8()?;
        if root > 2 {
            return Err(Error::BadRoot(root));
        }
        let n = self.u32()? as usize;
        let mut segs = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = self.u8()?;
            match kind {
                1 => segs.push(Segment::Name(self.str()?)),
                2 => segs.push(Segment::Index(self.i64()?)),
                3 => {
                    let flags = self.u8()?;
                    let start = self.u32()?;
                    let end = self.u32()?;
                    segs.push(Segment::Slice { flags, start, end });
                }
                4 => segs.push(Segment::Any),
                _ => return Err(Error::BadPath),
            }
        }
        Ok(Path { root, segs })
    }
    fn scope(&mut self) -> Result<Scope, Error> {
        let k = self.u8()?;
        match k {
            0 => Ok(Scope::This),
            1 => {
                let a = self.take(20)?;
                let mut out = [0u8; 20];
                out.copy_from_slice(a);
                Ok(Scope::Address(out))
            }
            2 => Ok(Scope::Path(self.path()?)),
            _ => Err(Error::BadScope),
        }
    }
    fn descriptor(&mut self) -> Result<Descriptor, Error> {
        let version = self.u8()?;
        if version != 1 {
            return Err(Error::BadTag(version));
        }
        let root = self.path()?;
        let ns = self.u32()? as usize;
        let mut schemas = Vec::with_capacity(ns);
        for _ in 0..ns {
            let nn = self.u32()? as usize;
            let mut names = Vec::with_capacity(nn);
            for _ in 0..nn {
                names.push(self.str()?);
            }
            schemas.push(names);
        }
        let np = self.u32()? as usize;
        let mut predicates = Vec::with_capacity(np);
        for _ in 0..np {
            predicates.push(self.predicate()?);
        }
        let format = self.format()?;
        Ok(Descriptor { root, schemas, predicates, format })
    }
    fn predicate(&mut self) -> Result<Predicate, Error> {
        let k = self.u8()?;
        Ok(match k {
            1 => Predicate::Eq(self.path()?, self.path()?),
            2 => {
                let p = self.path()?;
                let v = self.bytes()?;
                Predicate::Sentinel(p, v)
            }
            3 => {
                let p = self.path()?;
                let s = self.str()?;
                let d = self.u8()?;
                Predicate::Units(p, s, d)
            }
            4 => Predicate::Domain(self.u8()?),
            5 => Predicate::DescriptorOf(self.scope()?),
            6 => {
                let p = self.path()?;
                let what = self.u8()?;
                let kind = self.u8()?;
                let target = match kind {
                    0 => {
                        let a = self.take(20)?;
                        let mut out = [0u8; 20];
                        out.copy_from_slice(a);
                        DigestTarget::Address(out)
                    }
                    1 => DigestTarget::Path(self.path()?),
                    _ => return Err(Error::BadPath),
                };
                Predicate::DigestOf(p, what, target)
            }
            7 => Predicate::Len(self.path()?),
            _ => return Err(Error::BadTag(k)),
        })
    }
    fn format(&mut self) -> Result<Format, Error> {
        let intent = self.str()?;
        let intent_interpolated = self.str()?;
        let nf = self.u32()? as usize;
        let mut fields = Vec::with_capacity(nf);
        for _ in 0..nf {
            let path = self.path()?;
            let ty = self.u8()?;
            let label = self.str()?;
            let visible = self.u8()?;
            let np = self.u32()? as usize;
            let mut params = Vec::with_capacity(np);
            for _ in 0..np {
                let k = self.str()?;
                let v = self.str()?;
                params.push((k, v));
            }
            let nested = self.nested()?;
            fields.push(Field { path, ty, label, visible, params, nested });
        }
        Ok(Format { intent, intent_interpolated, fields })
    }
    fn nested(&mut self) -> Result<Nested, Error> {
        let k = self.u8()?;
        Ok(match k {
            0 => Nested::None,
            1 => Nested::Inline(Box::new(self.descriptor()?)),
            2 => Nested::Contract(self.scope()?),
            3 => Nested::ByHash(self.path()?),
            _ => return Err(Error::BadTag(k)),
        })
    }
}

/// Decode a descriptor from the IR bytes.
pub fn decode_descriptor(bytes: &[u8]) -> Result<Descriptor, Error> {
    let mut r = R::new(bytes);
    let d = r.descriptor()?;
    if r.i != bytes.len() {
        return Err(Error::Truncated);
    }
    Ok(d)
}

// ------------------------------------------------------------------ environment

/// What the interpreter needs from its host (the device).
pub trait Env {
    /// `descriptorHash()` of a contract (`descriptorOf`).
    fn descriptor_hash(&self, address: &[u8; 20]) -> Option<[u8; 32]>;
    /// the runtime code hash of a contract (`digestOf(what = codeHash)`).
    fn code_hash(&self, address: &[u8; 20]) -> Option<[u8; 32]>;
    /// fetch a descriptor by its hash (`descriptorByHash`).
    fn descriptor_by_bytes(&self, hash: &[u8; 32]) -> Option<Vec<u8>>;
}

/// A host with no chain and no descriptors: everything that needs a contract fails.
pub struct NoEnv;

impl Env for NoEnv {
    fn descriptor_hash(&self, _: &[u8; 20]) -> Option<[u8; 32]> {
        None
    }
    fn code_hash(&self, _: &[u8; 20]) -> Option<[u8; 32]> {
        None
    }
    fn descriptor_by_bytes(&self, _: &[u8; 32]) -> Option<Vec<u8>> {
        None
    }
}

// ------------------------------------------------------------------ the display

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayField {
    pub label: String,
    pub value: String,
    pub slice: Option<(usize, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Display {
    pub intent: String,
    pub intent_interpolated: String,
    pub fields: Vec<DisplayField>,
}

// ------------------------------------------------------------------ the interpreter

struct Interp<'a> {
    store: &'a Store,
    env: &'a dyn Env,
    depth: usize,
    /// the descriptor's own bytes hash (for the descriptorOf predicate)
    dsl_hash: [u8; 32],
    /// the contract that enforces this transaction, if the host knows it
    this_address: Option<[u8; 20]>,
}

const MAX_NEST: usize = 8;

/// Interpret `descriptor` against a preimage sequence (root + side preimages).
///
/// If `expected_digest` is `Some`, the root preimage must hash to it
/// (`DigestMismatch` otherwise). `container` is the `@` node, when the caller
/// has one (the transaction's `to` / `value` / `chainId`).
pub fn interpret_with_container(
    preimage_sequence: &[u8],
    descriptor: &[u8],
    env: &dyn Env,
    expected_digest: Option<[u8; 32]>,
    container: Option<&[u8]>,
) -> Result<Display, Error> {
    interpret_full(preimage_sequence, descriptor, env, expected_digest, None, container)
}

/// Full form: also names the contract that enforces this transaction (for
/// `descriptorOf(this)`).
pub fn interpret_with_this(
    preimage_sequence: &[u8],
    descriptor: &[u8],
    env: &dyn Env,
    expected_digest: Option<[u8; 32]>,
    this_address: Option<[u8; 20]>,
) -> Result<Display, Error> {
    interpret_full(preimage_sequence, descriptor, env, expected_digest, this_address, None)
}

/// The most general entry.
pub fn interpret_full(
    preimage_sequence: &[u8],
    descriptor: &[u8],
    env: &dyn Env,
    expected_digest: Option<[u8; 32]>,
    this_address: Option<[u8; 20]>,
    container: Option<&[u8]>,
) -> Result<Display, Error> {
    let mut store = Store::new();
    let mut nodes: Vec<Vec<u8>> = Vec::new();
    // split the sequence into node slices (self-delimiting)
    let mut offset = 0usize;
    while offset < preimage_sequence.len() {
        let (_, len) = preimage::decode(&preimage_sequence[offset..]).map_err(map_pe)?;
        let bytes = preimage_sequence[offset..offset + len].to_vec();
        store.insert(bytes.clone()).map_err(map_pe)?;
        nodes.push(bytes);
        offset += len;
    }
    if nodes.is_empty() {
        return Err(Error::Truncated);
    }
    if let Some(want) = expected_digest {
        let got = keccak256(&nodes[0]);
        if got != want {
            return Err(Error::DigestMismatch { expected: want, got });
        }
    }

    let root = decode_exact(&nodes[0]).map_err(map_pe)?;
    let container_node = container.and_then(|c| decode_exact(c).ok());
    let desc = decode_descriptor(descriptor)?;

    let mut interp = Interp {
        store: &store,
        env,
        depth: 0,
        dsl_hash: keccak256(descriptor),
        this_address,
    };
    interp.eval_desc(&desc, &root, container_node.as_ref())
}

/// The usual entry: no container node.
pub fn interpret(
    preimage_sequence: &[u8],
    descriptor: &[u8],
    env: &dyn Env,
    expected_digest: Option<[u8; 32]>,
) -> Result<Display, Error> {
    interpret_with_container(preimage_sequence, descriptor, env, expected_digest, None)
}

fn expected_digest_hint(expected: Option<[u8; 32]>, root_serialized: &[u8]) -> Result<(), Error> {
    if let Some(want) = expected {
        let got = keccak256(root_serialized);
        if got != want {
            return Err(Error::DigestMismatch { expected: want, got });
        }
    }
    Ok(())
}

fn map_pe(e: preimage::Error) -> Error {
    match e {
        preimage::Error::BadPreimage(h) => Error::BadPreimage(h),
        preimage::Error::NeedPreimage(h) => Error::NeedPreimage(h),
        preimage::Error::HashWithoutPreimage(h) => Error::HashWithoutPreimage(h),
        preimage::Error::Cycle(h) => Error::Cycle(h),
        preimage::Error::SliceOutOfBounds(a, b) => Error::SliceOutOfBounds(a, b),
        preimage::Error::Truncated => Error::Truncated,
        preimage::Error::BadTag(t) => Error::BadTag(t),
        _ => Error::Truncated,
    }
}

impl<'a> Interp<'a> {
    fn eval_desc(&mut self, desc: &Descriptor, root: &Node, container: Option<&Node>) -> Result<Display, Error> {
        if self.depth > MAX_NEST {
            return Err(Error::DescriptorCycle);
        }
        for p in &desc.predicates {
            self.eval_pred(p, desc, root, container)?;
        }
        let mut fields = Vec::new();
        for f in &desc.format.fields {
            if let Some(df) = self.eval_field(f, desc, root, container)? {
                fields.push(df);
            }
        }
        Ok(Display {
            intent: desc.format.intent.clone(),
            intent_interpolated: desc.format.intent_interpolated.clone(),
            fields,
        })
    }

    fn eval_pred(&mut self, p: &Predicate, desc: &Descriptor, root: &Node, container: Option<&Node>) -> Result<(), Error> {
        match p {
            Predicate::Domain(tag) => match root {
                Node::Composite { tag: t, .. } if *t == *tag => Ok(()),
                _ => Err(Error::PredicateFailed("domain".to_string())),
            },
            Predicate::Eq(a, b) => {
                let na = self.resolve(a, desc, root, container)?;
                let nb = self.resolve(b, desc, root, container)?;
                if encode(&na) == encode(&nb) {
                    Ok(())
                } else {
                    Err(Error::PredicateFailed("eq".to_string()))
                }
            }
            Predicate::Sentinel(pth, val) => {
                let n = self.resolve(pth, desc, root, container)?;
                match n {
                    Node::Leaf(b) if b == *val => Ok(()),
                    _ => Err(Error::PredicateFailed("sentinel".to_string())),
                }
            }
            Predicate::Units(pth, _sym, _dec) => {
                // units only affect display; require the path exists
                self.resolve(pth, desc, root, container).map(|_| ())
            }
            Predicate::DescriptorOf(scope) => {
                let want = self.scope_hash(scope, desc, root, container)?;
                let got = self.dsl_hash;
                if got != want {
                    return Err(Error::DescriptorMismatch { expected: want, got });
                }
                Ok(())
            }
            Predicate::DigestOf(pth, what, target) => {
                let node = self.resolve(pth, desc, root, container)?;
                let got = node_leaf_bytes(&node)?;
                if got.len() != 32 {
                    return Err(Error::PredicateFailed("digest-of".to_string()));
                }
                let addr = match target {
                    DigestTarget::Address(a) => *a,
                    DigestTarget::Path(tp) => {
                        let tn = self.resolve(tp, desc, root, container)?;
                        address_of(&node_leaf_bytes(&tn)?)?
                    }
                };
                let expected = match *what {
                    WHAT_CODEHASH => self.env.code_hash(&addr),
                    WHAT_DESCRIPTORHASH => self.env.descriptor_hash(&addr),
                    _ => None,
                }
                .ok_or_else(|| Error::PredicateFailed("digest-of".to_string()))?;
                if got[..] != expected[..] {
                    return Err(Error::DigestMismatch { expected, got: to32(got)? });
                }
                Ok(())
            }
            Predicate::Len(pth) => {
                let n = self.resolve(pth, desc, root, container)?;
                if n.len() == 0 {
                    return Err(Error::PredicateFailed("len".to_string()));
                }
                Ok(())
            }
        }
    }

    fn scope_hash(&mut self, scope: &Scope, desc: &Descriptor, root: &Node, container: Option<&Node>) -> Result<[u8; 32], Error> {
        match scope {
            Scope::This => {
                // the contract being interpreted: the interpreter asks the env by address
                let a = self.this_address.ok_or(Error::BadScope)?;
                self.env.descriptor_hash(&a).ok_or(Error::BadScope)
            }
            Scope::Address(a) => self.env.descriptor_hash(a).ok_or(Error::BadScope),
            Scope::Path(p) => {
                let n = self.resolve(p, desc, root, container)?;
                let b = node_leaf_bytes(&n)?;
                let a = address_of(&b)?;
                self.env.descriptor_hash(&a).ok_or(Error::BadScope)
            }
        }
    }

    fn eval_field(
        &mut self,
        f: &Field,
        desc: &Descriptor,
        root: &Node,
        container: Option<&Node>,
    ) -> Result<Option<DisplayField>, Error> {
        if f.visible == VISIBLE_HIDDEN {
            // hidden fields are only omitted when the descriptor is the pinned one;
            // for the interpreter, a hidden field is skipped.
            return Ok(None);
        }
        let node = self.resolve(&f.path, desc, root, container)?;
        let (value, slice) = self.format_value(f, &node, desc, root, container)?;
        Ok(Some(DisplayField { label: f.label.clone(), value, slice }))
    }

    fn format_value(
        &mut self,
        f: &Field,
        node: &Node,
        desc: &Descriptor,
        root: &Node,
        container: Option<&Node>,
    ) -> Result<(String, Option<(usize, usize)>), Error> {
        if f.ty == TYPE_DESCRIPTOR {
            // nested: interpret the nested descriptor against this node
            let (nested_desc, node_for) = self.nested_descriptor(f, node, desc, root, container)?;
            let d = self.eval_desc(&nested_desc, &node_for, container)?;
            return Ok((render_display(&d), None));
        }
        let leaf = match node {
            Node::Leaf(b) => b.clone(),
            Node::Composite { children, .. } => {
                // struct: render children
                let mut out = String::from("{");
                for (i, c) in children.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    match c {
                        Node::Leaf(b) => out.push_str(&hex(b)),
                        Node::Composite { .. } => out.push_str("{…}"),
                    }
                }
                out.push('}');
                return Ok((out, None));
            }
        };

        let v = match f.ty {
            TYPE_UINT => {
                let n = be_uint(&leaf);
                n.to_string()
            }
            TYPE_INT => {
                let n = be_uint(&leaf) as i128;
                n.to_string()
            }
            TYPE_ADDRESS => to_checksumish(&leaf),
            TYPE_BOOL => {
                let n = be_uint(&leaf);
                if n == 0 {
                    "false".to_string()
                } else {
                    "true".to_string()
                }
            }
            TYPE_BYTES => hex(&leaf),
            TYPE_STRING => String::from_utf8(leaf.clone()).unwrap_or_else(|_| hex(&leaf)),
            TYPE_TOKEN => {
                let ticker = f.params.iter().find(|(k, _)| k == "ticker").map(|(_, v)| v.clone()).unwrap_or_default();
                let dec: u32 = f.params.iter().find(|(k, _)| k == "decimals").and_then(|(_, v)| v.parse().ok()).unwrap_or(18);
                let n = be_uint(&leaf);
                let s = scale(n, dec);
                alloc::format!("{s} {ticker}")
            }
            TYPE_DATE => {
                let n = be_uint(&leaf);
                alloc::format!("date({n})")
            }
            TYPE_ENUM => {
                let n = be_uint(&leaf);
                f.params
                    .iter()
                    .find(|(k, v)| k == "map" && v.starts_with(&alloc::format!("{n}=")))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| alloc::format!("{n}"))
            }
            TYPE_AMOUNT => {
                let dec: u32 = f.params.iter().find(|(k, _)| k == "decimals").and_then(|(_, v)| v.parse().ok()).unwrap_or(18);
                let symbol = f.params.iter().find(|(k, _)| k == "symbol").map(|(_, v)| v.clone()).unwrap_or_default();
                let n = be_uint(&leaf);
                let s = scale(n, dec);
                alloc::format!("{s} {symbol}")
            }
            TYPE_LEN => {
                let n = leaf.len();
                n.to_string()
            }
            _ => hex(&leaf),
        };
        let slice = f
            .params
            .iter()
            .find(|(k, _)| k == "sliceView")
            .map(|(_, v)| {
                let mut it = v.split(':');
                let s: usize = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
                let e: usize = it.next().and_then(|x| x.parse().ok()).unwrap_or(leaf.len());
                (s, e)
            });
        Ok((v, slice))
    }

    fn nested_descriptor(
        &mut self,
        f: &Field,
        node: &Node,
        desc: &Descriptor,
        root: &Node,
        container: Option<&Node>,
    ) -> Result<(Descriptor, Node), Error> {
        // if the node is a bare 32-byte hash, it must be dereferenced from the store
        let target: Node = match node {
            Node::Leaf(b) if b.len() == 32 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(b);
                let pre = self.store.get(h).ok_or(Error::HashWithoutPreimage(h))?;
                if keccak256(pre) != h {
                    return Err(Error::BadPreimage(h));
                }
                decode_exact(pre).map_err(map_pe)?
            }
            other => other.clone(),
        };
        match &f.nested {
            Nested::Inline(d) => Ok(((**d).clone(), target)),
            Nested::Contract(scope) => {
                let want = self.scope_hash(scope, desc, root, container)?;
                let bytes = self.env.descriptor_by_bytes(&want).ok_or(Error::MissingDescriptor(want))?;
                let d = decode_descriptor(&bytes)?;
                if keccak256(&bytes) != want {
                    return Err(Error::BadPreimage(want));
                }
                Ok((d, target))
            }
            Nested::ByHash(p) => {
                let n = self.resolve(p, desc, root, container)?;
                let b = node_leaf_bytes(&n)?;
                if b.len() != 32 {
                    return Err(Error::BadPath);
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(&b);
                let bytes = self.env.descriptor_by_bytes(&h).ok_or(Error::MissingDescriptor(h))?;
                let d = decode_descriptor(&bytes)?;
                Ok((d, target))
            }
            Nested::None => Err(Error::BadType(f.ty)),
        }
    }

    fn resolve(&self, p: &Path, desc: &Descriptor, root: &Node, container: Option<&Node>) -> Result<Node, Error> {
        let start: Node = match p.root {
            0 => root.clone(),
            1 => return Err(Error::PathNotFound),
            2 => container.ok_or(Error::PathNotFound)?.clone(),
            _ => return Err(Error::BadRoot(p.root)),
        };
        let schema: Option<&Vec<String>> = if p.root == 0 { desc.schemas.first() } else { desc.schemas.get(1) };
        let mut cur = start;
        let mut using_schema = schema;
        for seg in &p.segs {
            cur = match seg {
                Segment::Name(name) => {
                    let names = using_schema.ok_or(Error::BadPath)?;
                    let idx = names.iter().position(|n| n == name).ok_or(Error::PathNotFound)?;
                    child(&cur, idx)? 
                }
                Segment::Index(i) => {
                    let n = children_len(&cur)?;
                    let idx = if *i < 0 { (n as i64 + i) as usize } else { *i as usize };
                    child(&cur, idx)?
                }
                Segment::Any => {
                    // a list: resolve to the composite itself
                    cur.clone()
                }
                Segment::Slice { flags, start, end } => {
                    let b = node_leaf_bytes(&cur)?;
                    let (s, e) = resolve_slice(*flags, *start, *end, b.len());
                    let leaf = Node::Leaf(b);
                    let sliced = leaf_slice(&leaf, s, e).map_err(map_pe)?.to_vec();
                    Node::Leaf(sliced)
                }
            };
            using_schema = None;
        }
        Ok(cur)
    }
}

fn resolve_slice(flags: u8, start: u32, end: u32, len: usize) -> (usize, usize) {
    let s = if flags & 1 == 1 { len.saturating_sub(start as usize) } else { start as usize };
    let e = if flags & 2 == 2 { len.saturating_sub(end as usize) } else { end as usize };
    (s, e)
}

fn child(node: &Node, idx: usize) -> Result<Node, Error> {
    match node {
        Node::Composite { children, .. } => children.get(idx).cloned().ok_or(Error::PathNotFound),
        Node::Leaf(_) => Err(Error::PathNotFound),
    }
}

fn children_len(node: &Node) -> Result<usize, Error> {
    match node {
        Node::Composite { children, .. } => Ok(children.len()),
        Node::Leaf(_) => Err(Error::PathNotFound),
    }
}

fn node_leaf_bytes(node: &Node) -> Result<Vec<u8>, Error> {
    match node {
        Node::Leaf(b) => Ok(b.clone()),
        Node::Composite { .. } => {
            // allow a composite to be treated as its encoded bytes
            Ok(encode(node))
        }
    }
}

fn address_of(b: &[u8]) -> Result<[u8; 20], Error> {
    if b.len() == 32 {
        let mut a = [0u8; 20];
        a.copy_from_slice(&b[12..32]);
        Ok(a)
    } else if b.len() == 20 {
        let mut a = [0u8; 20];
        a.copy_from_slice(b);
        Ok(a)
    } else {
        Err(Error::BadScope)
    }
}

fn to32(b: Vec<u8>) -> Result<[u8; 32], Error> {
    if b.len() != 32 {
        return Err(Error::PathNotFound);
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&b);
    Ok(a)
}

fn be_uint(leaf: &[u8]) -> u128 {
    // Solidity words are big-endian; accept any length up to 32
    let mut n: u128 = 0;
    for &b in leaf.iter().take(32) {
        n = (n << 8) | b as u128;
    }
    n
}

fn scale(n: u128, dec: u32) -> String {
    let s = n.to_string();
    if dec == 0 {
        return s;
    }
    let d = dec as usize;
    if s.len() <= d {
        let mut out = String::from("0.");
        for _ in 0..(d - s.len()) {
            out.push('0');
        }
        out.push_str(&s);
        out
    } else {
        let (a, b) = s.split_at(s.len() - d);
        alloc::format!("{a}.{b}")
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for &x in b {
        s.push_str(&alloc::format!("{:02x}", x));
    }
    s
}

fn to_checksumish(b: &[u8]) -> String {
    // v1: lowercase hex of the 20-byte address (EIP-55 checksum is a device UI detail)
    hex(b)
}

fn render_display(d: &Display) -> String {
    let mut s = d.intent.clone();
    for f in &d.fields {
        s.push_str(&alloc::format!(" | {}={}", f.label, f.value));
    }
    s
}

// ------------------------------------------------------------------ encoder (tests / parity)

/// Encode a descriptor into the IR bytes (`spec/ir.md`). Mirrors the JS compiler.
pub fn encode_descriptor(d: &Descriptor) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(1u8); // version
    put_path(&mut out, &d.root);
    put_u32(&mut out, d.schemas.len() as u32);
    for names in &d.schemas {
        put_u32(&mut out, names.len() as u32);
        for n in names {
            put_str(&mut out, n);
        }
    }
    put_u32(&mut out, d.predicates.len() as u32);
    for p in &d.predicates {
        put_predicate(&mut out, p);
    }
    put_format(&mut out, &d.format);
    out
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}
fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}
fn put_path(out: &mut Vec<u8>, p: &Path) {
    out.push(p.root);
    put_u32(out, p.segs.len() as u32);
    for seg in &p.segs {
        match seg {
            Segment::Name(n) => {
                out.push(1);
                put_str(out, n);
            }
            Segment::Index(i) => {
                out.push(2);
                put_u64(out, *i);
            }
            Segment::Slice { flags, start, end } => {
                out.push(3);
                out.push(*flags);
                put_u32(out, *start);
                put_u32(out, *end);
            }
            Segment::Any => out.push(4),
        }
    }
}
fn put_scope(out: &mut Vec<u8>, s: &Scope) {
    match s {
        Scope::This => out.push(0),
        Scope::Address(a) => {
            out.push(1);
            out.extend_from_slice(a);
        }
        Scope::Path(p) => {
            out.push(2);
            put_path(out, p);
        }
    }
}
fn put_predicate(out: &mut Vec<u8>, p: &Predicate) {
    match p {
        Predicate::Eq(a, b) => {
            out.push(1);
            put_path(out, a);
            put_path(out, b);
        }
        Predicate::Sentinel(p, v) => {
            out.push(2);
            put_path(out, p);
            put_bytes(out, v);
        }
        Predicate::Units(p, s, d) => {
            out.push(3);
            put_path(out, p);
            put_str(out, s);
            out.push(*d);
        }
        Predicate::Domain(t) => {
            out.push(4);
            out.push(*t);
        }
        Predicate::DescriptorOf(s) => {
            out.push(5);
            put_scope(out, s);
        }
        Predicate::DigestOf(p, what, t) => {
            out.push(6);
            put_path(out, p);
            out.push(*what);
            match t {
                DigestTarget::Address(a) => {
                    out.push(0);
                    out.extend_from_slice(a);
                }
                DigestTarget::Path(tp) => {
                    out.push(1);
                    put_path(out, tp);
                }
            }
        }
        Predicate::Len(p) => {
            out.push(7);
            put_path(out, p);
        }
    }
}
fn put_format(out: &mut Vec<u8>, f: &Format) {
    put_str(out, &f.intent);
    put_str(out, &f.intent_interpolated);
    put_u32(out, f.fields.len() as u32);
    for field in &f.fields {
        put_path(out, &field.path);
        out.push(field.ty);
        put_str(out, &field.label);
        out.push(field.visible);
        put_u32(out, field.params.len() as u32);
        for (k, v) in &field.params {
            put_str(out, k);
            put_str(out, v);
        }
        put_nested(out, &field.nested);
    }
}
fn put_nested(out: &mut Vec<u8>, n: &Nested) {
    match n {
        Nested::None => out.push(0),
        Nested::Inline(d) => {
            out.push(1);
            out.extend_from_slice(&encode_descriptor(d));
        }
        Nested::Contract(s) => {
            out.push(2);
            put_scope(out, s);
        }
        Nested::ByHash(p) => {
            out.push(3);
            put_path(out, p);
        }
    }
}
