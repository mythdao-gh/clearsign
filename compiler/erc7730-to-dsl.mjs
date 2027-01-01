// erc7730-to-dsl — compile an ERC-7730 v2 descriptor into the clear-signing DSL (IR).
//
//   node erc7730-to-dsl.mjs <descriptor.json>            → prints { signature: dsl(base64) }
//
// The DSL is the binary form in ../spec/ir.md. It is a *superset* of what our
// contracts need; the compiler is the test gate: unsupported formatters are a
// compile error, not a partial render.
//
// This module has no dependencies; `compile` is exported for tests/tools.

// ---- IR primitives (must match rust/dsl/src/lib.rs) ----

const TYPES = {
  uint: 0, int: 1, address: 2, bool: 3, bytes: 4, string: 5,
  token: 6, date: 7, enum: 8, amount: 9, struct: 10, list: 11,
  descriptor: 12, len: 13,
};

const FORMAT_TO_TYPE = {
  uint: "uint", int: "int", address: "address", bool: "bool", bytes: "bytes",
  string: "string", tokenAmount: "token", amount: "amount", date: "date",
  enum: "enum", struct: "struct", list: "list", len: "len",
  // ERC-7730 formatters that map onto the closed set
  addressName: "address", token: "token", unit: "amount",
  // nested calldata: we mark as generic bytes (compile with the nested type)
};

class W {
  constructor() { this.b = []; }
  u8(v) { this.b.push(v & 0xff); }
  u32(v) { for (let i = 0; i < 4; i++) this.b.push((v >>> (8 * i)) & 0xff); }
  i64(v) { // v as BigInt
    let x = BigInt.asUintN(64, BigInt(v));
    for (let i = 0; i < 8; i++) this.b.push(Number((x >> BigInt(8 * i)) & 0xffn));
  }
  bytes(arr) { this.u32(arr.length); for (const x of arr) this.b.push(x); }
  str(s) { this.bytes(Buffer.from(s, "utf8")); }
}

function putPath(w, path) {
  const segs = path.segs;
  w.u8(path.root); // 0 #, 1 $, 2 @
  w.u32(segs.length);
  for (const s of segs) {
    if (s.kind === "name") { w.u8(1); w.str(s.name); }
    else if (s.kind === "index") { w.u8(2); w.i64(BigInt(s.index)); }
    else if (s.kind === "slice") { w.u8(3); w.u8(s.flags); w.u32(s.start); w.u32(s.end); }
    else if (s.kind === "any") { w.u8(4); }
    else throw new Error(`bad segment ${JSON.stringify(s)}`);
  }
}

function putScope(w, scope) {
  if (scope === "this") w.u8(0);
  else if (typeof scope === "string") { // address literal
    w.u8(1);
    w.bytes(hexToBytes(scope));
  } else { w.u8(2); putPath(w, scope.path); }
}

function putPredicate(w, p) {
  switch (p.kind) {
    case "eq": w.u8(1); putPath(w, p.a); putPath(w, p.b); break;
    case "sentinel": w.u8(2); putPath(w, p.path); w.bytes(p.value); break;
    case "units": w.u8(3); putPath(w, p.path); w.str(p.symbol); w.u8(p.decimals); break;
    case "domain": w.u8(4); w.u8(p.tag); break;
    case "descriptorOf": w.u8(5); putScope(w, p.scope); break;
    case "digestOf": {
      w.u8(6); putPath(w, p.path); w.u8(p.what);
      if (typeof p.target === "string") { w.u8(0); w.bytes(hexToBytes(p.target)); }
      else { w.u8(1); putPath(w, p.target.path); }
      break;
    }
    case "len": w.u8(7); putPath(w, p.path); break;
    default: throw new Error(`bad predicate ${p.kind}`);
  }
}

function putNested(w, n) {
  if (n === null || n === undefined) { w.u8(0); return; }
  if (n.kind === "inline") { w.u8(1); const b = encodeDescriptor(n.descriptor); for (const x of b) w.b.push(x); }
  else if (n.kind === "contract") { w.u8(2); putScope(w, n.scope); }
  else if (n.kind === "byHash") { w.u8(3); putPath(w, n.path); }
  else throw new Error(`bad nested ${n.kind}`);
}

export function encodeDescriptor(d) {
  const w = new W();
  w.u8(1); // version
  putPath(w, d.root);
  w.u32(d.schemas.length);
  for (const names of d.schemas) { w.u32(names.length); for (const n of names) w.str(n); }
  w.u32(d.predicates.length);
  for (const p of d.predicates) putPredicate(w, p);
  // format
  w.str(d.format.intent ?? "");
  w.str(d.format.intentInterpolated ?? "");
  w.u32(d.format.fields.length);
  for (const f of d.format.fields) {
    putPath(w, f.path);
    w.u8(f.ty);
    w.str(f.label ?? "");
    w.u8(f.visible ?? 0);
    const params = Object.entries(f.params ?? {});
    w.u32(params.length);
    for (const [k, v] of params) { w.str(k); w.str(String(v)); }
    putNested(w, f.nested ?? null);
  }
  return w.b;
}

// ---- path parsing: ERC-7730 path strings to the DSL path ----

/**
 * Parse an ERC-7730 path (e.g. "#.params.amountIn", "to", "path.[0].to",
 * "#.data.[0:20]") to the DSL path. Roots: # (default), $, @.
 */
export function parsePath(text) {
  let s = String(text).trim();
  if (s === "" ) return { root: 0, segs: [] };
  if (s === "#") return { root: 0, segs: [] };
  if (s === "@") return { root: 2, segs: [] };
  if (s === "$") return { root: 1, segs: [] };
  let root = 0;
  if (s.startsWith("#")) { root = 0; s = s.slice(1); }
  else if (s.startsWith("@")) { root = 2; s = s.slice(1); }
  else if (s.startsWith("$")) { root = 1; s = s.slice(1); }
  const segs = [];
  let i = 0;
  while (i < s.length) {
    if (s[i] === ".") { i++; continue; }
    if (s[i] === "[") {
      const j = s.indexOf("]", i);
      if (j < 0) throw new Error(`bad path ${text}`);
      const inner = s.slice(i + 1, j);
      i = j + 1;
      if (inner === "") { segs.push({ kind: "any" }); continue; }
      if (inner.includes(":")) {
        const [a, b] = inner.split(":");
        let start = a === "" ? 0 : Number(a), end = b === "" ? 0 : Number(b);
        let flags = 0;
        if (start < 0) { flags |= 1; start = -start; }
        if (end < 0) { flags |= 2; end = -end; }
        segs.push({ kind: "slice", flags, start, end });
      } else {
        segs.push({ kind: "index", index: Number(inner) });
      }
      continue;
    }
    let j = i;
    while (j < s.length && s[j] !== "." && s[j] !== "[") j++;
    const name = s.slice(i, j);
    if (name) segs.push({ kind: "name", name });
    i = j;
  }
  return { root, segs };
}

function hexToBytes(h) {
  const s = String(h).replace(/^0x/, "");
  const out = [];
  for (let i = 0; i < s.length; i += 2) out.push(parseInt(s.slice(i, i + 2), 16));
  return out;
}

// ---- signature parsing ----

/** "transfer(address to,uint256 value)" -> { name, types: ["address","uint256"], names: ["to","value"] } */
export function parseSignature(sig) {
  const m = /^([A-Za-z0-9_]+)\(([^)]*)\)\s*$/.exec(sig.trim());
  if (!m) throw new Error(`bad signature ${sig}`);
  const name = m[1];
  const paramsText = m[2].trim();
  const types = [], names = [];
  if (paramsText !== "") {
    let depth = 0, cur = "";
    const parts = [];
    for (const ch of paramsText) {
      if (ch === "(" || ch === "[") depth++;
      if (ch === ")" || ch === "]") depth--;
      if (ch === "," && depth === 0) { parts.push(cur); cur = ""; } else cur += ch;
    }
    parts.push(cur);
    for (const part of parts) {
      const t = part.trim();
      const sp = t.lastIndexOf(" ");
      if (sp >= 0) {
        types.push(t.slice(0, sp).trim());
        names.push(t.slice(sp + 1).trim());
      } else {
        types.push(t);
        names.push("");
      }
    }
  }
  return { name, types, names };
}

function typeNameToType(solType) {
  const t = solType.replace(/\[.*\]$/, "");
  if (t.startsWith("uint")) return "uint";
  if (t.startsWith("int")) return "int";
  if (t === "address") return "address";
  if (t === "bool") return "bool";
  if (t === "bytes" || t.startsWith("bytes")) return "bytes";
  if (t === "string") return "string";
  return null;
}

/** The sample-number hint used by ERC-7730 ({value} etc.) — we only validate the keys. */
function pickFormat(f) {
  const fmt = f.format;
  if (fmt === undefined || fmt === null) return "uint";
  if (fmt === "calldata") return "calldata";
  if (!(fmt in FORMAT_TO_TYPE)) {
    throw new Error(`unsupported ERC-7730 formatter "${fmt}" (a compile error, not a partial render)`);
  }
  return fmt;
}

function paramsOf(f) {
  const out = {};
  const p = f.params ?? {};
  for (const [k, v] of Object.entries(p)) {
    if (typeof v === "object" && v !== null) out[k] = JSON.stringify(v);
    else out[k] = String(v);
  }
  return out;
}

/**
 * Compile an ERC-7730 v2 descriptor to DSL descriptors.
 * Returns `{ [signature]: { selector, dsl: Uint8Array } }`.
 */
export function compile(erc7730) {
  const formats = erc7730?.display?.formats;
  if (!formats || typeof formats !== "object") throw new Error("descriptor has no display.formats");
  const out = {};
  for (const sig of Object.keys(formats)) {
    const format = formats[sig];
    const parsed = parseSignature(sig);
    // all parameter types must be ones the DSL can describe (a compile gate)
    for (const t of parsed.types) {
      if (!typeNameToType(t)) throw new Error(`unsupported parameter type ${t} in ${sig}`);
    }
    const fields = [];
    for (const f of format.fields ?? []) {
      const fmt = pickFormat(f);
      let ty = fmt === "calldata" ? TYPES.descriptor : (TYPES[FORMAT_TO_TYPE[fmt]] ?? TYPES.bytes);
      const path = parsePath(f.path ?? "#");
      const params = paramsOf(f);
      let nested = null;
      if (fmt === "calldata") nested = { kind: "inline", descriptor: null }; // set below if provided
      fields.push({ path, ty, label: f.label ?? f.path ?? "", visible: 0, params, nested });
    }
    const descriptor = {
      root: { root: 0, segs: [] },
      // the calldata composite is [selector, arg0, arg1, …] (spec: calldata is
      // composite(0x01, [selector, args…])), so the schema puts "selector" first
      schemas: [["selector", ...parsed.names]],
      predicates: [
        { kind: "domain", tag: 1 },          // calldata
        { kind: "descriptorOf", scope: "this" },
      ],
      format: {
        intent: format.intent ?? "",
        intentInterpolated: format.interpolatedIntent ?? "",
        fields,
      },
    };
    const dsl = encodeDescriptor(descriptor);
    // selector = keccak256(signature).slice(0,4): caller computes; we leave types for it.
    out[sig] = { types: parsed.types, dsl };
  }
  return out;
}

// ---- CLI ----

if (import.meta.url === `file://${process.argv[1]}`) {
  const fs = await import("node:fs");
  const file = process.argv[2];
  if (!file) { console.error("usage: node erc7730-to-dsl.mjs <descriptor.json>"); process.exit(1); }
  const j = JSON.parse(fs.readFileSync(file, "utf8"));
  const compiled = compile(j);
  for (const [sig, v] of Object.entries(compiled)) {
    console.log(JSON.stringify({ signature: sig, dsl: Buffer.from(v.dsl).toString("base64") }));
  }
}
