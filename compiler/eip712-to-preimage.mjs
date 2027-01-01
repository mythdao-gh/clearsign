// eip712-to-preimage.mjs — convert EIP-712 typed data to the preimage tree.
//
//   { domain, types, primaryType, message }  →  { seq, rootHash, domainHash }
//
// A struct is a composite (tag 0x02 = EIP712_STRUCT) whose children are the field
// encodings in `types[primaryType]` order. The domain is a container composite
// (tag 0x05 = DOMAIN) — the `@` root of the DSL. Scalars are ABI 32-byte words;
// `bytes`/`string` are contiguous leaves; arrays and nested structs are composites.

const TAG_LEAF = 0x00;
const TAG_EIP712_STRUCT = 0x02;
const TAG_DOMAIN = 0x05;

class W {
  constructor() { this.b = []; }
  u8(v) { this.b.push(v & 0xff); }
  u32(v) { for (let i = 0; i < 4; i++) this.b.push((v >>> (8 * i)) & 0xff); }
  bytes(arr) { this.u32(arr.length); for (const x of arr) this.b.push(x); }
  str(s) { this.bytes(Buffer.from(s, "utf8")); }
  hex(str) {
    const s = String(str).replace(/^0x/, "");
    const out = [];
    for (let i = 0; i < s.length; i += 2) out.push(parseInt(s.slice(i, i + 2), 16));
    return out;
  }
  big(s) {
    const v = BigInt(s);
    const out = new Array(32).fill(0);
    let x = v;
    for (let i = 31; i >= 0 && x > 0n; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }
}

// ---- node encoding (spec/preimage.md) ----

function u64le(n) {
  const out = [];
  let x = BigInt(n);
  for (let i = 0; i < 8; i++) { out.push(Number(x & 0xffn)); x >>= 8n; }
  return out;
}

function encodeLeaf(bytes) {
  const w = new W();
  w.u8(TAG_LEAF);
  for (const b of u64le(bytes.length)) w.u8(b);
  for (const b of bytes) w.u8(b);
  return w.b;
}

function encodeComposite(tag, children) {
  const body = [];
  for (const c of children) body.push(...c);
  const w = new W();
  w.u8(tag);
  for (const b of u64le(body.length)) w.u8(b);
  for (const b of body) w.u8(b);
  return w.b;
}

// ---- value encoding ----

function isStructType(type, types) {
  return Object.prototype.hasOwnProperty.call(types, type.replace(/\[\]$/, ""));
}

function baseType(type) {
  return type.replace(/\[.*\]$/, "");
}

function encodeValue(type, value, types) {
  if (type.endsWith("[]")) {
    const inner = type.slice(0, -2);
    const arr = Array.isArray(value) ? value : [];
    const children = arr.map((v) => encodeValue(inner, v, types));
    return encodeComposite(TAG_EIP712_STRUCT, children);
  }
  if (isStructType(type, types)) {
    const fields = types[type];
    const children = fields.map((f) => encodeValue(f.type, value?.[f.name] ?? (f.type.startsWith("uint") || f.type.startsWith("int") ? "0" : "0x"), types));
    return encodeComposite(TAG_EIP712_STRUCT, children);
  }
  switch (type) {
    case "address": {
      const w = new W();
      const b = w.hex(value);
      const word = new Array(32).fill(0);
      word.splice(32 - 20, 20, ...b);
      return encodeLeaf(word);
    }
    case "bool": {
      const w = new W();
      return encodeLeaf(w.big(value ? "1" : "0"));
    }
    case "bytes":
      return encodeLeaf(new W().hex(value));
    case "string":
      return encodeLeaf([...Buffer.from(String(value), "utf8")]);
    default:
      if (baseType(type).startsWith("uint") || baseType(type).startsWith("int")) {
        if (typeof value === "number" || typeof value === "bigint") return encodeLeaf(new W().big(String(value)));
        if (typeof value === "string" && value.startsWith("0x")) return encodeLeaf(new W().hex(value));
        return encodeLeaf(new W().big(String(value ?? "0")));
      }
      if (baseType(type).startsWith("bytes")) {
        return encodeLeaf(new W().hex(value));
      }
      // fallback: raw bytes leaf
      return encodeLeaf([...Buffer.from(String(value ?? ""), "utf8")]);
  }
}

/**
 * Build the preimage sequence for an EIP-712 message: `root` (the primary type)
 * followed by `domain` (the `@` container).
 */
export function eip712ToPreimage(typedData) {
  const { domain, types, primaryType, message } = typedData;
  const root = encodeValue(primaryType, message, types);
  const domainFields = types.EIP712Domain ?? [];
  const domainNode = encodeComposite(
    TAG_DOMAIN,
    domainFields.map((f) => encodeValue(f.type, domain?.[f.name] ?? "0", types)),
  );
  const seq = [...root, ...domainNode];
  return { root, domain: domainNode, seq };
}
