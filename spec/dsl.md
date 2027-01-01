# SPEC: the clear-signing DSL

Status: v1 · 2026-12-30 · the language a contract uses to say what its data **means**

A descriptor is a value in the DSL. It is **not** interpreted on-chain; a contract
pins `descriptorHash()` and the device interprets the descriptor against the
preimage (see `eth/preimage/spec/preimage.md`). The binary form is
`spec/ir.md`; this file is the meaning.

## 1. Shape

```text
descriptor :=
  { version   : u16
  , root      : path
  , schemas   : [schema]        -- named children of composites (name → index)
  , predicates: [predicate]     -- must all hold or the descriptor is not rendered
  , format    : format }

format :=
  { intent            : text            -- "Send", "Approve", "Wrap"
  , intentInterpolated: text?           -- "Send {amount} to {to}"
  , fields            : [field] }

field :=
  { path       : path
  , type       : typeRef
  , label      : text
  , params     : { key → text }
  , visible    : always | optional | hidden
  , nested     : nested? }              -- when type == descriptor

nested :=
  | inline(descriptor)                  -- a descriptor value embedded in this one
  | contract(scope)                     -- the descriptor of the contract a scope names
  | byHash(path)                        -- the descriptor whose hash the data names
```

## 2. Paths

```text
path    := root segment*
root    := #     -- the structured data (calldata / typed data)
         | @     -- the container (the transaction's to / value / chainId / sender)
         | $     -- the descriptor file itself (metadata / constants)
segment := . name          -- a named field (resolved through the schema)
         | . [index]       -- a composite child index (negative = from the end)
         | . []            -- every element (lists)
         | . [start:end]   -- slice: a byte range of a leaf (or a range of a composite)
```

A **slice** `[start:end]` is a byte range of a leaf: start inclusive, end
exclusive, either bound may be omitted or negative-from-the-end. A slice out of
bounds is a typed error (`SliceOutOfBounds`), never a clamp. With the `sliceView`
param the display renders the range itself (`bytes 12–32`) so the reader sees the
byte position, not only the value.

## 3. Types

`typeRef` is a **closed** set:

| type | renders | params |
| --- | --- | --- |
| `uint` | the decimal integer | — |
| `int` | the signed decimal | — |
| `address` | EIP-55 (0x…) | — |
| `bool` | true/false | — |
| `bytes` | hex | `len` (show the byte length) |
| `string` | utf-8 text | — |
| `token` | a scaled amount + ticker | `decimals`, `ticker`, `tokenPath` |
| `date` | ISO-8601 | — |
| `enum` | the mapped label | `map` (value → label) |
| `amount` | a scaled number | `decimals`, `symbol` |
| `struct` | `{…}` (recurse) | — |
| `list` | `[…]` | — |
| `descriptor` | a nested descriptor's display (see §5) | `nested` |
| `len` | the byte length / element count | — |

## 4. Predicates — the "meaning" the device refuses to fake

The interpreter evaluates every predicate; **any failure means the descriptor is
not rendered** (the signer sees the raw digest and a refusal).

| predicate | meaning |
| --- | --- |
| `eq(a, b)` | the two paths resolve to identical bytes |
| `sentinel(p, value)` | the node equals a constant (e.g. `deadline == 0` = no limit) |
| `units(p, symbol, decimals)` | display scaling |
| `domain(tag)` | the root is this composite kind |
| `descriptorOf(scope)` | this descriptor is the one the *scope* contract pins (`H(dsl) == descriptorHash()`) |
| `digestOf(p, what, target)` | the digest at `p` is `target`'s `codeHash` (`what=0`) or `descriptorHash` (`what=1`) |

**`descriptorOf(scope)`** — `scope` is `this`, a contract address literal, or a
**path** in the data that resolves to an address (the data names the contract).
The descriptor must hash to the contract's pinned `descriptorHash()`. A path
scope that does not resolve to an address is `BadScope`, never a guess.

**`digestOf(p, what, target)`** — a digest in the data must be a contract's own
identity (its code hash or descriptor hash), so the signer can confirm the digest
the call references is really that contract's.

## 5. Nesting

A `descriptor`-typed field embeds another DSL:

1. **inline** — a nested descriptor value inside the field, interpreted against
   the node's subtree (or its separately supplied preimage when the node was only
   a hash);
2. **by contract** — `descriptorOf(scope)`: the descriptor is that contract's
   pinned `descriptorHash()`, verified `H(nested) == descriptorHash()`;
3. **dynamic via data** — `descriptorOf(#.target)` or `descriptorByHash(#.descriptorHash)`:
   the data names the contract (or the descriptor hash) whose descriptor applies.

The same interpreter runs recursively; a nesting cycle is `DescriptorCycle`.

## 6. Compatibility

- **ERC-7730 v2** compiles to this DSL (`compiler/erc7730-to-dsl.mjs`): the
  `context`/`metadata`/`display.formats` descriptor is converted to a DSL
  descriptor; unsupported formatters are a **compile error**, not a partial render.
- **EIP-712** typed data becomes the same preimage tree: a struct is a composite
  whose children are the fields in type order; the domain is under `@`.

## 7. Determinism & safety

- Every field's value is drawn from a path that exists in the preimage — no
  invention.
- A failed predicate → refuse, not render.
- A missing preimage → `NeedPreimage`; a bare hash where a preimage was required
  → `HashWithoutPreimage`; a cycle → `Cycle`.
- A hidden field is omitted only when the descriptor is pinned (hash) — otherwise
  a hidden field is a phishing vector (default: show).
