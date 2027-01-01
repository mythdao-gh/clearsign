# SPEC: the DSL binary form (the IR)

Status: v1 · 2026-12-30. All integers **little-endian**. `u32` length-prefixed
byte strings / utf-8 strings / byte arrays.

The compiler emits this; the interpreter (`rust/dsl`) reads it; Solidity never
does (the contract only pins a hash — see `eth/preimage/spec/preimage.md`).

## 1. Primitives

```text
u8, u16, u32, i64         fixed little-endian
bytes := u32 len ‖ bytes[len]
str   := u32 len ‖ utf8[len]
path  := u8 root ‖ u32 nseg ‖ seg[n]        root: 0 = #, 1 = $, 2 = @
seg   := u8 kind ‖ payload
         1 NAME    : str name
         2 INDEX   : i64 index
         3 SLICE   : u8 flags ‖ u32 start ‖ u32 end     flags bit0 = start-from-end,
                                                         bit1 = end-from-end
         4 ANY     : (no payload)                        -- every element
```

## 2. Descriptor

```text
descriptor :=
  u8   version = 1
  u8   root_tag                 -- 0 = #, 1 = $, 2 = @   (root path)
  u32  nseg ‖ seg[n]
  u32  n_schemas ‖ schema[n]
  u32  n_preds   ‖ pred[n]
  format

schema := u32 n_names ‖ str[n_names]      -- name → index for a composite's children
                                          -- (the descriptor's schemas, in order)
```

`schemas[0]` is the schema of the root composite's children (the calldata args, or
the 712 struct fields). A `NAME` segment is resolved by the current schema; a
composite entered by index has no schema (its paths use indices from there on).

## 3. Format / field

```text
format := str intent ‖ str intentInterpolated ‖ u32 n_fields ‖ field[n]

field :=
  path      path
  u8        type
  str       label
  u8        visible          -- 0 always, 1 optional, 2 hidden
  u32       n_params ‖ param[n]
  nested

param := str key ‖ str value

nested :=
  0x00   -- none
  0x01   -- inline:  descriptor (recursive)
  0x02   -- by contract: scope
  0x03   -- by hash: path

scope :=
  0   -- this
  1   -- 20-byte address literal
  2   -- path
```

Types (`u8`):

```text
0 uint   1 int   2 address  3 bool   4 bytes   5 string
6 token  7 date  8 enum    9 amount 10 struct  11 list
12 descriptor  13 len
```

## 4. Predicates

```text
pred := u8 kind ‖ payload
 1 EQ          : path a ‖ path b
 2 SENTINEL    : path p ‖ bytes value
 3 UNITS       : path p ‖ str symbol ‖ u8 decimals
 4 DOMAIN      : u8 tag
 5 DESCRIPTOR_OF : scope
 6 DIGEST_OF   : path p ‖ u8 what ‖ u8 kind ‖ payload
                 (what: 0 codeHash, 1 descriptorHash; kind: 0 address literal (20 bytes), 1 path)
 7 LEN         : path p
```

## 5. Interpreter result (the display tree)

```text
display := { intent: str, intentInterpolated: str?, fields: [displayField] }
displayField := { label: str, value: str, slice: (u32 start, u32 end)? }
```

`display` is what a signer shows. The interpreter refuses (`Err`) rather than
returns a partial display when a predicate fails, a path is missing, a slice is
out of bounds, or a nested descriptor cannot be verified.
