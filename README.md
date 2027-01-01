# clearsign — the clear-signing DSL and interpreter

`mythdao-gh/clearsign`. The DSL that says what a preimage **means**, and the
on-device interpreter that renders it. The encoding is `eth/preimage`
(`mythdao-gh/preimage`); the plan is `eth/PLAN-clear-signing.md`.

- `spec/dsl.md` — the DSL meaning (paths, slices, types, predicates, nesting).
- `spec/ir.md` — the binary form (the IR) the compiler emits and Rust reads.
- `rust/dsl` — the `no_std` interpreter (`clearsign-dsl`): decode descriptor →
  verify digest → walk the preimage (slices, hash-keyed preimage resolution,
  nested descriptors) → display tree.
- `compiler/erc7730-to-dsl.mjs` — compile an ERC-7730 v2 descriptor to the IR.

## Tests

```sh
cargo test --manifest-path rust/dsl/Cargo.toml
node --test compiler/erc7730-to-dsl.test.mjs
```

The cross-language golden test compiles `compiler/fixtures/transfer.json` to
`fixtures/transfer.dsl`, and the Rust test interprets it against a transfer
preimage: intent "Send", fields Amount (tokenAmount, TKN) and To (address).
