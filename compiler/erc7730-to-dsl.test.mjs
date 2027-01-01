// tests for the ERC-7730 → DSL compiler
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compile, parsePath, parseSignature } from "./erc7730-to-dsl.mjs";

test("parsePath", () => {
  assert.deepEqual(parsePath("#.to"), { root: 0, segs: [{ kind: "name", name: "to" }] });
  assert.deepEqual(parsePath("to"), { root: 0, segs: [{ kind: "name", name: "to" }] });
  assert.deepEqual(parsePath("#.args.[0]"), { root: 0, segs: [{ kind: "name", name: "args" }, { kind: "index", index: 0 }] });
  assert.deepEqual(parsePath("#.data.[0:20]"), { root: 0, segs: [{ kind: "name", name: "data" }, { kind: "slice", flags: 0, start: 0, end: 20 }] });
  assert.deepEqual(parsePath("@.value"), { root: 2, segs: [{ kind: "name", name: "value" }] });
  assert.deepEqual(parsePath("$.metadata.owner"), { root: 1, segs: [{ kind: "name", name: "metadata" }, { kind: "name", name: "owner" }] });
});

test("parseSignature", () => {
  const s = parseSignature("transfer(address to,uint256 value)");
  assert.equal(s.name, "transfer");
  assert.deepEqual(s.types, ["address", "uint256"]);
  assert.deepEqual(s.names, ["to", "value"]);
});

test("compile transfer descriptor", () => {
  const d = JSON.parse(readFileSync(new URL("./fixtures/transfer.json", import.meta.url), "utf8"));
  const c = compile(d);
  const sig = "transfer(address to,uint256 value)";
  assert.ok(c[sig]);
  assert.ok(c[sig].dsl.length > 20);
  // unsupported formatter is a compile error
  const bad = structuredClone(d);
  bad.display.formats[sig].fields[0].format = "nonsenseFormatter";
  assert.throws(() => compile(bad), /unsupported ERC-7730 formatter/);
});
