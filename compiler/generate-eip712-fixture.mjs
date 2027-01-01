// Generates fixtures/eip712_{root,domain}.seq and fixtures/eip712.dsl
import { writeFileSync } from "node:fs";
import { eip712ToPreimage } from "./eip712-to-preimage.mjs";
import { encodeDescriptor } from "./erc7730-to-dsl.mjs";

const typed = {
  domain: { name: "TKN", version: "1", chainId: 1, verifyingContract: "0x0000000000000000000000000000000000000001" },
  types: {
    EIP712Domain: [
      { name: "name", type: "string" },
      { name: "version", type: "string" },
      { name: "chainId", type: "uint256" },
      { name: "verifyingContract", type: "address" },
    ],
    Transfer: [
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
    ],
  },
  primaryType: "Transfer",
  message: { to: "0x4444444444444444444444444444444444444444", value: "12345" },
};

const { root, domain } = eip712ToPreimage(typed);
writeFileSync(new URL("./fixtures/eip712_root.seq", import.meta.url), Buffer.from(root));
writeFileSync(new URL("./fixtures/eip712_domain.seq", import.meta.url), Buffer.from(domain));

// a descriptor for the struct (its calldata twin is fixtures/transfer.json)
const d = {
  root: { root: 0, segs: [] },
  schemas: [["to", "value"]],
  predicates: [],
  format: {
    intent: "Send",
    intentInterpolated: "",
    fields: [
      { path: { root: 0, segs: [{ kind: "name", name: "to" }] }, ty: 2, label: "To", visible: 0, params: {}, nested: null },
      { path: { root: 0, segs: [{ kind: "name", name: "value" }] }, ty: 0, label: "Value", visible: 0, params: {}, nested: null },
    ],
  },
};
writeFileSync(new URL("./fixtures/eip712.dsl", import.meta.url), Buffer.from(encodeDescriptor(d)));
console.log("wrote fixtures/eip712_*.seq and eip712.dsl", root.length, domain.length);
