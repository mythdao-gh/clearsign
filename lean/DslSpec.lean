/-
  DslSpec.lean — the Lean 4 model of the clear-signing preimage encoding and
  the DSL's core (spec/preimage.md, spec/ir.md).

  The model is dependency-free (Lean core only), following the magma2 pattern:
  the spec is hand-written, and conformance traces (rust ↔ Lean) are replayed
  separately.

  Encodings modelled:

    leaf      := 0x00 ‖ u64le(len) ‖ bytes(len)
    composite := tag  ‖ u64le(len) ‖ body(len)        (tag ≠ 0x00)

  Hash: `hash(node) = H (encode node)` — a composite is hashed after composition.
  `H` is an `Env` extern (a random-oracle assumption; see plan §5.2 item 6) so the
  structural proofs here do not depend on the choice of hash function.
-/
namespace DslSpec

abbrev Bytes := List UInt8

/-- A preimage node: a contiguous run of bytes (leaf) or a domain-tagged
    composite of nested nodes. -/
inductive Node where
  | leaf (b : Bytes)
  | composite (tag : UInt8) (children : List Node)
  deriving BEq, Repr

/-- A cheap structural measure of a node (used for decode fuel and induction). -/
def Node.size : Node → Nat
  | .leaf b => b.length + 1
  | .composite _ cs => 1 + (cs.map Node.size).sum

/-- `n` encoded little-endian in 8 bytes. -/
def u64le (n : Nat) : Bytes :=
  (List.range 8).map (fun i => UInt8.ofNat ((n / 256 ^ i) % 256))

@[simp] theorem u64le_length (n : Nat) : (u64le n).length = 8 := by simp [u64le]

/-- The value of a little-endian 8-byte prefix (0-padded). -/
def u64leVal (bs : Bytes) : Nat :=
  (List.range 8).foldl (fun acc i => acc + (bs.getD i 0).toNat * 256 ^ i) 0

/-- Serialize a node (spec §2.1). -/
def encode : Node → Bytes
  | .leaf b => (0 :: u64le b.length) ++ b
  | .composite tag cs => (tag :: u64le (encodeChildren cs).length) ++ encodeChildren cs
where
  encodeChildren (cs : List Node) : Bytes := cs.flatMap encode

/-- The first byte of a node's serialization. -/
def tagOf (bs : Bytes) : Option UInt8 := bs.head?

/-- The hash of a node: `H (encode node)`; `H` is an external (the oracle). -/
def hashOf (H : Bytes → FixedBytes) (n : Node) : FixedBytes := H (encode n)

/-- A 32-byte digest (the hash is modelled abstractly; only equality matters). -/
abbrev FixedBytes := Bytes

/-- A hash-keyed preimage store: an association list `hash → serialized node`. -/
abbrev Store := List (FixedBytes × Bytes)

/-- Look a preimage up by hash (first match). -/
def Store.get (s : Store) (h : FixedBytes) : Option Bytes :=
  (s.find? (fun p => decide (p.1 = h))).map (fun p => p.2)

/-- The hash-keyed resolution rules (spec §4):
      - a missing preimage is `none` (NeedPreimage);
      - a preimage supplied for a hash must hash to it (BadPreimage). -/
def Store.resolve (H : Bytes → FixedBytes) (s : Store) (h : FixedBytes) : Option Bytes :=
  match s.get h with
  | none => none
  | some b => if decide (H b = h) then some b else none

/-- `decode` a node from a byte string, returning the node and the remaining
    input. Fuel is the structural size bound (decode is total for fuel ≥ size). -/
def decode (fuel : Nat) : Bytes → Option (Node × Bytes)
  | [] => none
  | tag :: rest =>
      match rest.splitAt 8 with
      | (lenBytes, afterLen) =>
          if lenBytes.length < 8 then none
          else
            let len := u64leVal lenBytes
            match afterLen.splitAt len with
            | (body, rest2) =>
                if body.length < len then none
                else if tag = 0 then some (.leaf body, rest2)
                else
                  match decodeChildren fuel body with
                  | none => none
                  | some (children, leftover) =>
                      if leftover.isEmpty then some (.composite tag children, rest2)
                      else none
where
  decodeChildren (fuel : Nat) : Bytes → Option (List Node × Bytes)
  | [] => some ([], [])
  | bs =>
      match fuel with
      | 0 => none
      | f + 1 =>
          match decode f bs with
          | none => none
          | some (n, rest) =>
              match decodeChildren f rest with
              | none => none
              | some (cs, leftover) => some (n :: cs, leftover)

/-- `encode` is injective on leaves: a length prefix cannot be forged. -/
theorem leaf_encode_inj {a b : Bytes} (h : encode (.leaf a) = encode (.leaf b)) : a = b := by
  simp only [encode] at h
  injection h with _ ht
  -- both prefixes are exactly 8 bytes, so the tails are equal
  have ha : (u64le a.length ++ a).drop 8 = a := by simp
  have hb : (u64le b.length ++ b).drop 8 = b := by simp
  calc a = (u64le a.length ++ a).drop 8 := ha.symm
    _ = (u64le b.length ++ b).drop 8 := congrArg (fun l => l.drop 8) ht
    _ = b := hb

/-- A leaf and a composite never serialize to the same bytes: the first byte
    differs (0x00 vs the domain tag ≠ 0). -/
theorem leaf_ne_composite {b : Bytes} {tag : UInt8} {cs : List Node}
    (h : tag ≠ 0) : encode (.leaf b) ≠ encode (.composite tag cs) := by
  intro heq
  have h1 : (encode (.leaf b)).head? = some 0 := by simp [encode]
  have h2 : (encode (.composite tag cs)).head? = some tag := by simp [encode]
  rw [heq] at h1
  have h3 : some tag = some 0 := by rw [← h2, ← h1]
  have : tag = 0 := Option.some.inj h3
  exact h this

/-- Two composites with different tags never hash to the same serialization. -/
theorem composite_tag_distinct {t1 t2 : UInt8} {c1 c2 : List Node} (h : t1 ≠ t2) :
    encode (.composite t1 c1) ≠ encode (.composite t2 c2) := by
  intro heq
  have h1 : (encode (.composite t1 c1)).head? = some t1 := by simp [encode]
  have h2 : (encode (.composite t2 c2)).head? = some t2 := by simp [encode]
  rw [heq] at h1
  have h3 : some t2 = some t1 := by rw [← h2, ← h1]
  exact h (Option.some.inj h3).symm

/-- A composite's body length is exactly the length of its serialized children
    (the composite is hashed after composition: the hash covers those bytes). -/
theorem composite_body_length (t : UInt8) (cs : List Node) :
    (encode (.composite t cs)).length = 9 + (encode.encodeChildren cs).length := by
  simp [encode]
  omega

end DslSpec
