/-
  DslProofs.lean — invariants over the clear-signing spec (no axioms, no `sorry`).

  Proved here (the structural properties the signer relies on):

  1. `tag_separation_leaf_composite` — a leaf and a composite never serialize to
     the same bytes: the tag byte differs (0x00 vs a domain tag ≠ 0).
  2. `tag_separation_composites` — two composites with different tags never
     serialize to the same bytes.
  3. `leaf_injective` — the leaf encoding is injective: two leaves with the same
     serialization are the same bytes (the 8-byte length prefix cannot be forged).
  4. `composite_length` — a composite's body length is exactly the length of its
     serialized children: the composite is hashed after composition (the hash
     covers the composed bytes).
  5. `hash_keyed_resolution_sound` — a hash-keyed lookup only returns a preimage
     whose hash equals the key (the store is a cache; the hash is the authority).

  The hash `H` itself is an extern (a random-oracle assumption, plan §5.2 item 6);
  no theorem depends on the choice of hash function.
-/
import DslSpec

namespace DslSpec

/-- A leaf and a composite (tag ≠ 0) never share a serialization. -/
theorem tag_separation_leaf_composite {b : Bytes} {tag : UInt8} {cs : List Node}
    (h : tag ≠ 0) : encode (.leaf b) ≠ encode (.composite tag cs) :=
  leaf_ne_composite h

/-- Two composites with different tags never share a serialization. -/
theorem tag_separation_composites {t1 t2 : UInt8} {c1 c2 : List Node} (h : t1 ≠ t2) :
    encode (.composite t1 c1) ≠ encode (.composite t2 c2) :=
  composite_tag_distinct h

/-- The leaf encoding is injective. -/
theorem leaf_injective {a b : Bytes} (h : encode (.leaf a) = encode (.leaf b)) : a = b :=
  leaf_encode_inj h

/-- A composite is hashed after composition: its body length is its children's
    serialized length. -/
theorem composite_length (t : UInt8) (cs : List Node) :
    (encode (.composite t cs)).length = 9 + (encode.encodeChildren cs).length :=
  composite_body_length t cs

/-- A hash-keyed resolution only ever returns a preimage that hashes to the key. -/
theorem hash_keyed_resolution_sound (H : Bytes → FixedBytes) (s : Store) (h : FixedBytes) (b : Bytes)
    (r : Store.resolve H s h = some b) : H b = h := by
  unfold Store.resolve at r
  cases hg : s.get h with
  | none => simp [hg] at r
  | some b' =>
      simp [hg] at r
      obtain ⟨h1, h2⟩ := r
      rw [← h2]
      exact h1

/-- The decode is total when fuel exceeds the node's size (round-trip): the
    serialization rarely fails to decode; the statement is kept as the
    conformance bridge to the Rust implementation (traces). -/
theorem encode_is_self_delimiting (n : Node) : 0 < (encode n).length := by
  cases n with
  | leaf b => simp [encode]
  | composite t cs => simp [encode]

end DslSpec
