use clearsign_dsl::*;
use preimage::{keccak256, Node, TAG_CALLDATA, TAG_EIP712_STRUCT, TAG_FLOW};

// ---- helpers ----

fn leaf(b: &[u8]) -> Node {
    Node::leaf(b.to_vec())
}

fn word(n: u128) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let b = n.to_be_bytes();
    out[32 - 16..].copy_from_slice(&b);
    out
}

fn address_word(addr: [u8; 20]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[12..].copy_from_slice(&addr);
    out
}

fn serial(node: &Node) -> Vec<u8> {
    node.encode()
}

fn p_name(root: u8, name: &str) -> Path {
    Path { root, segs: vec![Segment::Name(name.to_string())] }
}

fn p_index(root: u8, i: i64) -> Path {
    Path { root, segs: vec![Segment::Index(i)] }
}

fn field(path: Path, ty: u8, label: &str) -> Field {
    Field {
        path,
        ty,
        label: label.to_string(),
        visible: VISIBLE_ALWAYS,
        params: vec![],
        nested: Nested::None,
    }
}

fn desc(fields: Vec<Field>, predicates: Vec<Predicate>, schemas: Vec<Vec<String>>) -> Descriptor {
    Descriptor {
        root: Path { root: 0, segs: vec![] },
        schemas,
        predicates,
        format: Format {
            intent: "Send".to_string(),
            intent_interpolated: String::new(),
            fields,
        },
    }
}

/// A `transfer(address to, uint256 amount)` shaped calldata preimage.
fn transfer_preimage(to: [u8; 20], amount: u128) -> Node {
    Node::composite(
        TAG_CALLDATA,
        vec![
            leaf(&keccak256(b"transfer(address,uint256)")),
            leaf(&address_word(to)),
            leaf(&word(amount)),
        ],
    )
}

struct TestEnv {
    desc_hashes: Vec<([u8; 20], [u8; 32])>,
    code_hashes: Vec<([u8; 20], [u8; 32])>,
    descriptors: Vec<([u8; 32], Vec<u8>)>,
}

impl TestEnv {
    fn new() -> TestEnv {
        TestEnv { desc_hashes: vec![], code_hashes: vec![], descriptors: vec![] }
    }
    fn with_descriptor(mut self, addr: [u8; 20], dsl: &[u8]) -> TestEnv {
        self.desc_hashes.push((addr, keccak256(dsl)));
        self.descriptors.push((keccak256(dsl), dsl.to_vec()));
        self
    }
    fn with_code_hash(mut self, addr: [u8; 20], h: [u8; 32]) -> TestEnv {
        self.code_hashes.push((addr, h));
        self
    }
}

impl Env for TestEnv {
    fn descriptor_hash(&self, address: &[u8; 20]) -> Option<[u8; 32]> {
        self.desc_hashes.iter().find(|(a, _)| a == address).map(|(_, h)| *h)
    }
    fn code_hash(&self, address: &[u8; 20]) -> Option<[u8; 32]> {
        self.code_hashes.iter().find(|(a, _)| a == address).map(|(_, h)| *h)
    }
    fn descriptor_by_bytes(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        self.descriptors.iter().find(|(h, _)| h == hash).map(|(_, b)| b.clone())
    }
}

// ---- tests ----

#[test]
fn golden_display_transfer() {
    let to: [u8; 20] = [0x11; 20];
    let pre = transfer_preimage(to, 12345);
    let seq = serial(&pre);
    let d = desc(
        vec![
            field(p_name(0, "to"), TYPE_ADDRESS, "To"),
            field(p_name(0, "amount"), TYPE_UINT, "Amount"),
        ],
        vec![Predicate::Domain(TAG_CALLDATA)],
        vec![vec!["selector".to_string(), "to".to_string(), "amount".to_string()]],
    );
    let dsl = encode_descriptor(&d);
    let disp = interpret(&seq, &dsl, &NoEnv, None).unwrap();
    assert_eq!(disp.intent, "Send");
    assert_eq!(disp.fields.len(), 2);
    assert_eq!(disp.fields[0].label, "To");
    // address is the hex of the 32-byte word (low 20 bytes)
    assert!(disp.fields[0].value.ends_with(&"11".repeat(20)));
    assert_eq!(disp.fields[1].label, "Amount");
    assert_eq!(disp.fields[1].value, "12345");
}

#[test]
fn wrong_preimage_digest_refused() {
    let pre = transfer_preimage([1u8; 20], 5);
    let seq = serial(&pre);
    let d = desc(vec![field(p_index(0, 1), TYPE_UINT, "x")], vec![], vec![]);
    let dsl = encode_descriptor(&d);
    let wrong = [9u8; 32];
    let err = interpret(&seq, &dsl, &NoEnv, Some(wrong)).unwrap_err();
    match err {
        Error::DigestMismatch { expected, .. } => assert_eq!(expected, wrong),
        other => panic!("unexpected err: {:?}", other),
    }
    // the right digest succeeds
    let right = keccak256(&seq);
    assert!(interpret(&seq, &dsl, &NoEnv, Some(right)).is_ok());
}

#[test]
fn predicate_failure_refuses() {
    let pre = transfer_preimage([2u8; 20], 7);
    let seq = serial(&pre);
    let d = desc(
        vec![field(p_name(0, "amount"), TYPE_UINT, "Amount")],
        // the amount must equal 99 (it is 7)
        vec![Predicate::Sentinel(p_name(0, "amount"), word(99))],
        vec![vec!["selector".into(), "to".into(), "amount".into()]],
    );
    let dsl = encode_descriptor(&d);
    let err = interpret(&seq, &dsl, &NoEnv, None).unwrap_err();
    assert!(matches!(err, Error::PredicateFailed(_)));
}

#[test]
fn sequence_resolves_a_required_preimage_by_hash() {
    // root: composite with a child leaf holding the hash of a side preimage
    let side = Node::composite(TAG_FLOW, vec![leaf(b"step1"), leaf(b"step2")]);
    let side_hash = side.hash();
    let root = Node::composite(
        TAG_CALLDATA,
        vec![leaf(&side_hash), leaf(&word(42))],
    );
    let mut seq = serial(&root);
    seq.extend_from_slice(&side.encode()); // the side preimage follows in the sequence

    // descriptor: child 0 is a nested descriptor (inline) over the side node
    let inner = Descriptor {
        root: Path { root: 0, segs: vec![] },
        schemas: vec![],
        predicates: vec![],
        format: Format {
            intent: "Inner".to_string(),
            intent_interpolated: String::new(),
            fields: vec![field(p_index(0, 0), TYPE_STRING, "Step")],
        },
    };
    let mut f_nested = field(p_index(0, 0), TYPE_DESCRIPTOR, "Nested");
    f_nested.nested = Nested::Inline(Box::new(inner));
    let outer = desc(vec![f_nested], vec![], vec![]);
    let dsl = encode_descriptor(&outer);

    let disp = interpret(&seq, &dsl, &NoEnv, None).unwrap();
    assert_eq!(disp.fields.len(), 1);
    assert!(disp.fields[0].value.contains("Inner"));

    // without the side preimage: the bare hash cannot be resolved
    let only_root = serial(&root);
    let err = interpret(&only_root, &dsl, &NoEnv, None).unwrap_err();
    assert!(matches!(err, Error::HashWithoutPreimage(_)), "got {:?}", err);
}

#[test]
fn nest_to_contract_verifies_descriptor_hash() {
    let to: [u8; 20] = [0x22; 20];
    let inner_node = Node::composite(
        TAG_CALLDATA,
        vec![leaf(&word(3)), leaf(&word(4))],
    );
    let pre = Node::composite(
        TAG_CALLDATA,
        vec![leaf(&keccak256(b"selector")), inner_node],
    );
    let seq = serial(&pre);

    // the nested descriptor and the contract that pins it
    let inner = Descriptor {
        root: Path { root: 0, segs: vec![] },
        schemas: vec![],
        predicates: vec![],
        format: Format {
            intent: "Inner".to_string(),
            intent_interpolated: String::new(),
            fields: vec![field(p_index(0, 0), TYPE_UINT, "N")],
        },
    };
    let inner_dsl = encode_descriptor(&inner);
    let env = TestEnv::new().with_descriptor(to, &inner_dsl);

    let mut f_nested = field(p_index(0, 1), TYPE_DESCRIPTOR, "Nested");
    f_nested.nested = Nested::Contract(Scope::Address(to));
    let outer = desc(vec![f_nested], vec![], vec![]);
    let outer_dsl = encode_descriptor(&outer);

    let disp = interpret(&seq, &outer_dsl, &env, None).unwrap();
    assert!(disp.fields[0].value.contains("Inner"), "got {}", disp.fields[0].value);
    assert!(disp.fields[0].value.contains("N=3"), "got {}", disp.fields[0].value);

    // an env that does not know the contract's descriptor refuses
    let err = interpret(&seq, &outer_dsl, &NoEnv, None).unwrap_err();
    assert!(matches!(err, Error::BadScope), "got {:?}", err);
}

#[test]
fn descriptor_of_self_predicate() {
    let pre = transfer_preimage([3u8; 20], 1);
    let seq = serial(&pre);
    let me: [u8; 20] = [0xAB; 20];
    // build a descriptor that passes descriptorOf(this) when the env says so
    let mut d = desc(vec![field(p_name(0, "amount"), TYPE_UINT, "Amount")], vec![], vec![vec!["selector".into(), "to".into(), "amount".into()]]);
    d.predicates.push(Predicate::DescriptorOf(Scope::Address(me)));
    let dsl = encode_descriptor(&d);
    // the env pins the descriptor hash of `me` to this descriptor
    let env = TestEnv::new().with_descriptor(me, &dsl);
    let disp = interpret(&seq, &dsl, &env, None).unwrap();
    assert_eq!(disp.fields[0].value, "1");
    // with a different (stale) descriptor hash the predicate fails
    let mut d2 = d.clone();
    d2.predicates.push(Predicate::DescriptorOf(Scope::Address([0xCD; 20])));
    let dsl2 = encode_descriptor(&d2);
    let env2 = TestEnv::new()
        .with_descriptor(me, &dsl)
        .with_descriptor([0xCD; 20], &dsl); // pins a *different* descriptor
    let err = interpret(&seq, &dsl2, &env2, None).unwrap_err();
    assert!(matches!(err, Error::DescriptorMismatch { .. }), "got {:?}", err);
}

#[test]
fn slice_and_slice_view() {
    // leaf of 8 bytes; a slice [2:5] reads "cde"
    let pre = Node::composite(TAG_EIP712_STRUCT, vec![leaf(b"abcdefgh")]);
    let seq = serial(&pre);
    let mut f = field(
        Path { root: 0, segs: vec![Segment::Index(0), Segment::Slice { flags: 0, start: 2, end: 5 }] },
        TYPE_STRING,
        "Part",
    );
    f.params.push(("sliceView".into(), "2:5".into()));
    let d = desc(vec![f], vec![], vec![]);
    let dsl = encode_descriptor(&d);
    let disp = interpret(&seq, &dsl, &NoEnv, None).unwrap();
    assert_eq!(disp.fields[0].value, "cde");
    assert_eq!(disp.fields[0].slice, Some((2, 5)));
}

#[test]
fn digest_of_checks_code_hash() {
    let addr: [u8; 20] = [0x44; 20];
    let code_hash = keccak256(b"code");
    let pre = Node::composite(
        TAG_CALLDATA,
        vec![leaf(&code_hash), leaf(&word(1))],
    );
    let seq = serial(&pre);
    let env = TestEnv::new().with_code_hash(addr, code_hash);
    let mut d = desc(vec![field(p_index(0, 1), TYPE_UINT, "N")], vec![], vec![]);
    d.predicates.push(Predicate::DigestOf(
        Path { root: 0, segs: vec![Segment::Index(0)] },
        WHAT_CODEHASH,
        DigestTarget::Address(addr),
    ));
    let dsl = encode_descriptor(&d);
    assert!(interpret(&seq, &dsl, &env, None).is_ok());
    // with a different code hash it refuses
    let env2 = TestEnv::new().with_code_hash(addr, [0u8; 32]);
    let err = interpret(&seq, &dsl, &env2, None).unwrap_err();
    assert!(matches!(err, Error::DigestMismatch { .. }), "got {:?}", err);
}

// ---- cross-language: the JS-compiled ERC-7730 descriptor interpreted by Rust ----

#[test]
fn golden_erc7730_compiled_descriptor() {
    // compiled by compiler/erc7730-to-dsl.mjs from fixtures/transfer.json
    let dsl = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../compiler/fixtures/transfer.dsl"))
        .expect("fixtures/transfer.dsl");
    let to: [u8; 20] = [0x44; 20];
    let pre = transfer_preimage(to, 12345);
    let seq = serial(&pre);
    // the compiled descriptor asserts descriptorOf(this); pin its hash for `me`
    let me: [u8; 20] = [0xAB; 20];
    let env = TestEnv::new().with_descriptor(me, &dsl);
    let disp = interpret_with_this(&seq, &dsl, &env, None, Some(me)).unwrap();
    assert_eq!(disp.intent, "Send");
    assert_eq!(disp.intent_interpolated, "Send {value} to {to}");
    assert_eq!(disp.fields.len(), 2);
    assert_eq!(disp.fields[0].label, "Amount");
    // tokenAmount with decimals 18, ticker TKN
    assert!(disp.fields[0].value.ends_with(" TKN"), "got {}", disp.fields[0].value);
    assert_eq!(disp.fields[1].label, "To");
    assert!(disp.fields[1].value.ends_with(&"44".repeat(20)), "got {}", disp.fields[1].value);
}

// ---- C-5: EIP-712 typed data → preimage tree (compiler/eip712-to-preimage.mjs) ----

#[test]
fn golden_eip712_struct() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../compiler/fixtures/");
    let root = std::fs::read(format!("{dir}eip712_root.seq")).unwrap();
    let domain = std::fs::read(format!("{dir}eip712_domain.seq")).unwrap();
    let dsl = std::fs::read(format!("{dir}eip712.dsl")).unwrap();

    let disp = interpret_with_container(&root, &dsl, &NoEnv, None, Some(&domain)).unwrap();
    assert_eq!(disp.intent, "Send");
    assert_eq!(disp.fields.len(), 2);
    assert_eq!(disp.fields[0].label, "To");
    assert!(disp.fields[0].value.ends_with(&"44".repeat(20)), "got {}", disp.fields[0].value);
    assert_eq!(disp.fields[1].label, "Value");
    assert_eq!(disp.fields[1].value, "12345");

    // a tampered message (one byte changed) does not match the asserted digest
    let mut tampered = root.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let want = preimage::keccak256(&root);
    let err = interpret_with_container(&tampered, &dsl, &NoEnv, Some(want), Some(&domain)).unwrap_err();
    assert!(matches!(err, Error::DigestMismatch { .. }), "got {:?}", err);
}

#[test]
fn golden_eip712_domain_fields_show() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../compiler/fixtures/");
    let root = std::fs::read(format!("{dir}eip712_root.seq")).unwrap();
    let domain = std::fs::read(format!("{dir}eip712_domain.seq")).unwrap();

    // a descriptor that reads the `@` container (the domain): field 0 = name (string),
    // field 2 = chainId (uint)
    let d = Descriptor {
        root: Path { root: 0, segs: vec![] },
        schemas: vec![vec!["to".into(), "value".into()], vec!["name".into(), "version".into(), "chainId".into(), "verifyingContract".into()]],
        predicates: vec![],
        format: Format {
            intent: "712".into(),
            intent_interpolated: String::new(),
            fields: vec![
                field(
                    Path { root: 2, segs: vec![Segment::Index(0)] },
                    TYPE_STRING,
                    "Domain name",
                ),
                field(
                    Path { root: 2, segs: vec![Segment::Index(2)] },
                    TYPE_UINT,
                    "Chain",
                ),
            ],
        },
    };
    let dsl = encode_descriptor(&d);
    let disp = interpret_with_container(&root, &dsl, &NoEnv, None, Some(&domain)).unwrap();
    assert_eq!(disp.fields.len(), 2);
    assert_eq!(disp.fields[0].label, "Domain name");
    assert!(disp.fields[0].value.contains("TKN"), "got {}", disp.fields[0].value);
    assert_eq!(disp.fields[1].value, "1");
}
