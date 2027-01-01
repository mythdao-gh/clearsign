// wasm bindings for the clear-signing DSL interpreter.
use clearsign_dsl::{interpret_full, Display, Env};
use wasm_bindgen::prelude::*;

struct PreviewEnv {
    this_addr: [u8; 20],
    this_hash: [u8; 32],
}

impl Env for PreviewEnv {
    fn descriptor_hash(&self, address: &[u8; 20]) -> Option<[u8; 32]> {
        if address == &self.this_addr { Some(self.this_hash) } else { None }
    }
    fn code_hash(&self, _: &[u8; 20]) -> Option<[u8; 32]> { None }
    fn descriptor_by_bytes(&self, _: &[u8; 32]) -> Option<Vec<u8>> { None }
}

fn parse_addr(hex: &str) -> Option<[u8; 20]> {
    let b = hex_to_bytes(hex).ok()?;
    if b.len() != 20 { return None; }
    let mut a = [0u8; 20];
    a.copy_from_slice(&b);
    Some(a)
}

/// Interpret a descriptor against a preimage sequence (hex). Returns the display
/// as a JSON string. `this_addr_hex` names the contract the descriptor belongs
/// to (for `descriptorOf(this)`); the preview treats the supplied descriptor as
/// the pinned one.
#[wasm_bindgen]
pub fn interpret_hex(preimage_hex: &str, descriptor_hex: &str, this_addr_hex: &str) -> String {
    let pre = match hex_to_bytes(preimage_hex) {
        Ok(b) => b,
        Err(e) => return format!("{{\"error\":\"{}\"}}", e),
    };
    let dsl = match hex_to_bytes(descriptor_hex) {
        Ok(b) => b,
        Err(e) => return format!("{{\"error\":\"{}\"}}", e),
    };
    let result = match parse_addr(this_addr_hex) {
        Some(addr) => {
            let env = PreviewEnv { this_addr: addr, this_hash: preimage::keccak256(&dsl) };
            interpret_full(&pre, &dsl, &env, None, Some(addr), None)
        }
        None => interpret_full(&pre, &dsl, &clearsign_dsl::NoEnv, None, None, None),
    };
    match result {
        Ok(d) => display_json(&d),
        Err(e) => format!("{{\"error\":\"{}\"}}", escape(&format!("{:?}", e))),
    }
}

fn display_json(d: &Display) -> String {
    let mut s = String::from("{\"intent\":\"");
    s.push_str(&escape(&d.intent));
    s.push_str("\",\"intentInterpolated\":\"");
    s.push_str(&escape(&d.intent_interpolated));
    s.push_str("\",\"fields\":[");
    for (i, f) in d.fields.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push_str("{\"label\":\"");
        s.push_str(&escape(&f.label));
        s.push_str("\",\"value\":\"");
        s.push_str(&escape(&f.value));
        s.push_str("\"}");
    }
    s.push_str("]}");
    s
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() % 2 != 0 { return Err("odd hex".into()); }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex".to_string())?;
        out.push(b);
    }
    Ok(out)
}
