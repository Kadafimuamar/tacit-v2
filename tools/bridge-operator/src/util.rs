//! Small helpers: hex, a panic guard around the core's functions, atomic file writes.

use std::path::Path;

pub fn hex(b: &[u8]) -> String {
    hex::encode(b)
}

pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// Hex with or without `0x`, surrounding white space ignored.
pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    hex::decode(t).map_err(|e| format!("not hex ({e}): {:.80}", s.trim()))
}

pub fn unhex_n<const N: usize>(s: &str, what: &str) -> Result<[u8; N], String> {
    let v = unhex(s).map_err(|e| format!("{what}: {e}"))?;
    let n = v.len();
    v.try_into().map_err(|_| format!("{what}: {n} bytes, expected {N}"))
}

pub fn rev32(h: &[u8; 32]) -> [u8; 32] {
    let mut r = *h;
    r.reverse();
    r
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    cxfer_core::bitcoin::sha256_once(b)
}

/// Runs a function of the core that reports a refusal by panicking (the guest logic and the assembler both do, by
/// design) and returns the panic's message as an error.
pub fn guarded<T>(what: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|e| {
        let msg = e.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| e.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into());
        format!("{what}: {msg}")
    })
}

/// Writes `bytes` to `path` through a temporary file beside it, so a file under its final name is always whole.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))
}

/// A JSON number or a decimal string, as a u64.
pub fn json_u64(v: &serde_json::Value, what: &str) -> Result<u64, String> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().ok_or_else(|| format!("{what}: not a whole number below 2^64")),
        serde_json::Value::String(s) => s.trim().parse::<u64>().map_err(|_| format!("{what}: {s:?} is not a decimal number below 2^64")),
        _ => Err(format!("{what}: missing, or not a number")),
    }
}

pub fn json_str<'a>(v: &'a serde_json::Value, what: &str) -> Result<&'a str, String> {
    v.as_str().ok_or_else(|| format!("{what}: missing, or not a string"))
}
