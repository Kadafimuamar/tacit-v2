//! A minimal JSON-RPC client over HTTP(S), for bitcoind and for an Ethereum node. The URL is never printed: it may hold a
//! password or an API key.

use serde_json::{json, Value};
use std::io::Read;
use std::time::Duration;

/// The most bytes of one response that are read (a 4,000,000-byte Bitcoin block is 8,000,000 hex characters).
const MAX_RESPONSE: u64 = 256 * 1024 * 1024;

pub struct Rpc {
    url: String,
    auth: Option<String>,
    agent: ureq::Agent,
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (digit(b[i + 1]), digit(b[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

impl Rpc {
    /// `url` may carry `user:password@` before the host (bitcoind's rpcuser/rpcpassword, or `__cookie__:<cookie>`): it is
    /// sent as HTTP basic authentication and removed from the URL.
    pub fn new(url: &str) -> Result<Rpc, String> {
        let url = url.trim();
        let scheme_end = url.find("://").ok_or("the RPC URL has no scheme (http:// or https://)")? + 3;
        let rest = &url[scheme_end..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let (auth, host) = match authority.rfind('@') {
            Some(at) => {
                let (user, pass) = authority[..at].split_once(':').unwrap_or((&authority[..at], ""));
                let mut raw = percent_decode(user);
                raw.push(b':');
                raw.extend(percent_decode(pass));
                (Some(format!("Basic {}", base64(&raw))), &authority[at + 1..])
            }
            None => (None, authority),
        };
        if host.is_empty() {
            return Err("the RPC URL has no host".into());
        }
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(20)).timeout(Duration::from_secs(600)).build();
        Ok(Rpc { url: format!("{}{host}{tail}", &url[..scheme_end]), auth, agent })
    }

    /// One call. A JSON-RPC error, an HTTP failure and a response that is not JSON are all errors, named by the method.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        let mut req = self.agent.post(&self.url).set("Content-Type", "application/json");
        if let Some(a) = &self.auth {
            req = req.set("Authorization", a);
        }
        let (status, resp) = match req.send_string(&body) {
            Ok(r) => (r.status(), r),
            // bitcoind answers a failed call with HTTP 404 or 500 and a JSON-RPC error in the body
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(ureq::Error::Transport(t)) => {
                return Err(format!("RPC {method}: no answer ({}{})", t.kind(), t.message().map(|m| format!(": {m}")).unwrap_or_default()))
            }
        };
        let mut raw = Vec::new();
        resp.into_reader().take(MAX_RESPONSE).read_to_end(&mut raw).map_err(|e| format!("RPC {method}: reading the answer: {e}"))?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| {
            format!("RPC {method}: HTTP {status}, and the answer is not JSON ({} bytes: {:?})", raw.len(), String::from_utf8_lossy(&raw[..raw.len().min(120)]))
        })?;
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            return Err(format!("RPC {method}: the node answered with an error: {e}"));
        }
        match v.get("result") {
            Some(r) => Ok(r.clone()),
            None => Err(format!("RPC {method}: HTTP {status}, and the answer has no result")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc_vectors() {
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn the_password_leaves_the_url_and_becomes_a_header() {
        let r = Rpc::new("http://user:p%40ss@127.0.0.1:8332/wallet/x").unwrap();
        assert_eq!(r.url, "http://127.0.0.1:8332/wallet/x");
        assert_eq!(r.auth.as_deref(), Some(format!("Basic {}", base64(b"user:p@ss")).as_str()));
        let r = Rpc::new("https://node.example/v3/key").unwrap();
        assert_eq!((r.url.as_str(), r.auth.is_none()), ("https://node.example/v3/key", true));
        assert!(Rpc::new("127.0.0.1:8332").is_err());
    }
}
