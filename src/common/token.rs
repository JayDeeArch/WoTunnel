use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Generate a client ID containing strictly `[0-9A-Za-z]` (no underscores),
/// using ULID (26 Crockford base32 characters).
pub fn generate_client_id() -> String {
    ulid::Ulid::new().to_string()
}

/// Generate a forward rule ID (prefixed ULID, e.g. `fwd_01J...`).
pub fn generate_rule_id() -> String {
    format!("fwd_{}", ulid::Ulid::new())
}

/// Generate a new client token `plk_<client_id>_<secret>` along with its
/// 32-byte SHA-256 hash.
pub fn generate_client_token(client_id: &str) -> (String, [u8; 32]) {
    let mut secret_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret_bytes);
    let secret_b64 = URL_SAFE_NO_PAD.encode(secret_bytes);
    let token = format!("plk_{client_id}_{secret_b64}");
    let hash = hash_token(&token);
    (token, hash)
}

/// Parse `<client_id>` from a token of format `plk_<client_id>_<secret>`.
/// Returns `None` if malformed or `<client_id>` contains invalid characters.
pub fn parse_client_id_from_token(token: &str) -> Option<&str> {
    let rest = token.strip_prefix("plk_")?;
    let (client_id, secret) = rest.split_once('_')?;
    if client_id.is_empty() || secret.len() < 16 {
        return None;
    }
    if !client_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(client_id)
}

pub fn hash_token(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// Constant-time verification of a raw token against a stored 32-byte SHA-256 hash.
pub fn verify_token(raw_token: &str, stored_hash: &[u8]) -> bool {
    if stored_hash.len() != 32 {
        return false;
    }
    let candidate = hash_token(raw_token);
    bool::from(candidate.ct_eq(stored_hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_generate_parse_verify() {
        let cid = generate_client_id();
        assert!(!cid.contains('_'));
        let (token, hash) = generate_client_token(&cid);
        assert_eq!(parse_client_id_from_token(&token), Some(cid.as_str()));
        assert!(verify_token(&token, &hash));
        assert!(!verify_token(&format!("{token}x"), &hash));
        assert!(!verify_token(&token, &[0u8; 31]));
    }

    #[test]
    fn invalid_tokens_rejected() {
        assert_eq!(parse_client_id_from_token("bad_token"), None);
        assert_eq!(parse_client_id_from_token("plk__secret1234567890"), None);
        assert_eq!(parse_client_id_from_token("plk_bad-id_secret1234567890"), None);
        assert_eq!(parse_client_id_from_token("plk_abc_short"), None);
    }
}
