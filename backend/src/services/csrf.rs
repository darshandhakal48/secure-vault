//! HMAC-bound double-submit CSRF token issuance and constant-time validation.

use std::fmt;

use axum_extra::extract::cookie::{Cookie, SameSite};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::errors::AppError;

type HmacSha256 = Hmac<Sha256>;

pub const CSRF_COOKIE_NAME: &str = "sv_csrf";
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";
pub const CSRF_COOKIE_PATH: &str = "/";
pub const CSRF_ANON_SUBJECT: &str = "anon";

const CSRF_DOMAIN_PREFIX: &[u8] = b"securevault:csrf:v1:";
const NONCE_BYTE_LEN: usize = 16;
const NONCE_HEX_LEN: usize = NONCE_BYTE_LEN * 2;
const TAG_BYTE_LEN: usize = 32;
const TAG_HEX_LEN: usize = TAG_BYTE_LEN * 2;
const TOTAL_TOKEN_LEN: usize = NONCE_HEX_LEN + 1 + TAG_HEX_LEN;

/// Service for issuing and verifying HMAC-SHA256 CSRF tokens bound to `"anon"` or `jti`.
#[derive(Clone)]
pub struct CsrfService {
    secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for CsrfService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CsrfService")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl CsrfService {
    /// Construct a CSRF HMAC service from the configured signing secret.
    #[must_use]
    pub fn new(secret: &str) -> Self {
        Self {
            secret: Zeroizing::new(secret.as_bytes().to_vec()),
        }
    }

    /// Generate a fresh CSPRNG double-submit CSRF token bound to `subject` (`"anon"` or `jti`).
    pub fn issue_token(&self, subject: &str) -> Result<String, AppError> {
        let mut nonce = [0_u8; NONCE_BYTE_LEN];
        rand::fill(&mut nonce);
        let nonce_hex = hex::encode(nonce);

        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .map_err(|_| AppError::Internal("invalid CSRF HMAC key length".to_owned()))?;
        mac.update(CSRF_DOMAIN_PREFIX);
        mac.update(subject.as_bytes());
        mac.update(b":");
        mac.update(nonce_hex.as_bytes());

        let tag_hex = hex::encode(mac.finalize().into_bytes());
        Ok(format!("{nonce_hex}.{tag_hex}"))
    }

    /// Verify cookie and header CSRF tokens match in constant time and pass HMAC verification.
    #[must_use]
    pub fn verify_token(&self, cookie_token: &str, header_token: &str, subject: &str) -> bool {
        if cookie_token.len() != TOTAL_TOKEN_LEN || header_token.len() != TOTAL_TOKEN_LEN {
            return false;
        }

        let tokens_match: bool = cookie_token
            .as_bytes()
            .ct_eq(header_token.as_bytes())
            .into();
        if !tokens_match {
            return false;
        }

        let Some((nonce_hex, tag_hex)) = cookie_token.split_once('.') else {
            return false;
        };

        if nonce_hex.len() != NONCE_HEX_LEN || tag_hex.len() != TAG_HEX_LEN {
            return false;
        }

        let Ok(nonce_bytes) = hex::decode(nonce_hex) else {
            return false;
        };
        if nonce_bytes.len() != NONCE_BYTE_LEN {
            return false;
        }

        let Ok(tag_bytes) = hex::decode(tag_hex) else {
            return false;
        };
        if tag_bytes.len() != TAG_BYTE_LEN {
            return false;
        }

        let Ok(mut mac) = HmacSha256::new_from_slice(&self.secret) else {
            return false;
        };
        mac.update(CSRF_DOMAIN_PREFIX);
        mac.update(subject.as_bytes());
        mac.update(b":");
        mac.update(nonce_hex.as_bytes());

        mac.verify_slice(&tag_bytes).is_ok()
    }

    /// Build the non-`HttpOnly`, `SameSite=Lax` `sv_csrf` cookie for browser SPA double-submit use.
    #[must_use]
    pub fn csrf_cookie(&self, token: String, cookie_secure: bool) -> Cookie<'static> {
        Cookie::build((CSRF_COOKIE_NAME, token))
            .path(CSRF_COOKIE_PATH)
            .http_only(false)
            .same_site(SameSite::Lax)
            .secure(cookie_secure)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_verifies_and_enforces_subject_binding() {
        let svc = CsrfService::new("test_csrf_secret_with_at_least_32_characters_0123456");
        assert!(!format!("{svc:?}").contains("test_csrf_secret"));

        let anon_tok = svc
            .issue_token(CSRF_ANON_SUBJECT)
            .expect("issues anon CSRF");
        assert!(svc.verify_token(&anon_tok, &anon_tok, CSRF_ANON_SUBJECT));
        assert!(!svc.verify_token(&anon_tok, &anon_tok, "session-jti-123"));

        let jti = "550e8400-e29b-41d4-a716-446655440000";
        let bound_tok = svc.issue_token(jti).expect("issues session CSRF");
        assert!(svc.verify_token(&bound_tok, &bound_tok, jti));
        assert!(!svc.verify_token(&bound_tok, &anon_tok, jti));

        let mut tampered = bound_tok.clone();
        let last = tampered.pop().expect("non-empty token");
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(!svc.verify_token(&bound_tok, &tampered, jti));
        assert!(!svc.verify_token(&tampered, &tampered, jti));
    }
}
