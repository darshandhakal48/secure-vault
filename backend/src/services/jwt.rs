//! Session JWT issuance, strict HS256 validation, and `HttpOnly` cookie helpers.

use std::fmt;

use axum_extra::extract::cookie::{Cookie, SameSite};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::errors::AppError;

pub const SESSION_COOKIE_NAME: &str = "sv_session";
pub const SESSION_COOKIE_PATH: &str = "/api/v1";
const MAX_JWT_TOKEN_BYTES: usize = 4096;

/// Signed session claims carried inside the `sv_session` HttpOnly cookie.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessClaims {
    pub sub: Uuid,
    pub jti: Uuid,
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
}

/// HS256 JWT signer, strict validator, and `sv_session` cookie builder.
#[derive(Clone)]
pub struct JwtService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    issuer: String,
    audience: String,
    ttl_seconds: u64,
    validation: Validation,
}

impl fmt::Debug for JwtService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtService")
            .field("secret", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

impl JwtService {
    /// Construct a JWT service locked strictly to `Algorithm::HS256` and configured claims.
    pub fn try_new(
        secret: &str,
        issuer: &str,
        audience: &str,
        ttl_seconds: u64,
    ) -> Result<Self, AppError> {
        let encoding_key = EncodingKey::from_secret(secret.as_bytes())
            .map_err(|_| AppError::Configuration("invalid JWT signing secret".to_owned()))?;
        let decoding_key = DecodingKey::from_secret(secret.as_bytes())
            .map_err(|_| AppError::Configuration("invalid JWT verification secret".to_owned()))?;

        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = true;
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        Ok(Self {
            encoding_key,
            decoding_key,
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            ttl_seconds,
            validation,
        })
    }

    /// Configured session lifetime in seconds.
    #[must_use]
    pub const fn ttl_seconds(&self) -> u64 {
        self.ttl_seconds
    }

    /// Issue a signed HS256 JWT and return `(token, expires_at)`.
    pub fn issue_token(
        &self,
        user_id: Uuid,
        token_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<(String, OffsetDateTime), AppError> {
        let iat = u64::try_from(now.unix_timestamp())
            .map_err(|_| AppError::Internal("system clock before UNIX epoch".to_owned()))?;
        let exp = iat
            .checked_add(self.ttl_seconds)
            .ok_or_else(|| AppError::Internal("JWT expiry overflow".to_owned()))?;
        let ttl_i64 = i64::try_from(self.ttl_seconds)
            .map_err(|_| AppError::Internal("session TTL overflow".to_owned()))?;
        let expires_at = now
            .checked_add(time::Duration::seconds(ttl_i64))
            .ok_or_else(|| AppError::Internal("session expiry timestamp overflow".to_owned()))?;

        let claims = AccessClaims {
            sub: user_id,
            jti: token_id,
            iss: self.issuer.clone(),
            aud: self.audience.clone(),
            iat,
            exp,
        };

        let token = encode(&Header::new(Algorithm::HS256), &claims, &self.encoding_key)
            .map_err(|err| AppError::Internal(format!("JWT signing failure: {err}")))?;

        Ok((token, expires_at))
    }

    /// Verify JWT signature, algorithm allowlist, issuer, audience, and expiry.
    pub fn verify_token(&self, token: &str) -> Result<AccessClaims, AppError> {
        if token.is_empty() || token.len() > MAX_JWT_TOKEN_BYTES {
            return Err(AppError::Unauthorized);
        }

        decode::<AccessClaims>(token, &self.decoding_key, &self.validation)
            .map(|data| data.claims)
            .map_err(|_| AppError::Unauthorized)
    }

    /// Build the `HttpOnly`, `SameSite=Lax` session cookie carrying the encoded JWT.
    #[must_use]
    pub fn session_cookie(&self, token: String, cookie_secure: bool) -> Cookie<'static> {
        let max_age_secs = i64::try_from(self.ttl_seconds).unwrap_or(3600);
        Cookie::build((SESSION_COOKIE_NAME, token))
            .path(SESSION_COOKIE_PATH)
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(cookie_secure)
            .max_age(time::Duration::seconds(max_age_secs))
            .build()
    }

    /// Build an expired clearing cookie with matching attributes to purge `sv_session`.
    #[must_use]
    pub fn clearing_cookie(cookie_secure: bool) -> Cookie<'static> {
        Cookie::build((SESSION_COOKIE_NAME, ""))
            .path(SESSION_COOKIE_PATH)
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(cookie_secure)
            .max_age(time::Duration::ZERO)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    use super::*;

    fn test_service() -> JwtService {
        JwtService::try_new(
            "test_jwt_secret_with_sufficient_entropy_0123456789abcdef",
            "securevault",
            "securevault-web",
            3600,
        )
        .expect("JWT service builds")
    }

    #[test]
    fn issues_verifies_and_redacts_jwt_debug() {
        let svc = test_service();
        assert!(!format!("{svc:?}").contains("test_jwt_secret"));

        let user_id = Uuid::new_v4();
        let token_id = Uuid::new_v4();
        let now = OffsetDateTime::now_utc();
        let (token, _) = svc.issue_token(user_id, token_id, now).expect("issues JWT");

        let claims = svc.verify_token(&token).expect("valid token verifies");
        assert_eq!(claims.sub, user_id);
        assert_eq!(claims.jti, token_id);
        assert_eq!(claims.iss, "securevault");
        assert_eq!(claims.aud, "securevault-web");
    }

    #[test]
    fn rejects_expired_wrong_secret_wrong_issuer_and_alg_none_tokens() {
        let svc = test_service();
        let user_id = Uuid::new_v4();
        let token_id = Uuid::new_v4();

        let past = OffsetDateTime::now_utc() - time::Duration::seconds(4000);
        let (expired, _) = svc
            .issue_token(user_id, token_id, past)
            .expect("issues expired token");
        assert!(matches!(
            svc.verify_token(&expired),
            Err(AppError::Unauthorized)
        ));

        let wrong_secret = JwtService::try_new(
            "completely_different_jwt_secret_value_0123456789abcdef",
            "securevault",
            "securevault-web",
            3600,
        )
        .expect("wrong secret service builds");
        let (forged, _) = wrong_secret
            .issue_token(user_id, token_id, OffsetDateTime::now_utc())
            .expect("forged token builds");
        assert!(matches!(
            svc.verify_token(&forged),
            Err(AppError::Unauthorized)
        ));

        let wrong_issuer = JwtService::try_new(
            "test_jwt_secret_with_sufficient_entropy_0123456789abcdef",
            "other-issuer",
            "securevault-web",
            3600,
        )
        .expect("wrong issuer service builds");
        let (bad_iss, _) = wrong_issuer
            .issue_token(user_id, token_id, OffsetDateTime::now_utc())
            .expect("bad issuer builds");
        assert!(matches!(
            svc.verify_token(&bad_iss),
            Err(AppError::Unauthorized)
        ));

        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"sub":"{user_id}","jti":"{token_id}","iss":"securevault","aud":"securevault-web","iat":1700000000,"exp":4102444800}}"#
        ));
        let alg_none = format!("{header}.{payload}.");
        assert!(matches!(
            svc.verify_token(&alg_none),
            Err(AppError::Unauthorized)
        ));
    }
}
