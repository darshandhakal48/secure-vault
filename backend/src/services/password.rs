//! Account password hashing and verification using Argon2id with concurrency bounds.

use std::fmt;
use std::sync::Arc;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{Error as PasswordHashError, PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;
use tokio::task;
use zeroize::Zeroizing;

use crate::errors::AppError;

/// OWASP-aligned interactive Argon2id cost parameters for backend Account Passwords.
pub const ARGON2_MEMORY_KIB: u32 = 19_456;
pub const ARGON2_ITERATIONS: u32 = 2;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const ARGON2_OUTPUT_LEN: usize = 32;
pub const MAX_CONCURRENT_ARGON2_OPS: usize = 4;

/// Valid `$argon2id$` PHC digest used to equalize timing when an email is unknown.
const DUMMY_PHC_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Bounded blocking Argon2id password hashing and verification service.
#[derive(Clone)]
pub struct PasswordService {
    params: Params,
    semaphore: Arc<Semaphore>,
}

impl fmt::Debug for PasswordService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordService")
            .field("memory_kib", &ARGON2_MEMORY_KIB)
            .field("iterations", &ARGON2_ITERATIONS)
            .field("parallelism", &ARGON2_PARALLELISM)
            .field("max_concurrent_ops", &MAX_CONCURRENT_ARGON2_OPS)
            .finish()
    }
}

impl PasswordService {
    /// Create a configured Argon2id password service backed by a bounded concurrency semaphore.
    pub fn try_new() -> Result<Self, AppError> {
        let params = Params::new(
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
            Some(ARGON2_OUTPUT_LEN),
        )
        .map_err(|err| AppError::Configuration(format!("invalid Argon2id configuration: {err}")))?;

        Ok(Self {
            params,
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2_OPS)),
        })
    }

    /// Hash an Account Password into a random-salted `$argon2id$` PHC string.
    pub async fn hash_password(&self, password: &str) -> Result<String, AppError> {
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AppError::Internal("password hashing semaphore closed".to_owned()))?;
        let params = self.params.clone();
        let secret_bytes = Zeroizing::new(password.as_bytes().to_vec());

        task::spawn_blocking(move || {
            let _permit = permit;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password(&secret_bytes)
                .map(|phc| phc.to_string())
                .map_err(|err| AppError::Internal(format!("argon2id hashing error: {err}")))
        })
        .await
        .map_err(|err| AppError::Internal(format!("argon2id blocking task join error: {err}")))?
    }

    /// Verify a candidate Account Password against a stored PHC string.
    pub async fn verify_password(&self, password: &str, phc_hash: &str) -> Result<bool, AppError> {
        let permit =
            self.semaphore.clone().acquire_owned().await.map_err(|_| {
                AppError::Internal("password verification semaphore closed".to_owned())
            })?;
        let secret_bytes = Zeroizing::new(password.as_bytes().to_vec());
        let stored = phc_hash.to_owned();

        task::spawn_blocking(move || {
            let _permit = permit;
            let parsed = PasswordHash::new(&stored).map_err(|err| {
                AppError::Internal(format!("stored password hash invalid: {err}"))
            })?;
            let argon2 = Argon2::default();
            match argon2.verify_password(&secret_bytes, &parsed) {
                Ok(()) => Ok(true),
                Err(PasswordHashError::PasswordInvalid) => Ok(false),
                Err(err) => Err(AppError::Internal(format!(
                    "argon2id verification failed: {err}"
                ))),
            }
        })
        .await
        .map_err(|err| AppError::Internal(format!("argon2id blocking task join error: {err}")))?
    }

    /// Perform a full dummy Argon2id verification on unknown-email login attempts.
    pub async fn verify_dummy(&self, password: &str) -> Result<(), AppError> {
        let _ = self.verify_password(password, DUMMY_PHC_HASH).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_with_random_salts_and_verifies_password_correctly() {
        let svc = PasswordService::try_new().expect("password service constructs");
        let h1 = svc
            .hash_password("CorrectHorseBatteryStaple1!")
            .await
            .expect("first hash succeeds");
        let h2 = svc
            .hash_password("CorrectHorseBatteryStaple1!")
            .await
            .expect("second hash succeeds");

        assert!(h1.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_ne!(h1, h2, "salts must be unique across identical passwords");
        assert!(
            svc.verify_password("CorrectHorseBatteryStaple1!", &h1)
                .await
                .expect("verify succeeds")
        );
        assert!(
            !svc.verify_password("WrongHorseBatteryStaple1!", &h1)
                .await
                .expect("wrong password returns Ok(false)")
        );
    }

    #[tokio::test]
    async fn verify_dummy_executes_without_error_and_never_matches() {
        let svc = PasswordService::try_new().expect("password service constructs");
        svc.verify_dummy("any_candidate_password")
            .await
            .expect("dummy verification executes cleanly");
        assert!(
            !svc.verify_password("any_candidate_password", DUMMY_PHC_HASH)
                .await
                .expect("dummy digest parses")
        );
    }
}
