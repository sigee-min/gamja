//! Constant-time password authentication for standalone KVStore sessions.

use contracts::SecretString;
use model::crypto::ct_eq;

/// Simple constant-time single-password verifier for tests and basic setups.
///
/// The stored password is held in [`SecretString`] so `Debug` output never
/// discloses the credential.
#[derive(Debug, Clone)]
pub struct StaticPasswordAuth {
    username: String,
    password: SecretString,
}

impl StaticPasswordAuth {
    /// Create a verifier accepting `username` (e.g. `"default"`) and `password`.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: SecretString::new(password),
        }
    }

    pub(crate) fn verify(&self, username: &str, password: &str) -> Result<(), String> {
        let user_ok = ct_eq(username.as_bytes(), self.username.as_bytes());
        let pass_ok = ct_eq(
            password.as_bytes(),
            self.password.expose_secret().as_bytes(),
        );
        if user_ok && pass_ok {
            Ok(())
        } else {
            Err("WRONGPASS invalid username-password pair or user is disabled.".to_owned())
        }
    }
}
