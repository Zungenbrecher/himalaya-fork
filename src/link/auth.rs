//! What a credential failure means for the next attempt.
//!
//! A refused credential and an expired token are both "auth", and treating them
//! the same is what makes a resident process retry a password that will never
//! work, once per interval, for as long as it runs. The distinction is whether
//! something inside the machine can change the outcome: a token can be
//! refreshed, a password cannot.

use crate::imap::link::Mechanism;

/// What the next attempt should do about a credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthState {
    /// The credential is wrong. Nothing inside the machine fixes it: a person
    /// has to replace it.
    Invalid,
    /// The credential expired. Refreshing it and asking again can succeed.
    Expired,
    /// The credential is valid and not allowed to do this. A person has to
    /// change the permission.
    Forbidden,
}

impl AuthState {
    /// Whether asking again without a person can succeed.
    pub fn retryable(self) -> bool {
        matches!(self, Self::Expired)
    }

    /// Whether this state stops the account until somebody acts.
    pub fn needs_person(self) -> bool {
        !self.retryable()
    }

    /// The mechanism this state is a refinement of.
    pub fn mechanism(self) -> Mechanism {
        Mechanism::Auth
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Expired => "expired",
            Self::Forbidden => "forbidden",
        }
    }
}

/// Reads an authentication failure down to what the next attempt can do.
///
/// The classification follows the message only where the type cannot tell: the
/// credential flows return a plain error carrying the provider's own words, and
/// an expired token is the one case where the words are the only signal.
pub fn classify_auth_message(message: &str) -> AuthState {
    let lowered = message.to_lowercase();

    if lowered.contains("expired")
        || lowered.contains("token is expired")
        || lowered.contains("invalid_grant")
        || lowered.contains("refresh")
    {
        return AuthState::Expired;
    }

    if lowered.contains("forbidden")
        || lowered.contains("permission")
        || lowered.contains("insufficient")
        || lowered.contains("scope")
    {
        return AuthState::Forbidden;
    }

    AuthState::Invalid
}
