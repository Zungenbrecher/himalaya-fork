//! What an HTTP surface failure amounts to.
//!
//! The surfaces already carry their own reading — `AdapterErrorKind` — because
//! the difference that matters to them is whether a fallback may be taken. This
//! maps that reading onto the shared vocabulary, so a rate limit and a dead
//! credential are told apart in the same words the other mechanisms use.

use crate::{
    adapter::{AdapterError, AdapterErrorKind},
    imap::link::Mechanism,
};

/// How an HTTP surface failure reads as a mechanism.
///
/// `Unavailable` is a surface that could not be reached, so it reads as a
/// connection; `Rejected` is a surface that answered and refused, which is what
/// `Refused` means everywhere else. `MayHaveApplied` has no mechanism of its own
/// — the request may or may not have been carried out — so it is kept as
/// `Other` and a caller decides from the kind itself.
pub fn classify_adapter(err: &AdapterError) -> Mechanism {
    match err.kind {
        AdapterErrorKind::Unavailable => Mechanism::Connect,
        AdapterErrorKind::Rejected => Mechanism::Refused,
        AdapterErrorKind::MayHaveApplied | AdapterErrorKind::Unsupported => Mechanism::Other,
    }
}

/// How one HTTP status reads as a mechanism.
///
/// The status is the surface's own statement, so it is read before anything
/// else when a caller has one.
pub fn classify_status(status: u16) -> Mechanism {
    match status {
        401 | 403 => Mechanism::Auth,
        408 | 504 => Mechanism::Timeout,
        429 => Mechanism::Refused,
        500..=599 => Mechanism::Connect,
        _ => Mechanism::Other,
    }
}
