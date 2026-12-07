//! # Link
//!
//! What talking to any server can fail as, grouped by mechanism.
//!
//! The IMAP classification lives beside the IMAP client, because that is where
//! it is applied; SMTP, the HTTP surfaces and the credential flows are small
//! enough to keep here. All of them answer in the same [`Mechanism`] so an
//! action reads one vocabulary whatever it is talking to.

pub mod api;
pub mod auth;
pub mod smtp;

pub use crate::imap::link::{Mechanism, classify, classify_anyhow};
