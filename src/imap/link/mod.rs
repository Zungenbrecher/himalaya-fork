//! # Link
//!
//! What speaking to the server can fail as, named once.
//!
//! Every action that talks to the server — probe, catch-up, search, flag,
//! append, watch — reaches the protocol through the same client, so a failure
//! is classified here rather than re-decided at each call site. The actions
//! keep their own business decisions (degrade, retry, raise); what they stop
//! doing is inventing their own reading of the error.

mod error;

pub use error::{Mechanism, classify, classify_anyhow};
