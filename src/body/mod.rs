//! # Body
//!
//! What a message says, read without what it is dressed in.
//!
//! A body is held raw in the cache and read here rather than at fetch time,
//! so what is derived from it can change without asking a server for
//! anything: the terms a message carries are derived state, and derived
//! state is rebuilt from what is held.
//!
//! [`glossary`] is the reading itself — the cutting of a body into the
//! tokens it carries, and the shapes that make one of them a name.

pub mod glossary;
