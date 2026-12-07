//! # Search provenance
//!
//! What a result set says about itself: which surface answered it (or that
//! the local cache did), why each other surface was left, whether the
//! cache was consulted, and what a local answer covers. The shape is the
//! one the `search-surfaces` change specifies, and it rides on the
//! `Envelopes` output as its `search` key.

use std::fmt;

use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use schemars::JsonSchema;
use serde::Serialize;

/// The name a local answer reports by: the cache is not a surface.
pub const LOCAL: &str = "local";

/// Why a surface was left for the next one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LeaveReason {
    /// The surface took longer than its declared `timeout_ms`.
    Timeout,
    /// The query names something the surface does not declare.
    Unsupported,
    /// No surface was declared the query could be asked of — none at all,
    /// or none this binary speaks the protocol of.
    Absent,
    /// The surface answered with an error, or with an empty set its
    /// declaration does not let stand as "no match".
    Refused,
    /// The query was answered before this surface was reached.
    Skipped,
}

impl fmt::Display for LeaveReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Timeout => "timeout",
            Self::Unsupported => "unsupported",
            Self::Absent => "absent",
            Self::Refused => "refused",
            Self::Skipped => "skipped",
        })
    }
}

/// One surface a search left, and why.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceLeft {
    /// The surface's declared name.
    pub name: String,
    /// Why it was left.
    pub reason: LeaveReason,
}

/// The window a local answer covers, in RFC 3339 instants.
///
/// The range comes from what the cache holds, never from what a pull was
/// asked to hold: a pull bounded by `imap.cache.pull` leaves the coverage
/// where its data ends. An open end is `null`, and a search below `since`
/// is known not to be exhaustive rather than reported as "no match".
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, JsonSchema)]
pub struct Coverage {
    /// The oldest message the cache holds, `null` when it holds none.
    pub since: Option<DateTime<FixedOffset>>,
    /// The newest message the cache holds, `null` when it holds none.
    pub until: Option<DateTime<FixedOffset>>,
    /// When the cache last knew — the pull these rows came from.
    pub at: Option<DateTime<Utc>>,
}

impl Coverage {
    /// The coverage of one mailbox's rows beside another's: the window
    /// that holds both.
    pub fn merge(&mut self, other: &Coverage) {
        self.since = min_by(self.since, other.since);
        self.until = max_by(self.until, other.until);
        self.at = max_by(self.at, other.at);
    }
}

fn min_by<T: Ord>(left: Option<T>, right: Option<T>) -> Option<T> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    }
}

fn max_by<T: Ord>(left: Option<T>, right: Option<T>) -> Option<T> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (left, right) => left.or(right),
    }
}

/// What answered a search, and what was not asked.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SearchProvenance {
    /// The surface that answered — its declared name, `local` for the
    /// cache, `none` when nothing could answer.
    pub answered_by: String,
    /// Every surface left, with its reason, in the order they were left.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left: Vec<SurfaceLeft>,
    /// Whether the local cache was consulted at all, so a caller can tell
    /// a complete answer from one the server alone stood behind.
    pub cache_consulted: bool,
    /// Whether any server surface was asked.
    pub server_asked: bool,
    /// What a local answer covers, absent for a server one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
    /// Which windows the cache holds, and how to widen them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheWindows>,
    /// What a body clause left unfetched, absent for a complete answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<BodyPending>,
    /// Newer messages the cache does not hold, absent when it is current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale: Option<StaleCache>,
    /// What the search spent, folder by folder, absent when nothing was
    /// asked of one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub searched: Option<Searched>,
}

/// What a search spent, folder by folder.
///
/// An answer is a page, not the whole set: how much of each folder was
/// looked at says how much work the search did, which is what tells a
/// caller whether widening it is worth it.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Searched {
    /// The folders that took part, each with the work it cost.
    pub folders: Vec<FolderSearched>,
    /// How many messages the search looked at in all.
    pub scanned: u32,
    /// How many it kept.
    pub hits: u32,
    /// How many the answer returned.
    pub returned: u32,
    /// Whether the answer was cut before the search was exhausted.
    pub more: bool,
}

/// One folder a search reached, and what it cost there.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FolderSearched {
    pub name: String,
    /// The messages the folder holds that the filter left as candidates.
    pub available: u32,
    /// How many of them the search looked at.
    pub scanned: u32,
    /// The oldest message the scan looked at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<FixedOffset>>,
    /// The newest message the scan looked at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<FixedOffset>>,
    /// How many it kept.
    pub hits: u32,
    /// The messages kept, so a caller knows what it already has rather than
    /// only how many.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<MessageRef>,
}

/// One message an answer kept, enough to recognise it and ask for more.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MessageRef {
    pub id: String,
    pub subject: String,
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<DateTime<FixedOffset>>,
}

impl MessageRef {
    /// Reads one envelope down to what a caller needs to recognise it.
    pub fn of(envelope: &crate::email::envelope::Envelope) -> Self {
        Self {
            id: envelope.id.clone(),
            subject: envelope.subject.clone(),
            from: envelope
                .from
                .first()
                .map(|address| address.email.clone())
                .unwrap_or_default(),
            date: envelope.date,
        }
    }
}

impl Searched {
    /// The folders that held anything, in the order they were searched.
    fn spoken_for(&self) -> String {
        self.folders
            .iter()
            .filter(|folder| folder.hits > 0)
            .map(|folder| format!("{} {}", folder.name, folder.hits))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// What the cache is missing, and why it was not caught up.
///
/// A search answers from the cache only after checking it against the
/// server's `UIDNEXT`: the pull that filled it ended at some instant, and
/// mail arriving after it is mail the cache does not hold. Catching up is
/// the default; a catch-up the server refuses, or one too large to spend
/// unasked, is reported here rather than silently answered short.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StaleCache {
    /// How many newer messages the cache does not hold.
    pub missing: u32,
    /// Why they were left unfetched.
    pub reason: StaleReason,
    /// The command that would catch the cache up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Why the cache was not caught up before answering.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StaleReason {
    /// The server could not be reached to check, or the catch-up failed.
    Unreachable,
    /// The server was answering and the wait ran out.
    Timeout,
    /// More newer messages than a search catches up on unasked.
    TooMany,
    /// The check or the catch-up was deliberately skipped.
    Skipped,
    /// The cache does not hold the folder at all, and the search was not
    /// asked to read it from the server.
    Uncovered,
}

impl StaleReason {
    fn sentence(self) -> &'static str {
        match self {
            Self::Unreachable => "the server could not be reached to check for newer mail",
            Self::Timeout => "the server did not answer within the time allowed",
            Self::TooMany => "too many to catch up on unasked",
            Self::Skipped => "the check for newer mail was skipped",
            Self::Uncovered => "the cache does not hold this folder, and `--refresh` was not given",
        }
    }
}

impl StaleCache {
    /// The sentence a stale answer carries, under its own results.
    fn sentence(&self, as_of: &str) -> String {
        let hint = self
            .hint
            .as_deref()
            .map(|hint| format!(" Catch up with `{hint}`."))
            .unwrap_or_default();

        if self.missing == 0 {
            format!(
                "This is the local cache, as of {as_of}: {}.",
                self.reason.sentence(),
            )
        } else {
            format!(
                "This is the local cache, as of {as_of}: {} newer message(s) are not in it ({}).{hint}",
                self.missing,
                self.reason.sentence(),
            )
        }
    }
}

/// What a body clause could not answer without spending more fetch.
///
/// The block is an answer's own account of its cost: how much was answered
/// from bodies already on disk, and what the rest would take. It is not an
/// error — the caller decides, and an agent asks its user before spending
/// the fetch, rather than the command deciding for them.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BodyPending {
    /// Candidates the cheaper clauses left for the body clause.
    pub candidates: u32,
    /// Candidates whose body was already cached.
    pub answered: u32,
    /// Candidates still unfetched after this run.
    pub to_fetch: u32,
    /// Bytes of the unfetched candidates, from their envelopes.
    pub bytes: u64,
    /// A rough duration for the remaining fetch, in seconds.
    pub est_seconds: u64,
    /// The id `--resume` continues this search by.
    pub search_id: String,
    /// What an agent should ask its user before fetching the rest.
    pub prompt: String,
}

impl SearchProvenance {
    /// The provenance of a listing answered from the cache alone: no surface
    /// was asked, and the snapshot says as of when.
    pub fn local_snapshot(as_of: DateTime<Utc>) -> Self {
        Self {
            answered_by: LOCAL.to_owned(),
            left: Vec::new(),
            cache_consulted: true,
            server_asked: false,
            coverage: Some(Coverage {
                since: None,
                until: None,
                at: Some(as_of),
            }),
            cache: None,
            pending: None,
            stale: None,
            searched: None,
        }
    }

    /// The line an answer carries before its results, when the ideal path did
    /// not produce it.
    ///
    /// Two kinds of answer, two sentences, and the source decides which: a
    /// server surface that stood in for the declared one is as fresh as the
    /// declaration promised, so naming it is enough; the local cache is
    /// derived, so it carries the instant it last knew. `None` when the
    /// declared path answered — a note is not owed for a normal answer.
    pub fn qualification(&self) -> Option<String> {
        let parts: Vec<&str> = self.answered_by.split('+').collect();
        let has_local = parts.contains(&LOCAL);
        let has_server = parts.iter().any(|part| *part != LOCAL && *part != "none");

        let missed: Vec<String> = self
            .left
            .iter()
            .filter(|left| left.reason != LeaveReason::Skipped)
            .map(|left| format!("{} {}", left.name, left.reason))
            .collect();

        // The declared path answering from a server is the ideal answer, and a
        // note is not owed for it. A cache taking part is never ideal, so it
        // always carries the instant it last knew.
        if missed.is_empty() && !has_local {
            return None;
        }

        let as_of = self
            .coverage
            .as_ref()
            .and_then(|coverage| coverage.at)
            .map(|at| {
                at.with_timezone(&chrono::Local)
                    .to_rfc3339_opts(SecondsFormat::Secs, false)
            })
            .unwrap_or_else(|| "an instant it did not record".to_owned());

        let met = if missed.is_empty() {
            None
        } else {
            Some(format!("No declared surface answered: {}", missed.join(", ")))
        };

        let answered = if has_local && has_server {
            format!(
                "Answered by {}: the cached part is as of {as_of}, the rest is the server.",
                self.answered_by
            )
        } else if has_local {
            match &self.stale {
                Some(stale) => stale.sentence(&as_of),
                None => format!("This is the local cache, as of {as_of}."),
            }
        } else {
            format!("Answered by {} (server).", self.answered_by)
        };

        Some(match met {
            Some(met) => format!("{met}. {answered}"),
            None => answered,
        })
    }
}

impl fmt::Display for SearchProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "answered by {}", self.answered_by)?;
        if !self.left.is_empty() {
            let left = self
                .left
                .iter()
                .map(|left| format!("{}={}", left.name, left.reason))
                .collect::<Vec<_>>()
                .join(", ");
            write!(f, ", left: {left}")?;
        }
        if let Some(coverage) = &self.coverage {
            write!(f, ", coverage {}", CoverageDisplay(coverage))?;
        }
        write!(f, ", cache consulted: {}", self.cache_consulted)?;
        if let Some(cache) = &self.cache {
            write!(f, "; {cache}")?;
        }
        if let Some(pending) = &self.pending {
            write!(f, "\n{pending}")?;
        }
        if let Some(stale) = &self.stale {
            write!(f, "; stale: {} ({} not held)", stale.missing, stale.reason.sentence())?;
        }
        if let Some(searched) = &self.searched {
            let folders = searched.spoken_for();
            if !folders.is_empty() {
                write!(f, "; searched {folders}")?;
            }
            if searched.more {
                write!(f, " (more may match)")?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for BodyPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mb = self.bytes as f64 / (1024.0 * 1024.0);
        let est = if self.est_seconds >= 60 {
            format!("{}m{}s", self.est_seconds / 60, self.est_seconds % 60)
        } else {
            format!("{}s", self.est_seconds)
        };
        write!(
            f,
            "{} of {} candidates answered from local bodies; {} not fetched yet ({mb:.0} MB, est. {est})\n\
             → ask the user before fetching from the server: `--resume {}` \
             (or `--max-fetch <BYTES>` for a partial fetch)",
            self.answered, self.candidates, self.to_fetch, self.search_id
        )
    }
}

/// The windows a cache holds: what has a body, what has an envelope, and
/// what it would take to hold more.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CacheWindows {
    /// The window whose messages hold a body.
    pub retention: CacheWindow,
    /// The window whose messages hold an envelope and terms.
    pub pull: CacheWindow,
    /// How many messages and mailboxes are actually held.
    pub held: Held,
    /// The command that would widen the cache.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl fmt::Display for CacheWindows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "retention {} (bodies, {} messages in {} mailboxes), pull {} (envelopes and terms)",
            WindowDisplay(&self.retention),
            self.held.messages,
            self.held.mailboxes,
            WindowDisplay(&self.pull),
        )?;
        if let Some(hint) = &self.hint {
            write!(f, "; widen with `{hint}`")?;
        }
        Ok(())
    }
}

/// One window, as two instants an open end prints as `..`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CacheWindow {
    pub since: Option<DateTime<FixedOffset>>,
    pub until: Option<DateTime<FixedOffset>>,
}

struct WindowDisplay<'a>(&'a CacheWindow);

impl fmt::Display for WindowDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}..{}",
            self.0
                .since
                .map(|at| at.with_timezone(&chrono::Local).to_rfc3339())
                .unwrap_or_else(|| "..".into()),
            self.0
                .until
                .map(|at| at.with_timezone(&chrono::Local).to_rfc3339())
                .unwrap_or_else(|| "..".into()),
        )
    }
}

/// How much the cache actually holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Held {
    pub messages: u32,
    pub mailboxes: u32,
}

/// The coverage as `since..until at at`, open ends printed as `..`.
struct CoverageDisplay<'a>(&'a Coverage);

impl fmt::Display for CoverageDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let since = self
            .0
            .since
            .map(|at| at.with_timezone(&chrono::Local).to_rfc3339())
            .unwrap_or_else(|| "..".into());
        let until = self
            .0
            .until
            .map(|at| at.with_timezone(&chrono::Local).to_rfc3339())
            .unwrap_or_else(|| "..".into());
        write!(f, "{since}..{until}")?;
        if let Some(at) = self.0.at {
            write!(f, " at {}", at.with_timezone(&chrono::Local).to_rfc3339())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wider_window_swallows_a_narrower_one() {
        let older = DateTime::parse_from_rfc3339("2026-01-01T00:00:00+00:00").unwrap();
        let newer = DateTime::parse_from_rfc3339("2026-06-01T00:00:00+00:00").unwrap();

        let mut merged = Coverage {
            since: Some(newer),
            until: Some(newer),
            at: None,
        };
        merged.merge(&Coverage {
            since: Some(older),
            until: Some(older),
            at: None,
        });

        assert_eq!(merged.since, Some(older));
        assert_eq!(merged.until, Some(newer));
    }

    #[test]
    fn an_open_end_stays_open() {
        let mut merged = Coverage::default();
        merged.merge(&Coverage {
            since: Some(DateTime::parse_from_rfc3339("2026-01-01T00:00:00+00:00").unwrap()),
            until: None,
            at: None,
        });

        assert!(merged.since.is_some());
        assert!(merged.until.is_none());
    }

    fn local_answer(at: DateTime<Utc>) -> SearchProvenance {
        SearchProvenance {
            answered_by: LOCAL.to_owned(),
            left: vec![SurfaceLeft {
                name: "feishu-imap".to_owned(),
                reason: LeaveReason::Unsupported,
            }],
            cache_consulted: true,
            server_asked: false,
            coverage: Some(Coverage {
                since: None,
                until: None,
                at: Some(at),
            }),
            cache: None,
            pending: None,
            stale: None,
            searched: None,
        }
    }

    #[test]
    fn a_local_answer_carries_the_instant_it_last_knew() {
        let at = DateTime::from_timestamp(1_700_000_000, 0).unwrap();

        let qualification = local_answer(at).qualification().unwrap();

        assert!(qualification.contains("feishu-imap unsupported"), "{qualification}");
        assert!(qualification.contains("local cache"), "{qualification}");

        // NOTE: the instant is rendered in the account's zone, not UTC, so the
        // expectation is computed the same way rather than hard-coded: a test
        // that named `2023-11-14T22:13:20Z` was asserting the old rendering.
        let expected = at.with_timezone(&chrono::Local).to_rfc3339();
        assert!(qualification.contains(&expected), "{qualification}");
    }

    #[test]
    fn a_server_fallback_names_the_surface_and_no_instant() {
        let provenance = SearchProvenance {
            answered_by: "feishu-imap".to_owned(),
            left: vec![SurfaceLeft {
                name: "feishu-api".to_owned(),
                reason: LeaveReason::Refused,
            }],
            cache_consulted: false,
            server_asked: true,
            coverage: None,
            cache: None,
            pending: None,
            stale: None,
            searched: None,
        };

        let qualification = provenance.qualification().unwrap();

        assert!(qualification.contains("feishu-api refused"), "{qualification}");
        assert!(qualification.contains("Answered by feishu-imap (server)"), "{qualification}");
        // A server answer is not diminished, so it names no instant.
        assert!(!qualification.contains("as of"), "{qualification}");
    }

    #[test]
    fn an_ideal_answer_says_nothing() {
        let provenance = SearchProvenance {
            answered_by: "feishu-api".to_owned(),
            left: Vec::new(),
            cache_consulted: false,
            server_asked: true,
            coverage: None,
            cache: None,
            pending: None,
            stale: None,
            searched: None,
        };

        assert!(provenance.qualification().is_none());
    }

    #[test]
    fn a_mixed_answer_says_the_cached_part_is_a_snapshot() {
        let at = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let provenance = SearchProvenance {
            answered_by: "imap+local".to_owned(),
            left: Vec::new(),
            cache_consulted: true,
            server_asked: true,
            coverage: Some(Coverage {
                since: None,
                until: None,
                at: Some(at),
            }),
            cache: None,
            pending: None,
            stale: None,
            searched: None,
        };

        let qualification = provenance.qualification().unwrap();

        assert!(qualification.contains("imap+local"), "{qualification}");
        assert!(qualification.contains("cached part"), "{qualification}");

        // NOTE: rendered in the account's zone, so the expectation is computed
        // rather than written as the UTC instant it used to be.
        let expected = at.with_timezone(&chrono::Local).to_rfc3339();
        assert!(qualification.contains(&expected), "{qualification}");
    }

}
