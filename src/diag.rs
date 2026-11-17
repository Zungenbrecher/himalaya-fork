//! # Diagnostics
//!
//! The `--debug <LEVEL>` global flag and the two channels it opens: `cost`,
//! what a run spent, and `search`, what a search asked and what came back.
//!
//! ## Two channels, one logger
//!
//! The logger is the shared crate's and is installed once per process, so a
//! second one cannot be added beside it. What the flag renders is therefore
//! not a logger but a *filter string*: each channel is a target
//! ([`COST`], [`SEARCH`]) and each level names the targets it raises to
//! `debug`, in the per-target form `env_logger` already parses and the
//! shared logger already consults when `--log-level` is absent.
//!
//! `--debug` composes with `--log-level` rather than conflicting with it: the
//! level flag becomes the filter string's leading default directive, so it
//! keeps lighting up every crate while this program's channels are raised
//! above it. Neither flag discards the other.
//!
//! The filter decides what a line needs to be *seen*; the level the run was
//! given decides whether the line is *wanted* at all — [`install`] records it
//! before the logger is up. Both, so that a run without `--debug` logs exactly
//! what it logged before however loud a level it was handed, and so that a
//! channel asked for reports its own subject and nothing else.
//!
//! ## One event per line
//!
//! Every event is a line of `key=value` fields within the shared logger's
//! own format, so a run can be summed and read from its own output. A value
//! carrying whitespace or a quote is rendered by [`quoted`], so one field
//! never reads as two. Nothing here leaves the machine, and a level of
//! `none` emits nothing at all: the process then logs exactly what it logs
//! without the flag.

use std::{
    fmt::{self, Write as _},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};

use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use clap::ValueEnum;
use pimalaya_cli::clap::args::LogLevel;

use crate::email::{
    envelope::Envelope, search::filter::query::SearchEmailsFilterQuery,
    search::query::SearchEmailsQuery,
};

/// The target the cost channel is emitted under.
pub const COST: &str = "himalaya::diag::cost";

/// The target the search channel is emitted under.
pub const SEARCH: &str = "himalaya::diag::search";

/// Emits one event of the cost channel.
macro_rules! cost {
    ($($arg:tt)*) => {
        if $crate::diag::cost_enabled() {
            log::debug!(target: $crate::diag::COST, $($arg)*)
        }
    };
}

/// Emits one event of the search channel.
macro_rules! search {
    ($($arg:tt)*) => {
        if $crate::diag::search_enabled() {
            log::debug!(target: $crate::diag::SEARCH, $($arg)*)
        }
    };
}

pub(crate) use {cost, search};

/// The diagnostics `--debug` turns on.
///
/// The level holds for the whole process, so it covers every account the
/// invocation touches. It is not an account setting: a debug run is a moment
/// to look at, not a property of a mailbox.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum DebugLevel {
    /// Turn nothing on: the process logs exactly what it logs without the
    /// flag.
    #[default]
    None,
    /// Turn on the cost channel alone: which call went out when, when it came
    /// back, how long it took, and how many rows and bytes it moved.
    Cost,
    /// Turn on the search channel alone: what was asked, which surface
    /// answered and why, and every result returned.
    Search,
    /// Turn on both channels.
    Both,
}

impl fmt::Display for DebugLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Cost => write!(f, "cost"),
            Self::Search => write!(f, "search"),
            Self::Both => write!(f, "both"),
        }
    }
}

impl DebugLevel {
    /// Whether the cost channel is one of the level's.
    fn with_cost(self) -> bool {
        matches!(self, Self::Cost | Self::Both)
    }

    /// Whether the search channel is one of the level's.
    fn with_search(self) -> bool {
        matches!(self, Self::Search | Self::Both)
    }
}

/// The filter string `--debug` renders, and `--log-level` with it.
///
/// The channels the level names come last, so the default directive a level
/// gives beside them — `warn,himalaya::diag::cost=debug` — keeps every crate
/// at the level asked for while this program's own diagnostics ride above
/// it. An empty answer means nothing to set: the environment is left exactly
/// as the caller had it.
pub fn render_filter(level: DebugLevel, log_level: Option<LogLevel>) -> String {
    let mut directives: Vec<String> = Vec::new();

    if let Some(log_level) = log_level {
        directives.push(level_name(log_level).to_string());
    }
    if level.with_cost() {
        directives.push(format!("{COST}=debug"));
    }
    if level.with_search() {
        directives.push(format!("{SEARCH}=debug"));
    }

    directives.join(",")
}

/// The lowercase spelling of a level, which is what `env_logger` parses.
fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Off => "off",
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
        LogLevel::Trace => "trace",
    }
}

/// Whether the cost channel is on, which is what makes a caller bother
/// measuring anything at all.
///
/// Two things have to hold, and they answer different questions. The flag is
/// what the caller *asked* for, and the logger's filter is what the target's
/// line needs to be *visible* — the filter string `--debug` renders, or a
/// global level loud enough to reach every target at once. Both, so that a run
/// without `--debug` logs exactly what it logged before, however loud a level
/// it was given, and so that `--debug cost` reports nothing but cost.
pub fn cost_enabled() -> bool {
    COST_ON.load(Ordering::Relaxed) && log::log_enabled!(target: COST, log::Level::Debug)
}

/// Whether the search channel is on, on the same two counts as
/// [`cost_enabled`].
pub fn search_enabled() -> bool {
    SEARCH_ON.load(Ordering::Relaxed) && log::log_enabled!(target: SEARCH, log::Level::Debug)
}

/// The channels `--debug` asked for, which the process holds for its whole
/// life: a level read after the logger is installed would be read by nothing
/// that had already run.
static COST_ON: AtomicBool = AtomicBool::new(false);
static SEARCH_ON: AtomicBool = AtomicBool::new(false);

/// Records the level the invocation asked for.
///
/// Called once, before the logger is initialised: everything the run goes on
/// to do reads the answer from here.
pub fn install(level: DebugLevel) {
    COST_ON.store(level.with_cost(), Ordering::Relaxed);
    SEARCH_ON.store(level.with_search(), Ordering::Relaxed);
}

/// A value rendered as one `key=value` field reckons with.
///
/// Quoted, with its own quotes and backslashes escaped, when it carries
/// whitespace or a quote: a mailbox called `Sent Items`, a subject, a query.
/// Everything else — an id, a number, a date, one of the reasons — is left
/// as it stands.
pub struct Quoted<'a>(pub &'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bare = !self.0.chars().any(char::is_whitespace) && !self.0.contains('"');

        if bare {
            return f.write_str(self.0);
        }

        f.write_char('"')?;
        for c in self.0.chars() {
            if c == '"' || c == '\\' {
                f.write_char('\\')?;
            }
            f.write_char(c)?;
        }
        f.write_char('"')
    }
}

/// Renders `value` as one `key=value` field.
pub fn quoted(value: &str) -> Quoted<'_> {
    Quoted(value)
}

/// The three kinds of work a command's elapsed time is split between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spent {
    /// A round trip to a server: an IMAP command, an embedding request.
    Network,
    /// Local work: a cache read, a candidate filter, a substring match, a
    /// vector recall, a term or thread pass.
    Local,
    /// A write: a cache row, a body, a marker, a vector.
    Write,
}

/// The milliseconds booked to each kind, for the per-command summary.
static NETWORK_MS: AtomicU64 = AtomicU64::new(0);
static LOCAL_MS: AtomicU64 = AtomicU64::new(0);
static WRITE_MS: AtomicU64 = AtomicU64::new(0);

/// Books `ms` to `kind`.
///
/// A command runs in one process and one thread, so the counters are plain
/// atomics rather than anything the caller has to thread through.
pub fn book(kind: Spent, ms: u64) {
    let counter = match kind {
        Spent::Network => &NETWORK_MS,
        Spent::Local => &LOCAL_MS,
        Spent::Write => &WRITE_MS,
    };

    counter.fetch_add(ms, Ordering::Relaxed);
}

/// One measured call, started before it and closed after it.
///
/// `started` is only spelled out when the cost channel is on: a run without
/// it pays an `Instant::now` and nothing else.
pub struct Span {
    started: Option<String>,
    at: Instant,
}

impl Span {
    /// Starts measuring.
    pub fn new() -> Self {
        Self {
            started: cost_enabled().then(now),
            at: Instant::now(),
        }
    }

    /// When the call started, `-` when the cost channel is off.
    pub fn started(&self) -> &str {
        self.started.as_deref().unwrap_or("-")
    }

    /// How long the call took, booked to `kind`.
    pub fn close(&self, kind: Spent) -> u64 {
        let ms = self.at.elapsed().as_millis() as u64;
        book(kind, ms);
        ms
    }
}

impl Default for Span {
    fn default() -> Self {
        Self::new()
    }
}

/// The instant a span started at, in UTC to the millisecond.
fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Closes a command: what the whole run took, and how it split between the
/// network, local evaluation and writes.
pub fn cost_summary(elapsed_ms: u64) {
    cost!(
        "op=summary elapsed_ms={elapsed_ms} network_ms={} local_ms={} write_ms={}",
        NETWORK_MS.load(Ordering::Relaxed),
        LOCAL_MS.load(Ordering::Relaxed),
        WRITE_MS.load(Ordering::Relaxed),
    );
}

/// The clauses a query parsed into, as the search channel prints them.
///
/// A query carrying neither a filter nor a sort is nothing to print, and a
/// caller then reports no clauses at all.
pub fn query_clauses(query: &SearchEmailsQuery) -> String {
    let mut clauses = match &query.filter {
        Some(filter) => render_clause(filter),
        None => "all".to_string(),
    };

    if let Some(sort) = &query.sort {
        clauses.push_str(" order by");
        for sorter in sort {
            clauses.push(' ');
            clauses.push_str(sorter_kind(&sorter.0));
            clauses.push(' ');
            clauses.push_str(sorter_order(&sorter.1));
        }
    }

    clauses
}

/// One filter node, parenthesised so a tree reads as a tree.
fn render_clause(filter: &SearchEmailsFilterQuery) -> String {
    use SearchEmailsFilterQuery as Q;

    match filter {
        Q::And(left, right) => format!("({} and {})", render_clause(left), render_clause(right)),
        Q::Or(left, right) => format!("({} or {})", render_clause(left), render_clause(right)),
        Q::Not(inner) => format!("(not {})", render_clause(inner)),
        Q::Date(date) => format!("date {date}"),
        Q::AfterDate(date) => format!("after {date}"),
        Q::From(pattern) => format!("from {}", quoted(pattern)),
        Q::To(pattern) => format!("to {}", quoted(pattern)),
        Q::Subject(pattern) => format!("subject {}", quoted(pattern)),
        Q::Body(pattern) => format!("body {}", quoted(pattern)),
        Q::Flag(flag) => format!("flag {}", quoted(flag.raw())),
    }
}

/// The word a sort key is named by.
fn sorter_kind(kind: &crate::email::search::sort::query::SearchEmailsSorterKind) -> &'static str {
    use crate::email::search::sort::query::SearchEmailsSorterKind as K;

    match kind {
        K::Date => "date",
        K::From => "from",
        K::To => "to",
        K::Subject => "subject",
    }
}

/// The word a sort direction is named by.
fn sorter_order(
    order: &crate::email::search::sort::query::SearchEmailsSorterOrder,
) -> &'static str {
    use crate::email::search::sort::query::SearchEmailsSorterOrder as O;

    match order {
        O::Ascending => "asc",
        O::Descending => "desc",
    }
}

/// Reports an answer of the search channel: one line carrying the total,
/// then one line per result.
pub fn search_results(envelopes: &[Envelope]) {
    if !search_enabled() {
        return;
    }

    search!("op=results total={}", envelopes.len());

    for envelope in envelopes {
        search!(
            "op=result uid={} subject={} from={} date={}",
            quoted(&envelope.id),
            quoted(&envelope.subject),
            quoted(&senders(envelope)),
            when(envelope.date.as_ref()),
        );
    }
}

/// The senders of an envelope, as the addresses they are.
fn senders(envelope: &Envelope) -> String {
    envelope
        .from
        .iter()
        .map(|address| address.email.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// An envelope's date, `-` when it carries none.
fn when(date: Option<&DateTime<FixedOffset>>) -> String {
    match date {
        Some(date) => date.to_rfc3339(),
        None => "-".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_level_renders_nothing_to_add() {
        assert_eq!(render_filter(DebugLevel::None, None), "");
    }

    #[test]
    fn each_level_renders_its_own_channels() {
        assert_eq!(
            render_filter(DebugLevel::Cost, None),
            "himalaya::diag::cost=debug"
        );
        assert_eq!(
            render_filter(DebugLevel::Search, None),
            "himalaya::diag::search=debug"
        );
        assert_eq!(
            render_filter(DebugLevel::Both, None),
            "himalaya::diag::cost=debug,himalaya::diag::search=debug"
        );
    }

    #[test]
    fn a_log_level_leads_the_directives() {
        // The level every crate is held to comes first, the channels above.
        assert_eq!(
            render_filter(DebugLevel::Cost, Some(LogLevel::Warn)),
            "warn,himalaya::diag::cost=debug"
        );
        assert_eq!(
            render_filter(DebugLevel::Both, Some(LogLevel::Trace)),
            "trace,himalaya::diag::cost=debug,himalaya::diag::search=debug"
        );

        // A level without a channel is that level, spelled for `env_logger`.
        assert_eq!(
            render_filter(DebugLevel::None, Some(LogLevel::Warn)),
            "warn"
        );
        assert_eq!(render_filter(DebugLevel::None, Some(LogLevel::Off)), "off");
    }

    #[test]
    fn every_level_and_log_level_pair_composes() {
        for (level, expected) in [
            (DebugLevel::None, ""),
            (DebugLevel::Cost, ",himalaya::diag::cost=debug"),
            (DebugLevel::Search, ",himalaya::diag::search=debug"),
            (
                DebugLevel::Both,
                ",himalaya::diag::cost=debug,himalaya::diag::search=debug",
            ),
        ] {
            assert_eq!(render_filter(level, None), expected.trim_start_matches(','));
            assert_eq!(
                render_filter(level, Some(LogLevel::Info)),
                format!("info{}", expected),
            );
        }
    }

    #[test]
    fn a_value_with_whitespace_is_quoted() {
        assert_eq!(quoted("INBOX").to_string(), "INBOX");
        assert_eq!(quoted("Sent Items").to_string(), "\"Sent Items\"");
        assert_eq!(
            quoted("he said \"hi\"").to_string(),
            "\"he said \\\"hi\\\"\""
        );
        assert_eq!(
            quoted("2026-07-17T10:00:00+00:00").to_string(),
            "2026-07-17T10:00:00+00:00"
        );
    }

    #[test]
    fn a_query_renders_its_clauses() {
        let query: SearchEmailsQuery = "from alice and body \"the invoice\" order by date asc"
            .parse()
            .unwrap();

        assert_eq!(
            query_clauses(&query),
            "(from alice and body \"the invoice\") order by date asc",
        );
    }

    #[test]
    fn a_query_with_no_search_clause_renders_them_all() {
        let query: SearchEmailsQuery = "order by subject".parse().unwrap();

        // The order is reported as it parsed, which is ascending for a sorter
        // that names no direction.
        assert_eq!(query_clauses(&query), "all order by subject asc");
    }
}
