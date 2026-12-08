//! # IMAP backend
//!
//! The IMAP adapter of the shared cross-protocol client, glue over the
//! io-imap session [`ImapClient`] already wraps.
//!
//! Each method takes and returns the CLI's own [`crate::email`] types, so
//! the work here is converting between those and io-imap's wire types.

use std::{
    cmp::{Ordering, Reverse},
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    num::NonZeroU32,
    str::from_utf8,
    time::Instant,
};

use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, Duration, FixedOffset, NaiveDate, Utc};
use io_imap::{
    rfc3501::{
        append::ImapMessageAppendOptions,
        copy::{ImapCopyUid, ImapMessageCopyOptions},
        fetch::ImapMessageFetchOptions,
        search::ImapMessageSearchOptions,
        select::{ImapMailboxSelectData, ImapMailboxSelectOptions},
        store::ImapMessageStoreOptions,
    },
    rfc5256::sort::ImapMessageSortOptions,
    rfc6851::r#move::ImapMessageMoveOptions,
    types::{
        body::BodyStructure,
        core::{AString, Atom, Vec1},
        datetime::NaiveDate as ImapNaiveDate,
        envelope::Address as ImapAddress,
        extensions::sort::{SortCriterion, SortKey},
        fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName, Section},
        flag::{Flag as ImapFlag, FlagFetch, FlagNameAttribute, StoreType},
        mailbox::{ListMailbox, Mailbox as ImapMailbox},
        search::SearchKey,
        sequence::SequenceSet,
        status::{StatusDataItem, StatusDataItemName},
    },
};
use log::debug;
use mail_parser::{Message, MessageParser};
use rfc2047_decoder::{Decoder, RecoverStrategy};

use crate::{
    body::glossary,
    config::{SearchSurfaceConfig, SearchSurfaceKind, parse_retention_span},
    diag,
    email::{
        address::Address,
        envelope::{Envelope, normalize_message_id, parse_message_ids},
        flag::{Flag, FlagOp, IanaFlag},
        mailbox::{Mailbox, MailboxRole},
        search::{
            body,
            eval::{compare_with, matches_filter, sort_envelopes},
            filter::query::SearchEmailsFilterQuery,
            needs::{QueryNeeds, surface_answers},
            provenance::{
                BodyPending, CacheWindow, CacheWindows, Coverage, FolderSearched, Held, LOCAL,
                LeaveReason, MessageRef, Searched, SearchProvenance, StaleCache, StaleReason,
                SurfaceLeft,
            },
            query::SearchEmailsQuery,
            sort::query::{SearchEmailsSorter, SearchEmailsSorterKind, SearchEmailsSorterOrder},
        },
        thread::{self, Thread},
    },
    imap::{
        cache::{CachedMessage, ImapCache, MailboxState, is_bulk},
        client::{FolderWork, ImapClient},
        fetch::references_item,
    },
    shared::message::part::{self, PartRole},
};

/// The account key the cache is read under.
///
/// A cache file already belongs to one account — its name is derived from the
/// server and the username — so the rows inside it need no further
/// qualification. The column stays in the schema for a future cache that
/// holds several accounts in one file.
pub(crate) const CACHE_ACCOUNT: &str = "";

/// What probing one folder answered.
///
/// Three answers, not two. A server that says nothing about a folder is not a
/// folder holding nothing new, and answering zero for both is the promise this
/// type exists to stop making: the cache then reads as current when nothing
/// knows whether it is.
///
/// The distinction is between a folder and a connection. A folder the server
/// will not describe is that folder's business, and a read about several
/// folders reports it rather than failing. A connection that dies is the
/// command's business, and stays an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Probe {
    /// The cache reaches the newest UID the server holds.
    Current,
    /// The server holds this many messages the cache does not.
    Behind(u32),
    /// The server answered nothing usable about this folder, and this is the
    /// mechanism that stopped it: a refused command and a dead connection are
    /// both "unknown", but only one of them is worth asking again.
    Unreachable(crate::imap::link::Mechanism),
}

impl Probe {
    /// How many messages a pull would bring, zero when it would bring none.
    ///
    /// `Unreachable` answers zero because a pull is not what an unanswered
    /// folder needs; a caller that reports freshness reads the variant, not
    /// this number.
    pub fn behind(self) -> u32 {
        match self {
            Self::Current | Self::Unreachable(_) => 0,
            Self::Behind(count) => count,
        }
    }

    /// Whether the folder is known to be current.
    pub fn is_current(self) -> bool {
        matches!(self, Self::Current)
    }
}

/// What catching every folder up came to.
///
/// The two lists are kept apart because they mean different things to a
/// caller: what was brought current, and what could not be asked. Folding the
/// second into the first is how a short answer passes itself off as the
/// present state.
#[derive(Clone, Debug, Default)]
pub struct CatchUp {
    /// One entry per folder a pull brought forward, with how many it took.
    pub pulled: Vec<(String, u32)>,
    /// The folders the server would not describe.
    pub unreachable: Vec<String>,
}

impl CatchUp {
    /// Whether nothing was pulled and every folder answered.
    pub fn is_quiet(&self) -> bool {
        self.pulled.is_empty() && self.unreachable.is_empty()
    }

    /// The messages every pull took, added up.
    pub fn total_pulled(&self) -> u32 {
        self.pulled.iter().map(|(_, count)| *count).sum()
    }
}


/// How many envelopes a page holds when the caller names no size.
const DEFAULT_PAGE_SIZE: u32 = 50;

/// How many envelopes one fetch pulls when filling the cache.
///
/// A UID range spanning the whole mailbox would be one enormous response;
/// batching bounds what is held in memory at once and lets an interrupted
/// run resume from the cursor instead of starting over.
const CACHE_PULL_BATCH: u32 = 500;

/// How many newer messages a search catches the cache up on before it stops
/// and leaves the rest to be asked for. Read-only work is not licensed to
/// pull an unbounded amount of mail: past this, the answer says what it is
/// missing instead of spending it.
const CACHE_CATCH_UP_CAP: u32 = 500;

/// How many raw bytes one fetch request may carry, unless the account names
/// another. A count of messages is not a bound on anything a server or this
/// process feels: five hundred two-megabyte bodies is a gigabyte in memory,
/// and a server refusing or timing out on that request is its right.
const CACHE_PULL_BYTES: u64 = 50 * 1024 * 1024;

/// The budget one fetch request may carry, `HIMALAYA_BATCH_BYTES` overriding
/// the default when a caller meets a server that refuses or times out on a
/// request this build would otherwise consider reasonable.
///
/// An environment variable rather than a configuration key: a value written
/// into a file becomes a recommendation copied from one machine to the next,
/// and there is no universal right answer — the budget depends on the link,
/// the provider's throttling and the size of the mail.
fn batch_budget() -> u64 {
    let Ok(raw) = std::env::var("HIMALAYA_BATCH_BYTES") else {
        return CACHE_PULL_BYTES;
    };

    let trimmed = raw.trim().to_ascii_lowercase();
    let (digits, factor) = if let Some(head) = trimmed.strip_suffix("gb") {
        (head, 1024 * 1024 * 1024)
    } else if let Some(head) = trimmed.strip_suffix("mb") {
        (head, 1024 * 1024)
    } else if let Some(head) = trimmed.strip_suffix("kb") {
        (head, 1024)
    } else {
        (trimmed.as_str(), 1)
    };

    match digits.trim().parse::<u64>() {
        Ok(value) if value > 0 => value * factor,
        _ => {
            log::warn!("HIMALAYA_BATCH_BYTES names no size: `{raw}`; using the default");
            CACHE_PULL_BYTES
        }
    }
}

/// The ceiling a token's count in a mailbox may reach and still be kept as
/// a term, `imap.cache.terms-ceiling` when the account names one.
///
/// A name is odd, and a mailbox says which names are its own by holding
/// them rarely: `hwadm` in a handful of messages is a server, `the` in
/// every one of them is a word. Ten is the ceiling the change leaves as its
/// default.
pub(crate) const TERM_CEILING: u32 = 10;

/// The shortest run of hexadecimal characters read as a digest rather than
/// as one of a subject's words.
const HEX_RUN: usize = 6;

/// The shortest run of digits read as a template's variable rather than as
/// something the subject says.
///
/// A month, a day and a short sequence number are four digits or fewer and
/// are what distinguishes one message of a real series from the next: two
/// monthly payslips read `工资详情-2024年10月` and `工资详情-2024年11月`, and
/// folding both into one subject made a person's mail read as a machine's.
/// Five digits and up is an order number, a batch id or a timestamp — what a
/// template varies between two of its copies.
const DIGIT_RUN: usize = 5;

/// What one cache pass did, for the caller to print.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct CacheReport {
    /// The mailbox that was cached.
    pub mailbox: String,
    /// The `UIDVALIDITY` the cached rows belong to.
    pub uidvalidity: u32,
    /// How many envelopes this pass pulled.
    pub pulled: u32,
    /// The highest UID the cache now holds.
    pub max_pulled_uid: u32,
    /// Whether the cache covers the whole mailbox, a search only answering
    /// from it when it does.
    pub complete: bool,
    /// The window the pull applied, absent when it was unbounded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<NaiveDate>,
    /// Set when a bounded listing came back empty on a mailbox that is not:
    /// the server ignored the bound, or cannot express one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl std::fmt::Display for CacheReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: pulled {} envelope(s) up to UID {}, UIDVALIDITY {}",
            self.mailbox, self.pulled, self.max_pulled_uid, self.uidvalidity
        )?;
        if let Some(since) = self.since {
            write!(f, ", since {since}")?;
        }
        if !self.complete {
            write!(f, " — incomplete, run it again to continue")?;
        }
        if let Some(warning) = &self.warning {
            write!(f, "\n  warning: {warning}")?;
        }
        Ok(())
    }
}

/// One message offered to the automaton, already named and already dated.
///
/// The caller decides *which* messages, never *in what order*: order is what
/// makes a block's stated range true, so it belongs to the one place that writes
/// blocks.
#[derive(Clone, Debug)]
pub struct SamEntry {
    pub folder: String,
    pub uid: u32,
    pub date: String,
    pub subject: String,
}

/// What a rebuild of the automaton did.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct SamRebuildReport {
    /// The messages the blocks hold.
    pub documents: u32,
    /// The blocks written.
    pub blocks: usize,
    /// The text the blocks hold, in bytes.
    pub bytes: u64,
    /// The earliest and latest `Date:` the blocks cover.
    pub from: String,
    pub to: String,
    /// Messages the server offered whose body could not be read.
    pub unreadable: u32,
}

impl std::fmt::Display for SamRebuildReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sam: {} document(s) in {} block(s), {} bytes, {} .. {}",
            self.documents, self.blocks, self.bytes, self.from, self.to,
        )?;
        if self.unreadable > 0 {
            write!(
                f,
                "\n  {} message(s) could not be read and were skipped",
                self.unreadable
            )?;
        }
        Ok(())
    }
}

/// What a result is ranked by when the query names no order: how many of
/// the query's own terms the message holds, most first, then whether its
/// sender is a machine.
type Rank = (std::cmp::Reverse<u32>, bool);

/// What one term-indexing pass did, for the caller to print.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct TermReport {
    /// The mailbox that was indexed.
    pub mailbox: String,
    /// The `UIDVALIDITY` the indexed rows belong to.
    pub uidvalidity: u32,
    /// How many messages this pass read a body of.
    pub indexed: u32,
    /// How many messages it left out as a machine's mail.
    pub bulk_skipped: u32,
    /// How many messages it could not read for want of a body.
    ///
    /// A mail whose body the cache does not hold says nothing yet, and a pass
    /// that swallowed the count could not be told from one that indexed
    /// everything.
    pub no_raw: u32,
    /// How many messages a body of which would not parse.
    pub unparsable: u32,
    /// The UIDs behind `unparsable`, so a body this tool refuses can be
    /// looked at rather than only counted.
    pub unparsable_uids: Vec<u32>,
    /// How many `(message, term)` pairs it kept.
    pub terms: u32,
    /// How many distinct terms those pairs hold.
    pub distinct_terms: u32,
}

impl std::fmt::Display for TermReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: indexed {} message(s), skipped {} bulk, {} without a body, {} unreadable, \
             kept {} term(s) over {} distinct, UIDVALIDITY {}",
            self.mailbox,
            self.indexed,
            self.bulk_skipped,
            self.no_raw,
            self.unparsable,
            self.terms,
            self.distinct_terms,
            self.uidvalidity
        )?;

        if !self.unparsable_uids.is_empty() {
            let named: Vec<String> = self
                .unparsable_uids
                .iter()
                .take(8)
                .map(u32::to_string)
                .collect();
            write!(
                f,
                " (unreadable UIDs: {}{})",
                named.join(", "),
                if self.unparsable_uids.len() > named.len() {
                    ", …"
                } else {
                    ""
                }
            )?;
        }

        Ok(())
    }
}

/// What one thread pass did, for the caller to print.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ThreadReport {
    /// How many cached messages the pass placed.
    pub messages: u32,
    /// How many conversations they form.
    pub threads: u32,
    /// How long the whole pass took.
    pub elapsed_ms: u64,
}

impl std::fmt::Display for ThreadReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} message(s) placed in {} thread(s), in {:.1}s",
            self.messages,
            self.threads,
            self.elapsed_ms as f64 / 1000.0,
        )
    }
}

/// What one forget pass dropped, for the caller to print.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ForgetReport {
    /// How many bodies were dropped.
    pub forgotten: u32,
    /// The span the bodies were dropped past, absent when it named no span
    /// to forget past.
    pub days: Option<u32>,
    /// The pull span the drop was also bounded by, absent when the account
    /// pulls everything — in which case nothing is outside the window and
    /// nothing is forgotten.
    pub pull_days: Option<u32>,
}

impl std::fmt::Display for ForgetReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.days, self.pull_days) {
            (None, _) => write!(f, "forgot no body: `forever` keeps every one of them"),
            (Some(_), None) => write!(
                f,
                "forgot no body: the pull span is `forever`, so nothing is outside it"
            ),
            (Some(days), Some(pull)) => write!(
                f,
                "forgot {} body(ies) nothing referenced for more than {days} day(s) \
                 and sent more than {pull} day(s) ago",
                self.forgotten
            ),
        }
    }
}

impl ImapClient {
    /// Lists every selectable mailbox, following each with a `STATUS`
    /// when counts were asked for.
    pub fn list_mailboxes(&mut self, with_counts: bool) -> Result<Vec<Mailbox>> {
        let reference: ImapMailbox<'static> = ""
            .try_into()
            .map_err(|_| anyhow!("Invalid IMAP list reference"))?;
        let pattern: ListMailbox<'static> = "*"
            .try_into()
            .map_err(|_| anyhow!("Invalid IMAP list pattern"))?;

        let rows = self.list(reference, pattern)?;

        let mut mailboxes: Vec<Mailbox> = rows
            .into_iter()
            .filter(is_selectable)
            .map(mailbox_from)
            .collect();

        if with_counts {
            for mailbox in &mut mailboxes {
                let mbox = parse_mailbox(&mailbox.id)?;
                let items = self.status(
                    mbox,
                    vec![StatusDataItemName::Messages, StatusDataItemName::Unseen].into(),
                )?;
                apply_status(mailbox, items);
            }
        }

        Ok(mailboxes)
    }

    /// Lists envelopes most recent first, the whole mailbox when neither
    /// page nor page size is given.
    pub fn list_envelopes(
        &mut self,
        mailbox: &str,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
    ) -> Result<Vec<Envelope>> {
        let mbox = parse_mailbox(mailbox)?;
        let select = self.select(mbox, ImapMailboxSelectOptions::default())?;
        let exists = select.exists.unwrap_or(0);

        let Some(window) = compute_window(exists, page, page_size) else {
            return Ok(Vec::new());
        };
        let sequence_set: SequenceSet = window
            .as_str()
            .try_into()
            .map_err(|_| anyhow!("Invalid IMAP sequence-set window `{window}`"))?;

        let data = self.fetch(
            sequence_set,
            build_item_names(with_attachment, false),
            ImapMessageFetchOptions::default(),
        )?;

        let envelopes = data
            .into_iter()
            .rev()
            .map(|(seq, items)| envelope_from(seq.get(), items.into_inner()))
            .collect();

        Ok(envelopes)
    }

    /// Searches a mailbox with the shared query, or, where the caller names
    /// none, every mailbox the account holds.
    ///
    /// A search is answered for the account: `-f/--folder` narrows it where
    /// a caller names one rather than being what scopes it.
    ///
    /// Who answers is the account's declared surfaces and its mode deciding:
    /// each surface is offered only what it declares itself able to answer,
    /// in declaration order, and the mode — overridable per query — says
    /// whether the local cache takes part before the surfaces, after them,
    /// or never. An account declaring no surfaces keeps the implicit order
    /// this has always had: the cache where it covers, the server where it
    /// does not.
    ///
    /// `by_thread` draws the conversations instead of the dates: the hits of
    /// one conversation together, the conversations by what each of them
    /// holds most recently.
    ///
    /// What was decided is published as the search's provenance —
    /// [`ImapClient::search_provenance`] reads it back — and said on the
    /// search channel: the surface that answered, the reason each other one
    /// was left, and what a local answer covers.
    #[allow(clippy::too_many_arguments)]
    pub fn search_envelopes(
        &mut self,
        mailbox: Option<&str>,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
        refresh: bool,
    ) -> Result<Vec<Envelope>> {
        let context = self.search_context.clone();
        let mut provenance = Provenance::new();
        self.last_pending = None;

        let envelopes = if context.surfaces.is_empty() {
            self.search_envelopes_undeclared(
                mailbox,
                query,
                page,
                page_size,
                with_attachment,
                by_thread,
                refresh,
                &mut provenance,
            )?
        } else {
            let needs = QueryNeeds::of(query);
            self.search_envelopes_routed(
                mailbox,
                query,
                page,
                page_size,
                with_attachment,
                by_thread,
                refresh,
                &needs,
                &context.surfaces,
                &mut provenance,
            )?
        };

        let mut provenance = provenance.finish();
        provenance.pending = self.last_pending.take();
        diag::search!("op=answer {provenance}");
        self.last_search = Some(provenance);
        diag::search_results(&envelopes);

        Ok(envelopes)
    }

    /// The search as it ran before any surface was declared: a named
    /// mailbox is answered from its own cache where the cache covers it,
    /// and from the server otherwise — where a UID `SORT`, or its
    /// client-side fallback, is constrained by the translated query,
    /// paginated, then fetched and reordered back into the order the sort
    /// gave.
    ///
    /// An account declaring no surfaces answers exactly this way: the
    /// declaration is the contract, and what an undeclared server can
    /// answer is unknown, so the cache's own coverage stays the only test.
    fn search_envelopes_undeclared(
        &mut self,
        mailbox: Option<&str>,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
        refresh: bool,
        provenance: &mut Provenance,
    ) -> Result<Vec<Envelope>> {
        let Some(mailbox) = mailbox else {
            return self.search_account_envelopes(
                query,
                page,
                page_size,
                with_attachment,
                by_thread,
                refresh,
                provenance,
            );
        };

        // NOTE: without `--refresh` a search answers from the cache and
        // nothing else: no SELECT, no probe, no pull. A folder the cache does
        // not cover says so instead of spending a round trip.
        if !refresh {
            let reach = page
                .unwrap_or(1)
                .max(1)
                .saturating_mul(page_size.unwrap_or(DEFAULT_PAGE_SIZE)) as usize;
            let limit = (!by_thread && default_date_order(query)).then_some(reach);

            let state = self
                .cache()
                .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox));
            let Some(state) = state else {
                provenance.stale(StaleCache {
                    missing: 0,
                    reason: StaleReason::Uncovered,
                    hint: Some("search --refresh".to_owned()),
                });
                provenance.answered(LOCAL);
                return Ok(Vec::new());
            };

            let Some(hits) =
                self.search_mailbox_cached(mailbox, state.uidvalidity, query, limit, None)?
            else {
                provenance.stale(StaleCache {
                    missing: 0,
                    reason: StaleReason::Uncovered,
                    hint: Some("search --refresh".to_owned()),
                });
                provenance.answered(LOCAL);
                return Ok(Vec::new());
            };

            provenance.cache_consulted = true;
            if let Some(cache) = self.cache() {
                provenance.cover(cache.coverage(CACHE_ACCOUNT, mailbox));
            }
            provenance.answered(LOCAL);

            let hits = order_hits(hits, query.and_then(|q| q.sort.as_deref()), by_thread);
            let messages: Vec<MessageRef> = hits.iter().map(MessageRef::of).collect();
            let total = hits.len();
            let more = limit.is_some_and(|limit| total >= limit);
            let page_hits = page_envelopes(hits, page, page_size);
            let work = self.last_work.clone();
            provenance.searched(Searched {
                folders: vec![FolderSearched {
                    name: mailbox.to_owned(),
                    available: work.available,
                    scanned: work.scanned,
                    since: local_time(work.since),
                    until: local_time(work.until),
                    hits: total as u32,
                    messages,
                }],
                scanned: work.scanned,
                hits: total as u32,
                returned: page_hits.len() as u32,
                more,
            });
            return Ok(page_hits);
        }

        let mbox = parse_mailbox(mailbox)?;
        let select = self.select(mbox, ImapMailboxSelectOptions::default())?;
        if select.exists.unwrap_or(0) == 0 {
            provenance.server_asked = true;
            provenance.answered("imap");
            return Ok(Vec::new());
        }

        // A cache that covers the mailbox answers without asking the server,
        // which is the only way a text clause is answered at all on a
        // provider whose SEARCH returns an empty set for one. It is checked
        // against the server's `UIDNEXT` first: a pull ends at some instant,
        // and mail arriving after it is mail the cache does not hold.
        let reach = page
            .unwrap_or(1)
            .max(1)
            .saturating_mul(page_size.unwrap_or(DEFAULT_PAGE_SIZE)) as usize;
        let limit = (!by_thread && default_date_order(query)).then_some(reach);

        if let Some(uid_validity) = select.uid_validity.map(NonZeroU32::get) {
            let state = self
                .cache()
                .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox));
            let freshness = match &state {
                Some(state) if state.uidvalidity == uid_validity => self.reconcile_cache(
                    mailbox,
                    state,
                    select.uid_next.map(NonZeroU32::get),
                    true,
                ),
                _ => Freshness::Current,
            };

            if let Some(hits) =
                self.search_mailbox_cached(mailbox, uid_validity, query, limit, None)?
            {
                provenance.cache_consulted = true;
                if let Some(cache) = self.cache() {
                    provenance.cover(cache.coverage(CACHE_ACCOUNT, mailbox));
                }
                provenance.answered(LOCAL);
                record_stale(provenance, freshness, mailbox);

                let hits = order_hits(hits, query.and_then(|q| q.sort.as_deref()), by_thread);
                let messages: Vec<MessageRef> = hits.iter().map(MessageRef::of).collect();
                let total = hits.len();
                let more = limit.is_some_and(|limit| total >= limit);
                let page_hits = page_envelopes(hits, page, page_size);
                let work = self.last_work.clone();
                provenance.searched(Searched {
                    folders: vec![FolderSearched {
                        name: mailbox.to_owned(),
                        available: work.available,
                        scanned: work.scanned,
                        since: local_time(work.since),
                        until: local_time(work.until),
                        hits: total as u32,
                        messages,
                    }],
                    scanned: work.scanned,
                    hits: total as u32,
                    returned: page_hits.len() as u32,
                    more,
                });
                return Ok(page_hits);
            }

            // The cache is not complete, but what it holds still answers
            // better than a server that may answer a text clause with an
            // empty set it cannot be distinguished from "no match".
            if !matches!(freshness, Freshness::Current)
                && let Some(hits) =
                    self.search_mailbox_held(mailbox, uid_validity, query, false, limit, None)?
            {
                provenance.cache_consulted = true;
                if let Some(cache) = self.cache() {
                    provenance.cover(cache.coverage(CACHE_ACCOUNT, mailbox));
                }
                provenance.answered(LOCAL);
                record_stale(provenance, freshness, mailbox);

                let hits = order_hits(hits, query.and_then(|q| q.sort.as_deref()), by_thread);
                let messages: Vec<MessageRef> = hits.iter().map(MessageRef::of).collect();
                let total = hits.len();
                let more = limit.is_some_and(|limit| total >= limit);
                let page_hits = page_envelopes(hits, page, page_size);
                let work = self.last_work.clone();
                provenance.searched(Searched {
                    folders: vec![FolderSearched {
                        name: mailbox.to_owned(),
                        available: work.available,
                        scanned: work.scanned,
                        since: local_time(work.since),
                        until: local_time(work.until),
                        hits: total as u32,
                        messages,
                    }],
                    scanned: work.scanned,
                    hits: total as u32,
                    returned: page_hits.len() as u32,
                    more,
                });
                return Ok(page_hits);
            }
        }

        provenance.server_asked = true;
        provenance.answered("imap");
        let envelopes =
            self.search_mailbox_server(&select, query, page, page_size, with_attachment)?;
        let returned = envelopes.len() as u32;
        let messages: Vec<MessageRef> = envelopes.iter().map(MessageRef::of).collect();
        let work = self.last_work.clone();
        provenance.searched(Searched {
            folders: vec![FolderSearched {
                name: mailbox.to_owned(),
                available: work.available,
                scanned: work.scanned,
                since: local_time(work.since),
                until: local_time(work.until),
                hits: returned,
                messages,
            }],
            scanned: work.scanned,
            hits: returned,
            returned,
            more: false,
        });
        Ok(envelopes)
    }

    /// Answers a `body` clause from the automaton over the newest mail.
    ///
    /// The first of the four layers, and the only one that can answer a pattern
    /// shorter than three characters. `None` means it cannot speak to this
    /// query — no blocks, no body clause, or no block holding the pattern — and
    /// the layers under it are asked instead.
    ///
    /// `Some` is an answer made inside the window the blocks cover: nothing
    /// older exists as far as this layer knows, and the provenance says so.
    fn search_sam(
        &mut self,
        query: Option<&SearchEmailsQuery>,
    ) -> (
        Option<Vec<(String, u32)>>,
        Option<(chrono::NaiveDate, chrono::NaiveDate)>,
    ) {
        // NOTE: the automaton is opened on this path alone: it is the one that
        // matches text, and opening it reads hundreds of megabytes off disk.
        let Some(pattern) = query
            .and_then(|query| query.filter.as_ref())
            .map(|filter| crate::email::search::body::relax(filter).0)
            .and_then(|terms| terms.into_iter().next())
        else {
            return (None, None);
        };

        // NOTE: 索引把 ASCII 折成小写，查询也折一次，两边才在同一个字母表上。
        let pattern = pattern.to_ascii_lowercase();

        let Some(store) = self.sam_store() else {
            eprintln!("sam: no block loaded for this account");
            return (None, None);
        };

        // NOTE: 命中仍然可信：块里确实有这些邮件。未命中不再声称“覆盖的那段
        // 没有”——逐批追加的块不保证窗口连续（补洞、乱序到达都会打松它），
        // 据它跳过区间就会漏答。未命中一律交回 trigram 索引与逐封匹配。
        let hits = store.search(pattern.as_bytes());
        eprintln!("sam: pattern={pattern:?} hits={}", hits.len());

        if hits.is_empty() {
            return (None, None);
        }

        // NOTE: 自动机只回答“哪些邮件含这个串”，每一条是一个 `(文件夹, UID)`。
        // 它不认文件夹、不排序、不截断，也不读信封 —— 按 `-f` 收窄、回查信封、
        // 排序、取一页，都是搜索层的事。
        (Some(hits), None)
    }

    /// Reads back the envelopes the automaton named.
    ///
    /// The scope narrows which folders take part — the automaton never did. A
    /// folder's messages are read under that folder's own `UIDVALIDITY`, a UID
    /// meaning nothing outside it.
    fn read_sam_hits(
        &mut self,
        scope: Option<&str>,
        hits: Vec<(String, u32)>,
        query: Option<&SearchEmailsQuery>,
    ) -> Vec<Envelope> {
        let mut wanted: std::collections::HashMap<String, HashSet<u32>> =
            std::collections::HashMap::new();

        for (folder, uid) in hits {
            if let Some(scope) = scope
                && !folder.eq_ignore_ascii_case(scope)
            {
                continue;
            }

            wanted.entry(folder.to_lowercase()).or_default().insert(uid);
        }

        let Some(cache) = self.cache() else {
            return Vec::new();
        };

        let mut envelopes: Vec<Envelope> = Vec::new();

        for (folder, uids) in &wanted {
            let Some(uid_validity) = cache
                .mailbox_state(CACHE_ACCOUNT, folder.as_str())
                .map(|state| state.uidvalidity)
            else {
                continue;
            };

            envelopes.extend(
                cache
                    .read_envelopes_without_bodies(CACHE_ACCOUNT, folder.as_str(), uid_validity)
                    .into_iter()
                    .filter(|message| uids.contains(&message.uid))
                    .map(|message| message.envelope),
            );
        }

        // NOTE: 自动机把 body 和 subject 拼在同一个块里，它答得出“这块有没有这个
        // 串”，答不出“串落在哪个字段”。所以 `subject` 条件复验一次：命中的那封
        // 自己的主题必须真的含这个串，否则“正文提到工单号”的邮件会被当成“主题
        // 就是工单号”。
        if let Some(pattern) = query
            .and_then(|query| query.filter.as_ref())
            .and_then(subject_pattern)
        {
            let pattern = pattern.to_lowercase();

            envelopes.retain(|envelope| envelope.subject.to_lowercase().contains(&pattern));
        }

        envelopes
    }

    /// The search as the account's declared surfaces decide it: each one
    /// is offered only what it declares itself able to answer, in
    /// declaration order, and the local cache answers what no surface can.
    #[allow(clippy::too_many_arguments)]
    fn search_envelopes_routed(
        &mut self,
        mailbox: Option<&str>,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
        refresh: bool,
        needs: &QueryNeeds,
        surfaces: &[SearchSurfaceConfig],
        provenance: &mut Provenance,
    ) -> Result<Vec<Envelope>> {
        // NOTE: the cache is brought current before it is read. Every layer below
        // answers from what the last pull left, and a search that does not check
        // first answers for the past while calling itself an answer — the same
        // check the undeclared path has always made, missing here because this
        // path was written for declared surfaces rather than for a cache.
        if refresh {
            match mailbox {
            Some(name) => {
                match self.probe(name)? {
                    Probe::Behind(_) => {
                        // NOTE: a failed pull is answered from the cache rather
                        // than raised: the folder is named as unconfirmed and
                        // the other folders still answer.
                        if let Err(err) = self.catch_up(name) {
                            let mechanism = crate::imap::link::classify_anyhow(&err);
                            record_stale(
                                provenance,
                                Freshness::Stale {
                                    missing: 0,
                                    reason: stale_reason_of(mechanism),
                                },
                                name,
                            );
                        }
                    }
                    Probe::Current => {}
                    // NOTE: the folder is reported as unconfirmed rather than
                    // failing the search: one folder's silence is not the
                    // query's failure, but it is also not a current answer.
                    Probe::Unreachable(mechanism) => record_stale(
                        provenance,
                        Freshness::Stale {
                            missing: 0,
                            reason: stale_reason_of(mechanism),
                        },
                        name,
                    ),
                }
            }
            None => {
                let caught = self.catch_up_all()?;
                for name in &caught.unreachable {
                    record_stale(
                        provenance,
                        Freshness::Stale {
                            missing: 0,
                            reason: StaleReason::Unreachable,
                        },
                        name,
                    );
                }
            }
            }
        }

        // NOTE: 自动机先问，而且只对 body 子句：它持有最新的纯文本，按模式长度
        // 而不是文本长度回答。它没命中时说的不是“没有”，而是“我覆盖的那段时间
        // 里没有”—— 那段区间被记下来，下面的逐封匹配可以整段跳过。
        // NOTE: 一个账号一套自动机，所以问它不问范围：命中回来之后由搜索层按
        // `-f` 收窄，再由它排序、取一页。自动机不排序、不截断。
        let (answer, absent_window) = self.search_sam(query);

        if let Some(hits) = answer {
            let envelopes = self.read_sam_hits(mailbox, hits, query);

            if !envelopes.is_empty() {
                provenance.cache_consulted = true;
                provenance.answered("sam");
                return Ok(page_envelopes(
                    order_hits(
                        envelopes
                            .into_iter()
                            .map(|envelope| (Rank::default(), envelope))
                            .collect(),
                        query.and_then(|query| query.sort.as_deref()),
                        by_thread,
                    ),
                    page,
                    page_size,
                ));
            }
        }

        let mut cache_asked = false;
        // The cache is asked second, and asked without fetching: a search is
        // not a reason to pull megabytes, so what the local index and the local
        // envelopes answer is what this layer can answer. Anything it cannot is
        // left to the surfaces below.
        if let Ok(mut envelopes) = self.search_cache(
            mailbox,
            query,
            page,
            page_size,
            by_thread,
            false,
            absent_window,
            provenance,
        ) {
            cache_asked = true;
            // NOTE: 自动机覆盖的那段时间已经问过了，而且答的是“没有”。留着这些
            // 候选只会让逐封匹配重扫一遍已知为空的区间 —— 那正是 claim 要省的时间。
            if let Some((from, to)) = absent_window {
                envelopes.retain(|envelope| match envelope.date {
                    Some(date) => {
                        let day = date.date_naive();
                        day < from || day > to
                    }
                    None => true,
                });
            }

            if !envelopes.is_empty() {
                return Ok(envelopes);
            }
        }

        for surface in surfaces {
            // A surface this binary speaks no protocol of is declared for
            // the day a backend implements it: until then it is absent
            // rather than asked.
            if surface.kind != SearchSurfaceKind::Imap {
                provenance.leave(surface, LeaveReason::Absent);
                continue;
            }
            // The declaration is the only judgement of a surface: a query
            // it does not declare itself able to answer is never offered to
            // it — the empty set a Feishu IMAP answers a keyword clause
            // with being indistinguishable from no match.
            if !surface_answers(surface, needs) {
                provenance.leave(surface, LeaveReason::Unsupported);
                continue;
            }

            provenance.server_asked = true;
            match self.search_server(mailbox, query, page, page_size, with_attachment, by_thread) {
                Ok(envelopes) => {
                    provenance.answered(&surface.name.clone());
                    return Ok(envelopes);
                }
                Err(err) => {
                    provenance.leave(surface, leave_reason_of(&err));
                }
            }
        }

        // Nothing answered locally and no surface would: the cache answers
        // last, this time allowed to fetch a body the retention span dropped.
        // A cache already asked and found empty is not asked a second time
        // unless a body clause could fetch something back.
        if cache_asked && !has_body_clause(query.and_then(|query| query.filter.as_ref())) {
            return Ok(Vec::new());
        }
        self.search_cache(mailbox, query, page, page_size, by_thread, true, absent_window, provenance)
    }

    /// Asks the server for the search: the one named mailbox, or every
    /// mailbox the account holds drawn together into one page.
    fn search_server(
        &mut self,
        mailbox: Option<&str>,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
    ) -> Result<Vec<Envelope>> {
        let Some(mailbox) = mailbox else {
            return self.search_account_server(query, page, page_size, with_attachment, by_thread);
        };

        let mbox = parse_mailbox(mailbox)?;
        let select = self.select(mbox, ImapMailboxSelectOptions::default())?;
        self.search_mailbox_server(&select, query, page, page_size, with_attachment)
    }

    /// Every mailbox asked of the server, the hits ordered together and
    /// one page taken — the account half of [`Self::search_server`].
    ///
    /// Each mailbox is asked for the first `page × page_size` hits only:
    /// what a mailbox holds beyond that prefix is behind as many hits of
    /// its own, which are ahead of it in the account too.
    fn search_account_server(
        &mut self,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
    ) -> Result<Vec<Envelope>> {
        let reach = page
            .unwrap_or(1)
            .max(1)
            .saturating_mul(page_size.unwrap_or(DEFAULT_PAGE_SIZE));

        let mut hits: Vec<(Rank, Envelope)> = Vec::new();
        for mailbox in self.list_mailboxes(false)? {
            let Ok(mbox) = parse_mailbox(&mailbox.id) else {
                continue;
            };

            let select = self.select(mbox, ImapMailboxSelectOptions::default())?;
            let envelopes =
                self.search_mailbox_server(&select, query, Some(1), Some(reach), with_attachment)?;
            hits.extend(
                envelopes
                    .into_iter()
                    .map(|envelope| (Rank::default(), envelope)),
            );
        }

        Ok(page_envelopes(
            order_hits(hits, query.and_then(|q| q.sort.as_deref()), by_thread),
            page,
            page_size,
        ))
    }

    /// Answers the search from the cache as it stands: complete or not,
    /// what it holds is what answers, and the coverage reported with the
    /// answer is computed from its rows rather than from what a pull was
    /// asked to hold.
    ///
    /// `fill_bodies` is whether a body clause may fetch back from the
    /// server the bodies the cache dropped: under `local-first` no server
    /// is asked, and a body never pulled is a miss rather than a fetch.
    fn search_cache(
        &mut self,
        mailbox: Option<&str>,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        by_thread: bool,
        fill_bodies: bool,
        skip: Option<(chrono::NaiveDate, chrono::NaiveDate)>,
        provenance: &mut Provenance,
    ) -> Result<Vec<Envelope>> {
        provenance.cache_consulted = true;

        // The rows are read under the cache's own UIDVALIDITY: a search
        // answered locally asks no server, so it cannot know the server's,
        // and the coverage says when the cache last knew.
        let mailboxes: Vec<(String, u32)> = match mailbox {
            Some(mailbox) => self
                .cache()
                .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
                .map(|state| vec![(mailbox.to_string(), state.uidvalidity)])
                .unwrap_or_default(),
            None => self
                .cache()
                .map(|cache| {
                    cache
                        .mailbox_states(CACHE_ACCOUNT)
                        .into_iter()
                        .map(|(mailbox, state)| (mailbox, state.uidvalidity))
                        .collect()
                })
                .unwrap_or_default(),
        };

        let mut hits: Vec<(Rank, Envelope)> = Vec::new();
        let reach = page
            .unwrap_or(1)
            .max(1)
            .saturating_mul(page_size.unwrap_or(DEFAULT_PAGE_SIZE)) as usize;
        let limit = (!by_thread && default_date_order(query)).then_some(reach);
        for (one, uid_validity) in &mailboxes {
            if let Some(mailbox_hits) =
                self.search_mailbox_held(one, *uid_validity, query, fill_bodies, limit, skip)?
            {
                if let Some(cache) = self.cache() {
                    provenance.cover(cache.coverage(CACHE_ACCOUNT, one));
                }
                hits.extend(mailbox_hits);
            }
        }

        if let Some(cache) = self.cache() {
            let mut retention = CacheWindow::default();
            let mut pull = CacheWindow::default();
            let mut held = Held::default();

            for (one, _) in &mailboxes {
                let bodies = cache.body_coverage(CACHE_ACCOUNT, one);
                let envelopes = cache.coverage(CACHE_ACCOUNT, one);
                widen(&mut retention, bodies.since, bodies.until);
                widen(&mut pull, envelopes.since, envelopes.until);
                held.messages += cache.count_messages(CACHE_ACCOUNT, one);
                held.mailboxes += 1;
            }

            provenance.windows(CacheWindows {
                retention,
                pull,
                held,
                hint: Some(cache_hint(mailbox)),
            });
        }

        provenance.answered(LOCAL);
        Ok(page_envelopes(
            order_hits(hits, query.and_then(|q| q.sort.as_deref()), by_thread),
            page,
            page_size,
        ))
    }

    /// Answers one mailbox's search from what the cache holds of it,
    /// partial or complete — the routed sibling of
    /// [`Self::search_mailbox_cached`], which declines anything short of a
    /// covered mailbox because it cannot say what it covers; this one says.
    ///
    /// The evaluation is the same either way: the shared `matches_filter`
    /// over the cached envelopes, the query's terms as a rank, each hit
    /// carrying the conversation the cache places it in.
    fn search_mailbox_held(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        query: Option<&SearchEmailsQuery>,
        fill_bodies: bool,
        limit: Option<usize>,
        skip: Option<(chrono::NaiveDate, chrono::NaiveDate)>,
    ) -> Result<Option<Vec<(Rank, Envelope)>>> {
        let Some(cache) = self.cache() else {
            cache_declines(mailbox, "cache-absent");
            return Ok(None);
        };
        if cache.mailbox_state(CACHE_ACCOUNT, mailbox).is_none() {
            cache_declines(mailbox, "cache-absent");
            return Ok(None);
        }

        let filter = query.and_then(|q| q.filter.as_ref());
        if filter.is_some_and(|filter| has_body_clause(Some(filter))) {
            let filter = filter.expect("a body clause is a filter");

            return self.search_mailbox_cached_by_body(
                mailbox,
                uid_validity,
                filter,
                query,
                fill_bodies,
                skip,
            );
        }

        let span = diag::Span::new();
        // The index names the candidates before any envelope is read: a
        // `subject`, `from` or `to` clause the header index can answer narrows
        // the read to its uids. A filter it cannot answer leaves the whole
        // mailbox to the matcher, as before.
        let narrowed = indexed_candidates(filter, cache, mailbox, uid_validity);

        let mut cached = match narrowed.as_ref() {
            Some(uids) if uids.is_empty() => Vec::new(),
            Some(uids) => {
                let uids: Vec<u32> = uids.iter().copied().collect();
                cache.read_envelopes_by_uids(CACHE_ACCOUNT, mailbox, uid_validity, &uids)
            }
            None => cache.read_envelopes_without_bodies(CACHE_ACCOUNT, mailbox, uid_validity),
        };
        // Newest first: the answer is ordered by `Date:`, so a search that will
        // keep only its head should walk that order rather than the arrival
        // one. The two agree most of the time, and disagree exactly when a
        // sender's clock or timezone puts a message out of arrival order.
        cached.sort_by(|left, right| {
            right
                .envelope
                .date
                .cmp(&left.envelope.date)
                .then_with(|| right.uid.cmp(&left.uid))
        });
        let candidates = match narrowed.as_ref() {
            Some(uids) => uids.len(),
            None => cached.len(),
        };

        // A `Date:`-ordered answer can stop as soon as it holds what the page
        // asks for. A caller asking another order needs the whole set before it
        // sorts, which is why it passes no limit.
        let early = limit;

        let mut envelopes: Vec<Envelope> = Vec::new();
        let mut scanned = 0u32;
        let mut since: Option<DateTime<FixedOffset>> = None;
        let mut until: Option<DateTime<FixedOffset>> = None;
        for cached in cached {

            // NOTE: 自动机覆盖并否定的那段不在这里重扫。
            if inside_span(cached.envelope.date, skip) {
                continue;
            }
            scanned += 1;
            if let Some(date) = cached.envelope.date {
                since = Some(since.map_or(date, |seen| seen.min(date)));
                until = Some(until.map_or(date, |seen| seen.max(date)));
            }
            if let Some(uids) = &narrowed
                && !uids.contains(&cached.uid)
            {
                continue;
            }
            if let Some(filter) = filter {
                let raw = cached.raw.as_deref().unwrap_or_default();
                if !matches_filter(&cached.envelope, raw, filter) {
                    continue;
                }
            }
            envelopes.push(cached.envelope);
            if let Some(limit) = early
                && envelopes.len() >= limit
            {
                break;
            }
        }

        // NOTE: a thread row and a term hit say something about an answer, so
        // an empty answer derives neither. A mailbox's worth of thread rows is
        // not what a search that finds nothing should pay for.
        let mut hits: HashMap<u32, u32> = HashMap::new();
        let mut bulk: HashMap<String, bool> = HashMap::new();
        if !envelopes.is_empty() {
            let threads = cache.read_threads(CACHE_ACCOUNT, mailbox, uid_validity);
            place_threads(&mut envelopes, &threads);

            // What the query names, in the mailbox's own terms: a query whose
            // text is a term ranks the messages holding it ahead of the messages
            // merely matching the same letters.
            hits = term_hits(&query_terms(filter), cache, mailbox);
            bulk = bulk_senders(&envelopes, cache);
        }

        diag::cost!(
            "op=eval kind={} mailbox={} candidates={candidates} hits={} elapsed_ms={}",
            if narrowed.is_some() {
                "postings"
            } else {
                "substring"
            },
            diag::quoted(mailbox),
            envelopes.len(),
            span.close(diag::Spent::Local),
        );
        diag::search!(
            "op=surface surface=cache reason=cache-held mailbox={} candidates={candidates} hits={}",
            diag::quoted(mailbox),
            envelopes.len(),
        );

        self.last_work = FolderWork {
            available: candidates as u32,
            scanned,
            since,
            until,
        };

        Ok(Some(
            envelopes
                .into_iter()
                .map(|envelope| (rank_of(&envelope, &hits, &bulk), envelope))
                .collect(),
        ))
    }

    /// Searches every mailbox the account holds, one at a time, and answers
    /// the page they draw together.
    ///
    /// Each mailbox is answered by whatever can answer for it: the cache
    /// where its pass covered the mailbox, the server where it did not —
    /// IMAP's `SEARCH` being spoken inside one selected mailbox, that is the
    /// only way an answer can be asked of a server at all. A mailbox the
    /// cache answers costs no round trip, and one it cannot is asked of the
    /// server rather than dropped: a search covers the account, and a
    /// mailbox it silently skipped is a wrong answer.
    ///
    /// A page is the account's, so the hits are ordered together and one
    /// page taken from them. Each mailbox of the server is asked for the
    /// first `page × page_size` hits only: what a mailbox holds beyond that
    /// prefix is behind as many hits of its own, which are ahead of it in
    /// the account too.
    fn search_account_envelopes(
        &mut self,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
        refresh: bool,
        provenance: &mut Provenance,
    ) -> Result<Vec<Envelope>> {
        let reach = page
            .unwrap_or(1)
            .max(1)
            .saturating_mul(page_size.unwrap_or(DEFAULT_PAGE_SIZE));
        let limit = (!by_thread && default_date_order(query)).then_some(reach as usize);

        // NOTE: 自动机是账号级的，账号级搜索也先问它。命中回来就是全部候选，
        // 排序和取一页由这里做，它只回答“哪些邮件含这个串”。未命中时它说的
        // 是“覆盖的那段时间里没有”，那段由下一个 change 用来跳过逐封匹配。
        let (answer, absent_window) = self.search_sam(query);

        if let Some(hits) = answer {
            let envelopes = self.read_sam_hits(None, hits, query);

            if !envelopes.is_empty() {
                provenance.cache_consulted = true;
                provenance.answered("sam");
                return Ok(page_envelopes(
                    order_hits(
                        envelopes
                            .into_iter()
                            .map(|envelope| (Rank::default(), envelope))
                            .collect(),
                        query.and_then(|query| query.sort.as_deref()),
                        by_thread,
                    ),
                    page,
                    page_size,
                ));
            }
        }

        let mut hits: Vec<(Rank, Envelope)> = Vec::new();
        let mut folders: Vec<FolderSearched> = Vec::new();
        let mut more = false;
        let mut scanned = 0u32;
        let mut kept = 0u32;
        let mut answered: HashSet<ImapMailbox<'static>> = HashSet::new();
        let mut cache_answered = false;
        let mut server_answered_any = false;

        // NOTE: a folder the cache never finished pulling is not answered, and
        // the answer says so: silence would read as "no such mail" rather than
        // "this folder was not searched". `--refresh` reads such a folder from
        // the server instead, so it is not reported here.
        if !refresh
            && let Some(cache) = self.cache()
        {
            let uncovered: Vec<String> = cache
                .mailbox_states(CACHE_ACCOUNT)
                .into_iter()
                .filter(|(_, state)| !state.complete)
                .map(|(name, _)| name)
                .collect();
            if !uncovered.is_empty() {
                provenance.stale(StaleCache {
                    missing: 0,
                    reason: StaleReason::Uncovered,
                    hint: Some("search --refresh".to_owned()),
                });
                diag::search!(
                    "op=uncovered folders={}",
                    diag::quoted(&uncovered.join(", "))
                );
            }
        }

        for (mailbox, uid_validity) in self.cached_mailboxes() {
            // The cache is checked against the server before it answers: a
            // pull ends at some instant, and mail arriving after it is mail
            // the cache does not hold.
            // NOTE: without `--refresh` the cache is read as it stands: no
            // probe, no catch-up. The answer names its coverage instant, so a
            // stale answer is visible rather than implied.
            let freshness = if refresh {
                let state = self
                    .cache()
                    .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, &mailbox));
                match &state {
                    Some(state) if state.uidvalidity == uid_validity => {
                        self.reconcile_cache(&mailbox, state, None, true)
                    }
                    _ => Freshness::Current,
                }
            } else {
                Freshness::Current
            };

            let Some(mailbox_hits) =
                self.search_mailbox_cached(&mailbox, uid_validity, query, limit, absent_window)?
            else {
                continue;
            };

            provenance.cache_consulted = true;
            cache_answered = true;
            if let Some(cache) = self.cache() {
                provenance.cover(cache.coverage(CACHE_ACCOUNT, &mailbox));
            }
            record_stale(provenance, freshness, &mailbox);

            // NOTE: keyed by the parsed mailbox, so that the `INBOX` the
            // cache was filled under and the `Inbox` a `LIST` answers with
            // are the one mailbox (RFC 3501 section 5.1).
            if let Ok(mbox) = parse_mailbox(&mailbox) {
                answered.insert(mbox);
            }
            if limit.is_some_and(|limit| mailbox_hits.len() >= limit) {
                more = true;
            }
            let work = self.last_work.clone();
            scanned = scanned.saturating_add(work.scanned);
            kept = kept.saturating_add(mailbox_hits.len() as u32);
            let messages = mailbox_hits
                .iter()
                .map(|(_, envelope)| MessageRef::of(envelope))
                .collect();
            folders.push(FolderSearched {
                name: mailbox.clone(),
                available: work.available,
                scanned: work.scanned,
                since: local_time(work.since),
                until: local_time(work.until),
                hits: mailbox_hits.len() as u32,
                messages,
            });
            hits.extend(mailbox_hits);
        }

        for mailbox in self.list_mailboxes(false)? {
            let Ok(mbox) = parse_mailbox(&mailbox.id) else {
                continue;
            };
            if answered.contains(&mbox) {
                continue;
            }

            let select = self.select(mbox, ImapMailboxSelectOptions::default())?;

            let envelopes =
                self.search_mailbox_server(&select, query, Some(1), Some(reach), with_attachment)?;
            server_answered_any = true;
            let work = self.last_work.clone();
            scanned = scanned.saturating_add(work.scanned);
            kept = kept.saturating_add(envelopes.len() as u32);
            let messages = envelopes.iter().map(MessageRef::of).collect();
            folders.push(FolderSearched {
                name: mailbox.id.clone(),
                available: work.available,
                scanned: work.scanned,
                since: local_time(work.since),
                until: local_time(work.until),
                hits: envelopes.len() as u32,
                messages,
            });
            hits.extend(
                envelopes
                    .into_iter()
                    .map(|envelope| (Rank::default(), envelope)),
            );
        }

        provenance.server_asked = server_answered_any;
        match (cache_answered, server_answered_any) {
            (true, false) => provenance.answered(LOCAL),
            (false, true) => provenance.answered("imap"),
            (true, true) => provenance.answered("imap+local"),
            (false, false) => {}
        }

        let ordered = order_hits(hits, query.and_then(|q| q.sort.as_deref()), by_thread);
        let total = ordered.len();
        let page_hits = page_envelopes(ordered, page, page_size);
        provenance.searched(Searched {
            folders,
            scanned,
            hits: kept,
            returned: page_hits.len() as u32,
            more: more || total > page_hits.len(),
        });
        Ok(page_hits)
    }

    /// Every mailbox the account's cache holds and covers, with the
    /// `UIDVALIDITY` its rows were written under.
    ///
    /// A mailbox whose pull left it short is not one of them: a partial
    /// cache answers for part of a mailbox, and a search that took it for
    /// the whole would report the rest of the mailbox as absent.
    fn cached_mailboxes(&self) -> Vec<(String, u32)> {
        self.cache()
            .map(|cache| {
                cache
                    .mailbox_states(CACHE_ACCOUNT)
                    .into_iter()
                    .filter(|(_, state)| state.complete)
                    .map(|(mailbox, state)| (mailbox, state.uidvalidity))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Asks the server for one selected mailbox's hits, ordered and paged by
    /// the query's own sort.
    ///
    /// The mailbox is the one the caller just selected, which is the one the
    /// search channel reports this answer against.
    fn search_mailbox_server(
        &mut self,
        select: &ImapMailboxSelectData,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
    ) -> Result<Vec<Envelope>> {
        let mailbox = self.selected_mailbox().to_string();
        let envelopes =
            self.search_mailbox_server_hits(select, query, page, page_size, with_attachment)?;
        // The server answered with the page itself, so what it cost is what it
        // returned: the round trip is one call whatever the window.
        self.last_work = FolderWork {
            available: envelopes.len() as u32,
            scanned: envelopes.len() as u32,
            since: envelopes.iter().filter_map(|envelope| envelope.date).min(),
            until: envelopes.iter().filter_map(|envelope| envelope.date).max(),
        };
        server_answered(&mailbox, envelopes.len());

        Ok(envelopes)
    }

    /// The hits themselves, asked of the server by
    /// [`Self::search_mailbox_server`], which reports what came back.
    fn search_mailbox_server_hits(
        &mut self,
        select: &ImapMailboxSelectData,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
    ) -> Result<Vec<Envelope>> {
        if select.exists.unwrap_or(0) == 0 {
            return Ok(Vec::new());
        }

        let search_criteria = search_keys(query.and_then(|q| q.filter.as_ref()))?;
        let sort_criteria = sort_criteria(query.and_then(|q| q.sort.as_deref()));
        let fallback = self.sort_fallback();

        let uids = self.sort(
            sort_criteria,
            search_criteria,
            ImapMessageSortOptions {
                uid: true,
                fallback,
            },
        )?;
        if uids.is_empty() {
            return Ok(Vec::new());
        }

        let page_uids = paginate_uids(&uids, page, page_size);
        if page_uids.is_empty() {
            return Ok(Vec::new());
        }
        let uid_str = page_uids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let sequence_set: SequenceSet = uid_str
            .as_str()
            .try_into()
            .map_err(|_| anyhow!("Invalid IMAP UID set `{uid_str}`"))?;

        let data = self.fetch(
            sequence_set,
            build_item_names(with_attachment, false),
            ImapMessageFetchOptions {
                uid: true,
                ..Default::default()
            },
        )?;

        Ok(reorder_envelopes(data, &page_uids))
    }

    /// Answers one mailbox's search from the local cache, `None` meaning
    /// "ask the server".
    ///
    /// `uid_validity` is the `UIDVALIDITY` the mailbox is at: the server's
    /// when the mailbox was selected to ask it, the cache's own when the
    /// account's mailboxes are read without asking. A cache that records
    /// another one designates other messages, and answers with `None`.
    ///
    /// `None` is returned for every case the cache cannot be trusted with: no
    /// cache configured, no cache for this mailbox, a `UIDVALIDITY` that no
    /// longer matches, a cache that does not yet cover the mailbox, and a
    /// query carrying a body clause the account's vectors cannot answer
    /// either.
    ///
    /// When it does answer, it answers the way the local backends do: the
    /// shared `matches_filter` over the cached envelopes, then the terms the
    /// query named as a rank, each hit carrying the conversation the cache
    /// places it in. Deciding which hit comes first is left to whoever
    /// collected the hits, a mailbox's answer being one of several an
    /// account-wide search draws its page from.
    fn search_mailbox_cached(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        query: Option<&SearchEmailsQuery>,
        limit: Option<usize>,
        skip: Option<(chrono::NaiveDate, chrono::NaiveDate)>,
    ) -> Result<Option<Vec<(Rank, Envelope)>>> {
        let Some(cache) = self.cache() else {
            cache_declines(mailbox, "cache-absent");
            return Ok(None);
        };
        let Some(state) = cache.mailbox_state(CACHE_ACCOUNT, mailbox) else {
            cache_declines(mailbox, "cache-incomplete");
            return Ok(None);
        };

        // A cache under another UIDVALIDITY designates different messages, and
        // one that does not cover the mailbox cannot answer for all of it.
        if state.uidvalidity != uid_validity || !state.complete {
            cache_declines(mailbox, "cache-incomplete");
            return Ok(None);
        }

        // What the cache places each message in, read once for the mailbox:
        // a result names the conversation it belongs to, and a page asked
        // for by conversation is ordered by it.
        //
        // The borrow ends with the block: a body clause below is answered by
        // a fetch, and a fetch is a mutable borrow of the client.
        {
            let Some(cache) = self.cache() else {
                cache_declines(mailbox, "cache-absent");
                return Ok(None);
            };
            let Some(state) = cache.mailbox_state(CACHE_ACCOUNT, mailbox) else {
                cache_declines(mailbox, "cache-incomplete");
                return Ok(None);
            };

            // A cache under another UIDVALIDITY designates different messages,
            // and one that does not cover the mailbox cannot answer for all of
            // it.
            if state.uidvalidity != uid_validity || !state.complete {
                cache_declines(mailbox, "cache-incomplete");
                return Ok(None);
            }
        }

        let filter = query.and_then(|q| q.filter.as_ref());
        if filter.is_some_and(|filter| has_body_clause(Some(filter))) {
            let filter = filter.expect("a body clause is a filter");

            return self.search_mailbox_cached_by_body(mailbox, uid_validity, filter, query, true, skip);
        }

        let Some(cache) = self.cache() else {
            cache_declines(mailbox, "cache-absent");
            return Ok(None);
        };

        let span = diag::Span::new();
        // The query carries no `body` clause on this path — one would have
        // been answered by `search_mailbox_cached_by_body` above — so no body
        // is read and none is asked for.
        let mut cached = cache.read_envelopes_without_bodies(CACHE_ACCOUNT, mailbox, uid_validity);
        // Newest first, so the page a caller asks for is the head of the walk.
        cached.sort_by(|left, right| {
            right
                .envelope
                .date
                .cmp(&left.envelope.date)
                .then_with(|| right.uid.cmp(&left.uid))
        });
        let candidates = cached.len();

        let mut envelopes: Vec<Envelope> = Vec::new();
        let mut scanned = 0u32;
        let mut since: Option<DateTime<FixedOffset>> = None;
        let mut until: Option<DateTime<FixedOffset>> = None;
        for cached in cached {

            // NOTE: 自动机覆盖并否定的那段不在这里重扫。
            if inside_span(cached.envelope.date, skip) {
                continue;
            }
            scanned += 1;
            if let Some(date) = cached.envelope.date {
                since = Some(since.map_or(date, |seen| seen.min(date)));
                until = Some(until.map_or(date, |seen| seen.max(date)));
            }
            if let Some(filter) = filter {
                let raw = cached.raw.as_deref().unwrap_or_default();
                if !matches_filter(&cached.envelope, raw, filter) {
                    continue;
                }
            }
            envelopes.push(cached.envelope);
            if let Some(limit) = limit
                && envelopes.len() >= limit
            {
                break;
            }
        }

        // NOTE: an empty answer derives no thread and no term hit; a mailbox's
        // worth of thread rows is not what finding nothing should pay for.
        let mut hits: HashMap<u32, u32> = HashMap::new();
        let mut bulk: HashMap<String, bool> = HashMap::new();
        if !envelopes.is_empty() {
            let threads = cache.read_threads(CACHE_ACCOUNT, mailbox, uid_validity);
            place_threads(&mut envelopes, &threads);
            hits = term_hits(&query_terms(filter), cache, mailbox);
            bulk = bulk_senders(&envelopes, cache);
        }

        diag::cost!(
            "op=eval kind=substring mailbox={} candidates={candidates} hits={} elapsed_ms={}",
            diag::quoted(mailbox),
            envelopes.len(),
            span.close(diag::Spent::Local),
        );
        diag::search!(
            "op=surface surface=cache reason=cache-complete mailbox={} candidates={candidates} hits={}",
            diag::quoted(mailbox),
            envelopes.len(),
        );

        self.last_work = FolderWork {
            available: candidates as u32,
            scanned,
            since,
            until,
        };

        Ok(Some(
            envelopes
                .into_iter()
                .map(|envelope| (rank_of(&envelope, &hits, &bulk), envelope))
                .collect(),
        ))
    }

    /// Checks the cache against the server's `UIDNEXT`, catching it up when
    /// the gap is small enough to spend unasked.
    ///
    /// A pull ends at some instant, and mail arriving after it is mail the
    /// cache does not hold: answering from it without this check is answering
    /// short without saying so. `server_uid_next` is what the caller already
    /// learned — the `SELECT` of a single-mailbox search carries it, so the
    /// check costs no round trip there. `None` asks the server through
    /// `STATUS`, and a server that cannot be reached leaves the answer stale
    /// rather than failing it: a cache on disk is still worth what it holds.
    fn reconcile_cache(
        &mut self,
        mailbox: &str,
        state: &MailboxState,
        server_uid_next: Option<u32>,
        catch_up: bool,
    ) -> Freshness {
        let (uid_next, mechanism) = match server_uid_next {
            Some(uid_next) => (Some(uid_next), crate::imap::link::Mechanism::Other),
            None => match parse_mailbox(mailbox) {
                Ok(mbox) => match self.status(mbox, vec![StatusDataItemName::UidNext].into()) {
                    Ok(items) => (
                        status_uid_next(items.as_slice()),
                        crate::imap::link::Mechanism::Other,
                    ),
                    Err(err) => {
                        let mechanism = crate::imap::link::classify(&err);
                        diag::cost!(
                            "op=reconcile mailbox={} mechanism={} retryable={}",
                            diag::quoted(mailbox),
                            mechanism.as_str(),
                            mechanism.retryable(),
                        );
                        (None, mechanism)
                    }
                },
                Err(_) => (None, crate::imap::link::Mechanism::Other),
            },
        };

        let Some(uid_next) = uid_next else {
            return Freshness::Stale {
                missing: 0,
                reason: stale_reason_of(mechanism),
            };
        };

        let server_top = uid_next.saturating_sub(1);
        if server_top <= state.max_pulled_uid {
            return Freshness::Current;
        }

        let missing = server_top - state.max_pulled_uid;
        if !catch_up {
            return Freshness::Stale {
                missing,
                reason: StaleReason::Skipped,
            };
        }
        if missing > CACHE_CATCH_UP_CAP {
            return Freshness::Stale {
                missing,
                reason: StaleReason::TooMany,
            };
        }

        match self.cache_mailbox(mailbox, None, None, None) {
            Ok(report) if report.max_pulled_uid >= server_top => {
                // A search pulled these in, so it answers for them: the claim
                // moves with the rows whoever wrote them, and a claim left
                // behind is exactly the hole this is here to close.
                if let Some(cache) = self.cache() {
                    cache.bump_claim(
                        CACHE_ACCOUNT,
                        mailbox,
                        crate::imap::cache::STRUCTURE_ENVELOPES,
                        report.pulled,
                        Some(report.max_pulled_uid),
                        None,
                    );
                }

                // NOTE: the automaton is filled by `cache_mailbox` itself, which
                // every path that pulls new mail goes through — this one
                // included. Nothing to repeat here.

                Freshness::CaughtUp
            }
            Ok(report) => Freshness::Stale {
                missing: server_top.saturating_sub(report.max_pulled_uid),
                reason: StaleReason::Skipped,
            },
            Err(err) => Freshness::Stale {
                missing,
                reason: stale_reason_of(crate::imap::link::classify_anyhow(&err)),
            },
        }
    }

    /// Answers a filter that carries a `body` clause from cached bodies,
    /// fetching the candidates' bodies and no others.
    ///
    /// The vectors go first: an endpoint and a store that both answer decide
    /// the clause by meaning and fetch no body at all. Failing that the
    /// bodies decide it — the clauses around the body narrow the candidates,
    /// the candidates' bodies are fetched, and the whole filter is evaluated
    /// over them. A candidate whose body the retention span dropped is
    /// fetched back here, which is what makes forgetting one tolerable.
    ///
    /// `fill_bodies` is whether the fetch may happen at all: a `local-first`
    /// search asks no server, so a body the cache never pulled is a miss
    /// rather than a fetch.
    ///
    /// More candidates than the cap is not answered at all: reading a
    /// mailbox to answer one question is what this refuses, and the command
    /// names the clauses that narrow it instead.
    fn search_mailbox_cached_by_body(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        filter: &SearchEmailsFilterQuery,
        _query: Option<&SearchEmailsQuery>,
        fill_bodies: bool,
        skip: Option<(chrono::NaiveDate, chrono::NaiveDate)>,
    ) -> Result<Option<Vec<(Rank, Envelope)>>> {
        // How many messages a body clause may narrow to before the search is
        // asked to narrow itself instead.
        const BODY_CANDIDATE_CAP: usize = 500;

        // The clauses around the body, with the body's own contribution
        // lifted out: a body names a meaning, not a set of candidates. One
        // the relaxation cannot lift — under `or` or under `not` — leaves
        // every cached message a candidate, and the cap decides.
        let (body_terms, residual) = body::relax(filter);

        // The trigram index answers the body clause outright when it holds
        // the account: its hits are a substring match over the parsed text,
        // and the residual clauses narrow them further.
        let fts_hits = self.cache().and_then(|cache| {
            cache.search_body_fts(CACHE_ACCOUNT, mailbox, uid_validity, &body_terms)
        });
        let narrows = match &residual {
            None => true,
            Some(residual) => !has_body_clause(Some(residual)),
        };

        let span = diag::Span::new();
        let (candidate_count, candidate_uids, wanted): (usize, Vec<u32>, Vec<CachedMessage>) = {
            let Some(cache) = self.cache() else {
                cache_declines(mailbox, "cache-absent");
                return Ok(None);
            };

            // The candidates are named by the clauses *around* the body, so
            // the bodies decide nothing here and are not read.
            let cached = cache.read_envelopes_without_bodies(CACHE_ACCOUNT, mailbox, uid_validity);
            let rows = cached.len();

            let candidates: Vec<CachedMessage> = cached
                .into_iter()
                .filter(|message| {
                    // NOTE: 自动机覆盖的那段时间已经问过了，而且答的是“没有”：
                    // 那段里的邮件既不进 FTS、也不读正文、也不问服务器。窗口外的
                    // 才轮到下面的层。
                    if inside_span(message.envelope.date, skip) {
                        return false;
                    }
                    if let Some(hits) = &fts_hits
                        && !hits.contains(&message.uid)
                    {
                        return false;
                    }
                    if !narrows {
                        return true;
                    }
                    match &residual {
                        None => true,
                        Some(residual) => matches_filter(
                            &message.envelope,
                            message.raw.as_deref().unwrap_or_default(),
                            residual,
                        ),
                    }
                })
                .collect();

            let candidate_count = candidates.len();

            diag::cost!(
                "op=eval kind=candidates mailbox={} candidates={rows} hits={candidate_count} elapsed_ms={}",
                diag::quoted(mailbox),
                span.close(diag::Spent::Local),
            );

            if candidate_count == 0 {
                // Nothing the cheaper clauses left to match a body against,
                // which is a search that returns nothing and says why.
                diag::search!(
                    "op=surface surface=none reason=no-candidates mailbox={} candidates=0",
                    diag::quoted(mailbox),
                );
            }

            let candidate_uids: Vec<u32> = candidates.iter().map(|message| message.uid).collect();

            let missing: HashSet<u32> = cache
                .missing_raw_uids(CACHE_ACCOUNT, mailbox, uid_validity)
                .into_iter()
                .collect();

            // Only the candidates need a body fetched, and the newest come
            // first: what a budget leaves unfetched should be the oldest
            // mail, not an arbitrary slice of the mailbox.
            let mut wanted: Vec<CachedMessage> = candidates
                .into_iter()
                .filter(|message| missing.contains(&message.uid))
                .collect();
            wanted.sort_by(|left, right| {
                right
                    .envelope
                    .date
                    .cmp(&left.envelope.date)
                    .then_with(|| right.uid.cmp(&left.uid))
            });

            (candidate_count, candidate_uids, wanted)
        };
        let wanted_total = wanted.len();

        // A body search keeps its progress in the cache, not in a flag the
        // caller has to hand back: the same query computes the same pending
        // id, so an interrupted run resumes on its own.
        let auto_id = pending_search_id(mailbox, uid_validity, filter);
        let resume_uids: Option<HashSet<u32>> = {
            let rows = self
                .cache()
                .map(|cache| cache.read_pending_search(CACHE_ACCOUNT, &auto_id))
                .unwrap_or_default();
            (!rows.is_empty()).then(|| rows.into_iter().map(|(_, _, uid, _)| uid).collect())
        };

        let mut to_fetch: Vec<u32> = Vec::new();
        let mut remaining: Vec<CachedMessage> = Vec::new();

        if fill_bodies {
            for message in wanted {
                if let Some(allow) = &resume_uids
                    && !allow.contains(&message.uid)
                {
                    continue;
                }
                to_fetch.push(message.uid);
            }
        } else {
            // A local-first search asks no server: every candidate whose
            // body is absent is a miss, and the misses are reported.
            remaining = wanted;
        }

        let fetch_started = Instant::now();
        if !to_fetch.is_empty() {
            self.fetch_uids_bodies(mailbox, uid_validity, &to_fetch)?;
        }
        // The rate this run actually paid, so the estimate for the rest is
        // measured rather than guessed; a run that fetched nothing falls
        // back to a conservative five seconds a message.
        let seconds_per_message = if to_fetch.is_empty() {
            5.0
        } else {
            (fetch_started.elapsed().as_secs_f64() / to_fetch.len() as f64).max(0.1)
        };

        let Some(cache) = self.cache() else {
            cache_declines(mailbox, "cache-absent");
            return Ok(None);
        };

        let pending = if !remaining.is_empty() {
            // What the budget did not buy is an answer's own report, not an
            // error: the caller reads the cost and decides, and an agent
            // asks its user before spending the fetch.
            let search_id = pending_search_id(mailbox, uid_validity, filter);
            let bytes: u64 = remaining.iter().map(|message| message.envelope.size).sum();
            let mb = bytes as f64 / (1024.0 * 1024.0);

            let entries: Vec<(u32, u64, Option<String>)> = remaining
                .iter()
                .map(|message| {
                    (
                        message.uid,
                        message.envelope.size,
                        message.envelope.date.map(|date| date.to_rfc3339()),
                    )
                })
                .collect();
            cache.write_pending_search(CACHE_ACCOUNT, mailbox, uid_validity, &search_id, &entries);

            let answered = candidate_count.saturating_sub(wanted_total);
            Some(BodyPending {
                candidates: candidate_count as u32,
                answered: answered as u32,
                to_fetch: remaining.len() as u32,
                bytes,
                est_seconds: estimate_fetch_seconds(remaining.len(), bytes, seconds_per_message),
                prompt: format!(
                    "{} messages are not fetched yet ({mb:.0} MB). Re-run the same \
                     search to fetch them.",
                    remaining.len()
                ),
                search_id,
            })
        } else {
            cache.clear_pending_search(CACHE_ACCOUNT, &auto_id);
            None
        };

        let span = diag::Span::new();
        // Only the candidates are re-read, bodies included: the metadata
        // pass already named them, and the rest of the mailbox's bodies
        // would be gigabytes the filter never looks at.
        // A body clause the index answered needs no body read again: the
        // envelopes alone carry what the residual clauses check.
        let cached = if fts_hits.is_some() {
            let wanted: HashSet<u32> = candidate_uids.iter().copied().collect();
            cache
                .read_envelopes_without_bodies(CACHE_ACCOUNT, mailbox, uid_validity)
                .into_iter()
                .filter(|message| wanted.contains(&message.uid))
                .collect()
        } else {
            cache.read_envelopes_by_uids(CACHE_ACCOUNT, mailbox, uid_validity, &candidate_uids)
        };
        let rows = cached.len();

        // A body clause the trigram index answered is already matched, so
        // only the residual clauses are re-checked; without the index the
        // whole filter is evaluated over the bodies, as before.
        let final_filter = match &fts_hits {
            Some(_) => residual.as_ref(),
            None => Some(filter),
        };
        let matched: Vec<CachedMessage> = cached
            .into_iter()
            .filter(|message| match final_filter {
                None => true,
                Some(filter) => {
                    let raw = message.raw.as_deref().unwrap_or_default();
                    matches_filter(&message.envelope, raw, filter)
                }
            })
            .collect();

        diag::cost!(
            "op=eval kind={} mailbox={} candidates={rows} hits={} elapsed_ms={}",
            if fts_hits.is_some() {
                "fts"
            } else {
                "substring"
            },
            diag::quoted(mailbox),
            matched.len(),
            span.close(diag::Spent::Local),
        );

        // The messages this filter kept were referenced by the search; the
        // ones it scanned and passed over were not, or one broad query would
        // keep a whole mailbox alive.
        cache.touch_messages(
            CACHE_ACCOUNT,
            mailbox,
            uid_validity,
            &matched
                .iter()
                .map(|message| message.uid)
                .collect::<Vec<_>>(),
        );

        let mut envelopes: Vec<Envelope> = matched
            .into_iter()
            .map(|message| message.envelope)
            .collect();

        let mut hits: HashMap<u32, u32> = HashMap::new();
        let mut bulk: HashMap<String, bool> = HashMap::new();
        if !envelopes.is_empty() {
            let threads = cache.read_threads(CACHE_ACCOUNT, mailbox, uid_validity);
            place_threads(&mut envelopes, &threads);
            hits = term_hits(&query_terms(Some(filter)), cache, mailbox);
            bulk = bulk_senders(&envelopes, cache);
        }

        // Assigned after the cache's last use: the pending block is built
        // while the cache is borrowed, and belongs to the client, not to it.
        self.last_pending = pending;

        // A body clause reads every candidate's body, so what it cost is the
        // candidate set itself: the subset kept narrowed nothing down.
        self.last_work = FolderWork {
            available: candidate_count as u32,
            scanned: candidate_count as u32,
            since: envelopes.iter().filter_map(|envelope| envelope.date).min(),
            until: envelopes.iter().filter_map(|envelope| envelope.date).max(),
        };

        diag::search!(
            "op=surface surface=cache reason=cache-complete mailbox={} hits={}",
            diag::quoted(mailbox),
            envelopes.len(),
        );

        Ok(Some(
            envelopes
                .into_iter()
                .map(|envelope| (rank_of(&envelope, &hits, &bulk), envelope))
                .collect(),
        ))
    }

    /// The terms a listing displays beside the envelopes it returns, keyed
    /// by the id of the envelope they belong to.
    ///
    /// The narrow set: the identifiers a message's own text says and the
    /// words its mailbox holds rarely. What its address headers carry and
    /// what its files are named is indexed but not shown, a message with
    /// thirty recipients having no business wearing its address book.
    ///
    /// Every way this can come up empty — no cache, a mailbox the cache
    /// never indexed, a backend that keeps no terms — is an empty answer
    /// rather than a failure: a listing is decorated with what it finds.
    ///
    /// A caller who named no mailbox gets an empty answer: a term is read by
    /// the mailbox it was derived in, and a UID is one mailbox's number, so
    /// the terms of two mailboxes holding the same UID cannot be told apart
    /// by the id a result carries. What cannot be told apart is not shown.
    pub fn display_terms(
        &self,
        mailbox: Option<&str>,
        envelopes: &[Envelope],
    ) -> BTreeMap<String, Vec<String>> {
        let Some(mailbox) = mailbox else {
            return BTreeMap::new();
        };

        let Some(cache) = self.cache() else {
            return BTreeMap::new();
        };

        let uids: Vec<u32> = envelopes
            .iter()
            .filter_map(|envelope| envelope.id.parse().ok())
            .collect();

        cache
            .read_display_terms(CACHE_ACCOUNT, mailbox, &uids)
            .into_iter()
            .map(|(uid, terms)| (uid.to_string(), terms))
            .collect()
    }



    /// Pulls a mailbox's envelopes into the local cache, resuming from the
    /// cursor a previous run left.
    ///
    /// Headers only — no body is fetched, a body being pulled when a search
    /// actually needs to match one. The cursor is written after the rows it
    /// describes, both in the same pass, so an interrupted run resumes rather
    /// than repeats.
    ///
    /// A cache whose `UIDVALIDITY` differs from the server's is discarded
    /// rather than reconciled: its UIDs no longer designate the same
    /// messages, so there is nothing to reconcile with.
    pub fn cache_mailbox(
        &mut self,
        mailbox: &str,
        limit: Option<u32>,
        since: Option<NaiveDate>,
        until: Option<NaiveDate>,
    ) -> Result<CacheReport> {
        // NOTE: filed under the canonical spelling, so `Inbox` from the
        // server and `inbox` from a caller address one row set rather than
        // two — RFC 3501 §5.1 makes the name case-insensitive.
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        // Every access to `self.cache` below is a borrow that ends at the
        // statement, because the fetch loop in between needs `self` mutably.
        if self.cache().is_none() {
            bail!(
                "the account has no `imap.cache` block, so there is nothing to cache into.\n\
                 Add one and set `enabled = true`:\n\n\
                 [accounts.<name>.imap.cache]\n\
                 enabled = true"
            );
        }

        let mbox = parse_mailbox(mailbox)?;
        let select = self.select(mbox, ImapMailboxSelectOptions::default())?;
        let exists = select.exists.unwrap_or(0);
        let Some(uid_validity) = select.uid_validity.map(NonZeroU32::get) else {
            bail!(
                "the server reported no UIDVALIDITY for `{mailbox}`, so its UIDs cannot be cached"
            );
        };
        let uid_next = select.uid_next.map(NonZeroU32::get).unwrap_or(0);

        if exists == 0 {
            if let Some(cache) = self.cache() {
                // NOTE: an empty mailbox is not an empty cache. A folder
                // emptied on the server keeps whatever rows an earlier pull
                // wrote, and those rows go on answering searches and counting
                // in a claim — the pull only ever adds, so nothing else ever
                // removes them.
                cache.drop_mailbox(CACHE_ACCOUNT, mailbox);
                cache.set_mailbox_state(
                    CACHE_ACCOUNT,
                    mailbox,
                    &MailboxState {
                        uidvalidity: uid_validity,
                        uidnext: uid_next,
                        max_pulled_uid: 0,
                        complete: true,
                    },
                );
            }
            return Ok(CacheReport {
                mailbox: mailbox.into(),
                uidvalidity: uid_validity,
                pulled: 0,
                max_pulled_uid: 0,
                complete: true,
                since,
                warning: None,
            });
        }

        let cached_state = self
            .cache()
            .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox));

        // The cursor this pull started from. Anything above it is mail the
        // cache has never seen, and is marked unseen on arrival; anything at or
        // below it is already known, and the mark it holds is kept.
        let previous_cursor = cached_state
            .as_ref()
            .map(|state| state.max_pulled_uid)
            .unwrap_or(0);

        let (mut max_uid, start) = match cached_state {
            Some(state) if state.uidvalidity == uid_validity => {
                // NOTE: the cursor is trusted no further than the rows behind
                // it. A cache whose tail was dropped keeps a cursor ahead of its
                // data and would never pull what the gap lost.
                let highest = self
                    .cache()
                    .and_then(|cache| cache.highest_uid(CACHE_ACCOUNT, mailbox))
                    .unwrap_or(0);

                let start = state.max_pulled_uid.min(highest).saturating_add(1);
                (start.saturating_sub(1), start)
            }
            _ => {
                if let Some(cache) = self.cache() {
                    cache.drop_mailbox(CACHE_ACCOUNT, mailbox);
                }
                (0, 1)
            }
        };

        // The UIDs are listed rather than guessed at as a range: a UID is
        // assigned by the server and starts wherever it likes — 163.com hands
        // out values in the billions — so `<n>:<m>` walks an interval that may
        // hold nothing at all.
        //
        // The set is asked for by search, not by sort: the cache wants the
        // uids the mailbox holds, in no order at all, where a sort asks the
        // server for an order nobody wants. On a server without the SORT
        // extension that order costs a fallback pass over the whole mailbox,
        // which is what made this command unusable against 163 and Feishu.
        //
        // `imap.cache.pull`, or the `--since` of this run, bounds the listing
        // the way a `since` clause would: what the window leaves out is stated
        // by the coverage the rows compute, never assumed.
        let horizon = since.or_else(|| self.keep_horizon());
        let all_uids = match horizon {
            Some(horizon) => {
                // NOTE: the upper bound is the caller's alone — `keep_horizon`
                // only ever names a floor, because "how far back" is what a pull
                // window means. A run asking for a range names both ends.
                let mut keys = vec![SearchKey::SentSince(imap_date(horizon)?)];

                if let Some(until) = until {
                    keys.push(SearchKey::SentBefore(imap_date(until)?));
                }

                self.search(
                    Vec1::unvalidated(keys),
                    ImapMessageSearchOptions { uid: true },
                )?
            }
            None => self.search(search_keys(None)?, ImapMessageSearchOptions { uid: true })?,
        };

        // A bound the server ignored comes back as nothing at all on a
        // mailbox that is not empty: that is said rather than cached as an
        // empty mailbox.
        let warning = (all_uids.is_empty() && horizon.is_some()).then(|| {
            format!(
                "the server answered no UID for the bound `since {}` on `{mailbox}`, \
                 which holds {exists} message(s): it cannot express the bound, so nothing \
                 was cached rather than the whole mailbox",
                horizon.expect("a bound is named"),
            )
        });
        // NOTE: the cursor advances, and only mail above it is new. Correcting
        // holes inside the window is a maintenance pass, not the daily pull.
        let pending: Vec<u32> = all_uids
            .iter()
            .map(|uid| uid.get())
            .filter(|uid| *uid >= start)
            .collect();
        let top = pending.iter().max().copied();

        // NOTE: new mail is what the cursor has not passed, not what the server
        // called unread. A row that already exists keeps its mark; a row below
        // the cursor is history the cache is only now filling in.
        let existing: std::collections::HashSet<u32> = self
            .cache()
            .map(|cache| cache.cached_uids(CACHE_ACCOUNT, mailbox, uid_validity))
            .unwrap_or_default();
        // NOTE: nothing is new on a first run. A cursor at zero means the folder
        // has never been pulled, so everything the listing returns is history —
        // marking it unseen would open the account with months of mail the
        // reader never received.
        let new_uids: Vec<u32> = if previous_cursor == 0 {
            Vec::new()
        } else {
            pending
                .iter()
                .copied()
                .filter(|uid| *uid > previous_cursor && !existing.contains(uid))
                .collect()
        };

        let mut pulled = 0u32;

        for chunk in pending.chunks(CACHE_PULL_BATCH as usize) {
            if limit.is_some_and(|limit| pulled >= limit) {
                break;
            }

            let uid_str = chunk
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let sequence_set: SequenceSet = uid_str
                .as_str()
                .try_into()
                .map_err(|_| anyhow!("Invalid IMAP UID set `{uid_str}`"))?;

            let data = self.fetch(
                sequence_set,
                build_item_names(false, true),
                ImapMessageFetchOptions {
                    uid: true,
                    ..Default::default()
                },
            )?;
            if data.is_empty() {
                break;
            }

            let refs = message_refs_of(&data);
            let envelopes = envelopes_of(data);
            if envelopes.is_empty() {
                break;
            }

            let messages: Vec<CachedMessage> = envelopes
                .iter()
                .map(|envelope| CachedMessage {
                    uid: envelope.id.parse().unwrap_or_default(),
                    message_id: envelope.message_id.clone(),
                    fingerprint: crate::imap::cache::fingerprint(envelope),
                    envelope: envelope.clone(),
                    raw: None,
                    referenced_at: None,
                })
                .collect();

            // Unlike a search, this one is the user asking for the cache to
            // be written, so a write that cannot happen is reported rather
            // than swallowed.
            let write_span = diag::Span::new();
            let written = self
                .cache()
                .and_then(|cache| {
                    cache.upsert_envelopes(CACHE_ACCOUNT, mailbox, uid_validity, &messages)
                })
                .is_some();
            if !written {
                bail!("cannot write the cache for `{mailbox}`");
            }

            // NOTE: the mark is written in the same batch as the rows, so a run
            // killed here has already committed the rows it marked. Rows that
            // predate the cursor and rows already held are not in this set.
            let batch_new: Vec<u32> = messages
                .iter()
                .map(|message| message.uid)
                .filter(|uid| new_uids.contains(uid))
                .collect();
            // NOTE: 自己发出去的信不是“新到”，也不该开口就显示成未读。已发送
            // 目录照常写行，只是不写这个标记。
            let is_sent = mailbox.to_lowercase().contains("sent")
                || mailbox.contains("已发送")
                || mailbox.contains("已发");

            if !batch_new.is_empty()
                && !is_sent
                && let Some(cache) = self.cache()
            {
                cache.set_unseen(CACHE_ACCOUNT, mailbox, uid_validity, &batch_new, true);
            }

            // NOTE: 一封信到达时一次落全，而不是只落信封。事件在缓存之后
            // 写，写的就是这个“之后”：正文、倒排索引、自动机都在这里跟
            // 上，所以读得到、搜得到、body 查得到。任何把邮件拉下来的路
            // ——扫描、监听、搜索前的探测、下载——都走这段，没有第二条。
            if !batch_new.is_empty() {
                // NOTE: 整批都落盘、都进自动机。曾经只落前 64 封，理由是首次补历史
                // 别把几千封正文算进一次扫描 —— 但那个上限套在每一批上，日常到达
                // 的 500 封里有 436 封从此没有正文，而注释说的“下一次拉取补上”不会
                // 发生：拉取从游标之后开始，索引按规矩不拉正文，补洞只有
                // `utility download`。补历史的规模由 pull 窗口约束，不由每批封数。
                let ingested = &batch_new[..];

                let _ = self.fetch_uids_bodies(mailbox, uid_validity, ingested);
                // NOTE: 只索引这几封新到的，不重扫整箱。`index_mailbox` 的第一件事
                // 就是 `cache_mailbox`，从这里调它会再拉一遍，一层套一层。
                let _ = self.index_uids(mailbox, uid_validity, ingested);

                let entries: Vec<SamEntry> = messages
                    .iter()
                    .filter(|message| ingested.contains(&message.uid))
                    .filter_map(|message| {
                        let date = message.envelope.date?;
                        Some(SamEntry {
                            folder: mailbox.to_owned(),
                            uid: message.uid,
                            date: date.to_rfc3339(),
                            subject: message.envelope.subject.clone(),
                        })
                    })
                    .collect();
                let _ = self.feed_sam(entries);
            }

            let written = self.cache().is_some_and(|cache| {
                messages.iter().all(|message| {
                    let references = refs
                        .get(&message.uid)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    cache
                        .write_message_refs(
                            CACHE_ACCOUNT,
                            mailbox,
                            uid_validity,
                            message.uid,
                            references,
                        )
                        .is_some()
                })
            });
            if !written {
                bail!("cannot write the reference chains for `{mailbox}`");
            }

            diag::cost!(
                "op=cache-write kind=envelopes mailbox={} rows={} bytes=0 elapsed_ms={}",
                diag::quoted(mailbox),
                messages.len(),
                write_span.close(diag::Spent::Write),
            );

            let Some(last) = envelopes
                .iter()
                .filter_map(|envelope| envelope.id.parse::<u32>().ok())
                .max()
            else {
                break;
            };

            pulled += messages.len() as u32;
            max_uid = max_uid.max(last);

            // The claim follows the rows, never leads them: written once the
            // batch is committed, so a run killed here understates what it
            // covered — and the next pull refetches — rather than overstating
            // it, which would lose the gap for good.
            if let Some(cache) = self.cache() {
                let date_to = envelopes
                    .iter()
                    .filter_map(|envelope| envelope.date)
                    .map(|date| date.to_rfc3339()[..10].to_owned())
                    .max();

                cache.bump_claim(
                    CACHE_ACCOUNT,
                    mailbox,
                    crate::imap::cache::STRUCTURE_ENVELOPES,
                    messages.len() as u32,
                    Some(last),
                    date_to.as_deref(),
                );

                if let Some(job) = self.job_id {
                    cache.touch_job(
                        job,
                        "envelopes",
                        Some(mailbox),
                        Some(last),
                        messages.len() as u32,
                        0,
                    );
                }
            }
        }

        // The pull is complete when it reached the highest UID the listing
        // returned, an empty listing being complete by definition — there
        // was nothing to pull. `imap.cache.pull` bounds the listing itself,
        // so what the window excludes never turns the flag false.
        let complete = match top {
            Some(top) => max_uid >= top,
            None => true,
        };

        // NOTE: 窗口内没有 UID，而服务器上这个文件夹不是空的——邮件全部在
        // pull 窗口之外。把游标推进到 `uidnext - 1`，让下一轮 probe 答
        // `Current`：窗口内确实没有缺的。否则这样的文件夹永远 `Behind`，
        // 每一轮都为它付一次 `STATUS` + `SEARCH`，永不收敛。
        //
        // `complete` 在这条路径上的含义是"窗口内完整"，不是"全量完整"：
        // 表里没有别的列能表达这个差别。窗口外导入的旧邮件不会被
        // `SENTSINCE` 返回，即使它的 UID 在游标之上——游标说的是窗口覆盖了
        // 什么，不是它以下的每个 UID 都被持有。
        //
        // 游标越过空缓存是无害的：下一次 pull 会把它夹回 `highest_uid`
        // （见上面 `start` 的计算），而多算一个起点不会拉回历史，窗口由
        // 服务器过滤。新邮件到达会让 `uidnext` 变大，`probe` 照常答
        // `Behind`，与这条记录无关。
        let pulled_cursor = if top.is_none()
            && max_uid == 0
            && horizon.is_some()
            && exists > 0
        {
            uid_next.saturating_sub(1)
        } else {
            max_uid
        };

        let state = MailboxState {
            uidvalidity: uid_validity,
            uidnext: uid_next,
            max_pulled_uid: pulled_cursor,
            complete,
        };

        // The cursor is written last, after the rows it describes, so an
        // interrupted run resumes from behind its data rather than ahead of
        // it — and a cursor that cannot be written is reported, a silent one
        // meaning the next run re-pulls what this one already did.
        let saved = self
            .cache()
            .and_then(|cache| cache.set_mailbox_state(CACHE_ACCOUNT, mailbox, &state))
            .is_some();
        if !saved {
            bail!("cannot record the cursor for `{mailbox}`");
        }

        // NOTE: the count is made exact here rather than at the close of a run,
        // because a run is not the only caller. `unread` and a listing catch the
        // cache up on their own, and an increment left uncorrected by them is an
        // increment that can carry `covered` past `total` — a claim stating more
        // than the folder holds, which nothing downstream can tell from a true
        // one.
        if let Some(cache) = self.cache() {
            cache.correct_claim(
                CACHE_ACCOUNT,
                mailbox,
                crate::imap::cache::STRUCTURE_ENVELOPES,
            );

            // NOTE: the index states the same rows as its denominator, so a pull
            // that added rows has to move it too. Whether those rows are indexed
            // yet is `covered`'s question; how many there are is `total`'s.
            cache.correct_claim(CACHE_ACCOUNT, mailbox, crate::imap::cache::STRUCTURE_INDEX);
        }

        // NOTE: the claim is not recounted here. Counting costs a table scan per
        // folder, and the run recounting every folder at its close pays for the
        // same rows once instead of thirty times.
        //
        // NOTE: the automaton is not fed here, and is no longer fed at all.
        //
        // Its blocks hold one window over the newest mail, which a UID set only
        // describes when that mail is pulled newest-first. A pull walks the UIDs
        // the server lists, and a catch-up carries whatever arrived since — so a
        // block built from one can span months and still call itself the newest
        // window. An empty automaton answers nothing and the trigram index
        // answers instead; a wrong one answers wrongly, and nothing downstream
        // can tell the difference.
        //
        // What the automaton needs to earn its place back is a pull that walks
        // by `Date:` rather than by UID, which is a different command.`

        Ok(CacheReport {
            mailbox: mailbox.into(),
            uidvalidity: uid_validity,
            pulled,
            max_pulled_uid: max_uid,
            complete,
            since: horizon,
            warning,
        })
    }

    /// The oldest day a cache pull reaches back to: `imap.cache.pull` as a
    /// date, `None` leaving the pull unbounded.
    fn keep_horizon(&self) -> Option<NaiveDate> {
        self.cache_pull_days
            .map(|days| Utc::now().date_naive() - Duration::days(i64::from(days)))
    }



    /// Derives the terms the cached messages of `mailbox` carry, and keeps
    /// them beside the cache.
    ///
    /// The pass pulls the mailbox's envelopes, reads its senders against the
    /// whole account to tell a machine from a person, fetches the bodies of
    /// the messages that are not a machine's, then reads those bodies for
    /// the names they say. It needs no embedding endpoint: a name is found
    /// by substring, and an endpoint is what meaning is found by.
    ///
    /// A machine's mail is left alone from the body onwards: a newsletter,
    /// an alert and a log dump carry no name anyone looks for, and fetching
    /// them costs the bandwidth of reading them. A body already in the cache
    /// is not indexed either — what a sender is does not change because
    /// something else fetched its mail.
    ///
    /// A body is read twice rather than kept. The first pass counts how many
    /// messages of the mailbox carry each token, which is what tells a word
    /// of one mailbox (`hwadm`) from a word of every message (`the`); the
    /// second decides each message's terms with those counts in hand.
    /// Holding every message's tokens instead — a couple hundred strings,
    /// thirty-four thousand times over — would cost hundreds of megabytes
    /// where reading a body again costs a parse.
    pub fn index_mailbox(&mut self, mailbox: &str, limit: Option<u32>) -> Result<TermReport> {
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        // NOTE: the cache is checked before anything is pulled, because the
        // refusal an indexing run deserves names the index and not the
        // envelopes.
        if self.cache().is_none() {
            bail!(
                "the account has no `imap.cache` block, so there is nothing to index into.\n\
                 Add one and set `enabled = true`:\n\n\
                 [accounts.<name>.imap.cache]\n\
                 enabled = true"
            );
        }

        let report = self.cache_mailbox(mailbox, limit, None, None)?;
        let uid_validity = report.uidvalidity;

        // Bulk is an account's own property, and it is decided from the
        // envelopes alone — before a single body is asked for, which is the
        // point: a machine's mail is what the fetch below leaves out.
        let mut bulk: HashMap<String, bool> = HashMap::new();
        {
            let Some(cache) = self.cache() else {
                bail!("the account has no `imap.cache` block, so there is nothing to index into");
            };

            let senders = account_sender_stats(cache);
            for (sender, (messages, subjects)) in &senders {
                if cache
                    .write_bulk_sender(CACHE_ACCOUNT, sender, *messages, *subjects)
                    .is_none()
                {
                    bail!("cannot record the senders of `{mailbox}` in the cache");
                }
                bulk.insert(sender.clone(), is_bulk(*messages, *subjects));
            }
        }

        // The UIDs of this mailbox whose bodies are not wanted.
        let skip: HashSet<u32> = self
            .cache()
            .map(|cache| {
                cache
                    .read_envelopes(CACHE_ACCOUNT, mailbox, uid_validity)
                    .into_iter()
                    .filter(|message| is_bulk_message(&message.envelope, &bulk))
                    .map(|message| message.uid)
                    .collect()
            })
            .unwrap_or_default();

        self.fetch_missing_bodies(mailbox, uid_validity, limit, &skip, None)?;

        // NOTE: the check above is what refuses a run with nothing to index
        // into; this is the borrow of the cache the pass reads and writes
        // through, taken here because the pulls before it needed the client
        // mutably.
        let Some(cache) = self.cache() else {
            bail!("the account has no `imap.cache` block, so there is nothing to index into");
        };

        let report = index_cached(cache, mailbox, uid_validity, self.terms_ceiling(), &bulk)?;

        // One folder at a time is the granularity a resume can use: an index
        // pass rewrites a folder whole, so there is nothing finer to record.
        if let Some(job) = self.job_id {
            cache.touch_job(job, "index", Some(mailbox), None, report.indexed, 0);
        }

        Ok(report)
    }

    /// Indexes exactly these messages, leaving the rest of the folder alone.
    ///
    /// What an arrival needs. The whole-folder pass re-reads every body and
    /// recounts every term; this one parses the few that came in, derives
    /// their terms against the counts already held, and bumps those counts
    /// by one. The df it reads is the folder's, not the folder's plus this
    /// batch, which is what keeps a word from being judged common because
    /// the batch that carried it is the first one to say it.
    pub fn index_uids(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<u32> {
        if uids.is_empty() {
            return Ok(0);
        }

        let Some(cache) = self.cache() else {
            return Ok(0);
        };

        let ceiling = self.terms_ceiling();
        let messages = cache.read_envelopes_by_uids(CACHE_ACCOUNT, mailbox, uid_validity, uids);

        let mut indexed = 0u32;
        let mut added: std::collections::HashMap<String, u32> = std::collections::HashMap::new();

        for message in &messages {
            let Some(raw) = message.raw.as_deref() else {
                continue;
            };
            let Ok(parsed) = part::parse(raw) else {
                // NOTE: 一封解析不了的正文再读一遍也不会变；标记它，否则每一轮
                // 补索引都会重选、重读、再失败一次。
                let _ = cache.mark_indexed(CACHE_ACCOUNT, mailbox, uid_validity, message.uid);
                continue;
            };

            let tokens = body_tokens(&parsed);

            // 只问这一批说到的词，不动整箱的计数。
            let mut counts: HashMap<String, u32> = HashMap::new();
            for token in &tokens {
                if let Some(df) = cache.read_term_df(CACHE_ACCOUNT, mailbox, token) {
                    counts.insert(token.clone(), df);
                }
            }

            let displayed = body_terms(&tokens, &counts, ceiling);
            let terms = indexed_terms(
                &displayed,
                &message_address_tokens(&message.envelope, &parsed),
                &attachment_names(&parsed),
            );

            if cache
                .write_terms(CACHE_ACCOUNT, mailbox, uid_validity, message.uid, &terms)
                .is_none()
            {
                // NOTE: 写不进去多半是另一个写者持着锁超过了等待时间。跳过这一封，
                // 别让一次锁冲突废掉整轮补索引 —— 它没有标记，下一轮会再选中。
                debug!(
                    "cannot write the terms of UID {} of `{mailbox}`; leaving it unindexed",
                    message.uid
                );
                continue;
            }

            let body_text = body_plain_text(&parsed);
            if cache
                .write_fts(
                    CACHE_ACCOUNT,
                    mailbox,
                    uid_validity,
                    message.uid,
                    &message.envelope.subject,
                    &address_text(&message.envelope.from),
                    &address_text(&message.envelope.to),
                    &body_text,
                )
                .is_none()
            {
                debug!(
                    "cannot write the search text of UID {} of `{mailbox}`; leaving it unindexed",
                    message.uid
                );
                continue;
            }

            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            for term in &terms {
                if seen.insert(term.as_str()) {
                    *added.entry(term.clone()).or_insert(0) += 1;
                }
            }

            indexed += 1;
        }

        let added: Vec<(String, u32)> = added.into_iter().collect();
        if cache
            .bump_term_counts(CACHE_ACCOUNT, mailbox, &added)
            .is_none()
        {
            bail!("cannot record the term counts of `{mailbox}`");
        }

        Ok(indexed)
    }

    /// Indexes the bodies the cache already holds, reaching for neither the
    /// server nor a body.
    ///
    /// This is the pass a cache older than the index needs: what a previous
    /// `download` left behind is what gets indexed. A folder the cache has
    /// never seen is refused rather than pulled, because a backfill that
    /// fetched would be a download under another name — and a download is the
    /// one thing a backfill exists to avoid.
    pub fn index_held_bodies(&mut self, mailbox: &str) -> Result<TermReport> {
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        if self.cache().is_none() {
            bail!(
                "the account has no `imap.cache` block, so there is nothing to index into.\n\
                 Add one and set `enabled = true`:\n\n\
                 [accounts.<name>.imap.cache]\n\
                 enabled = true"
            );
        }

        // Bulk is decided from the envelopes the cache holds, which is why
        // this pass needs no server: the senders are already counted there.
        let mut bulk: HashMap<String, bool> = HashMap::new();
        let uid_validity = {
            let Some(cache) = self.cache() else {
                bail!("the account has no `imap.cache` block, so there is nothing to index into");
            };

            let Some(state) = cache.mailbox_state(CACHE_ACCOUNT, mailbox) else {
                bail!(
                    "`{mailbox}` is not in the cache, so there is nothing to index: \
                     only a folder `download` has pulled can be indexed"
                );
            };

            let senders = account_sender_stats(cache);
            for (sender, (messages, subjects)) in &senders {
                if cache
                    .write_bulk_sender(CACHE_ACCOUNT, sender, *messages, *subjects)
                    .is_none()
                {
                    bail!("cannot record the senders of `{mailbox}` in the cache");
                }
                bulk.insert(sender.clone(), is_bulk(*messages, *subjects));
            }

            state.uidvalidity
        };

        let Some(cache) = self.cache() else {
            bail!("the account has no `imap.cache` block, so there is nothing to index into");
        };

        let report = index_cached(cache, mailbox, uid_validity, self.terms_ceiling(), &bulk)?;

        // One folder at a time is the granularity a resume can use: an index
        // pass rewrites a folder whole, so there is nothing finer to record.
        if let Some(job) = self.job_id {
            cache.touch_job(job, "index", Some(mailbox), None, report.indexed, 0);
        }

        Ok(report)
    }

    /// Fills the automaton with the mail that arrived since it last saw the
    /// folder, and with nothing else.
    ///
    /// Called wherever new envelopes land — a `download` and a search that
    /// caught the cache up both come through here — so the newest bodies reach a
    /// block whatever triggered the pull. What predates the `sam_at` column is
    /// already marked as handled by the migration, so this never reaches back
    /// into the account's history.
    pub fn fill_sam(&mut self, mailbox: &str) -> Result<u32> {
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        let Some(uid_validity) = self
            .cache()
            .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
            .map(|state| state.uidvalidity)
        else {
            return Ok(0);
        };

        let pending = self
            .cache()
            .map(|cache| cache.uids_without_sam(CACHE_ACCOUNT, mailbox, uid_validity))
            .unwrap_or_default();

        if pending.is_empty() {
            return Ok(0);
        }

        let envelopes: HashMap<u32, Envelope> = self
            .cache()
            .map(|cache| {
                cache
                    .read_envelopes(CACHE_ACCOUNT, mailbox, uid_validity)
                    .into_iter()
                    .map(|message| (message.uid, message.envelope))
                    .collect()
            })
            .unwrap_or_default();

        let entries: Vec<SamEntry> = pending
            .iter()
            .filter_map(|uid| {
                let envelope = envelopes.get(uid)?;

                Some(SamEntry {
                    folder: mailbox.to_owned(),
                    uid: *uid,
                    date: envelope
                        .date
                        .map(|date| date.to_rfc3339()[..10].to_owned())
                        .unwrap_or_default(),
                    subject: envelope.subject.clone(),
                })
            })
            .collect();

        // NOTE: the feed owns the order, the claim and the budget. This path only
        // decides which messages arrived since it last looked.
        let fed = self.feed_sam(entries)?;

        // A message the automaton refused is marked as seen anyway: it will not
        // take it this run or any later one.
        if let Some(cache) = self.cache() {
            for uid in &pending {
                cache.mark_sam(CACHE_ACCOUNT, mailbox, uid_validity, *uid);
            }
        }

        Ok(fed)
    }

    /// Feeds the automaton with the given messages, oldest first, and keeps its
    /// claim in step.
    ///
    /// This is the only place that writes blocks. Order, the claim and the
    /// budget are decided here, so a catch-up and the rebuild utility produce the
    /// same kind of window instead of two that only look alike: what a caller
    /// decides is which messages to offer, and nothing else.
    ///
    /// Oldest first, so the budget is spent on the newest mail — a block that
    /// runs out is the oldest one, and eviction takes from the same end. A
    /// message that does not fit is dropped rather than widening the window.
    pub fn feed_sam(&mut self, mut entries: Vec<SamEntry>) -> Result<u32> {
        if entries.is_empty() {
            return Ok(0);
        }

        // NOTE: 同步路径不会先跑一次正文搜索，所以这里按需打开：只读可写块，
        // 老块留作元数据。以前这里看 `self.sam` 为空就直接返回 0 —— 自动机
        // 于是从来没有在邮件到达时前进过，只剩重建工具一条路。
        if self.sam.is_none()
            && let Some((dir, config)) = self.sam_pending.clone()
        {
            match crate::imap::sam::SamStore::open_for_append(&dir, config) {
                Ok(store) => self.sam = Some(store),
                Err(err) => {
                    eprintln!("sam: cannot open the store to append: {err:#}");
                    return Ok(0);
                }
            }
        }

        // NOTE: the day is the unit a block states, and the order it is filled in
        // has to agree with it. Comparing whole timestamps would rank two
        // messages of one day by their zones, which is not what a range says.
        entries.sort_by(|a, b| a.date.get(..10).cmp(&b.date.get(..10)));

        let mut sam = self.sam.take();
        let mut fed = 0u32;
        let total = entries.len();

        // NOTE: 这批缺的正文先按批拉齐，再逐封读。逐封 `FETCH` 是一封一个往返，
        // 实测约 2.4 秒一封；`download` 走的是 50 MB 一批，差一个数量级。存的既然
        // 已经是同一个 `messages.raw` 列，拉的节奏也该是同一个。
        let mut wanted: HashMap<String, (u32, Vec<u32>)> = HashMap::new();

        for entry in &entries {
            let Some(uidvalidity) = self
                .cache()
                .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, &entry.folder))
                .map(|state| state.uidvalidity)
            else {
                continue;
            };

            let held = self.cache().and_then(|cache| {
                cache.read_raw_body(CACHE_ACCOUNT, &entry.folder, uidvalidity, entry.uid)
            });

            if held.is_none() {
                wanted
                    .entry(entry.folder.clone())
                    .or_insert_with(|| (uidvalidity, Vec::new()))
                    .1
                    .push(entry.uid);
            }
        }

        for (folder, (uidvalidity, uids)) in wanted {
            eprintln!("sam: fetching {} body(ies) for `{folder}`", uids.len());
            let _ = self.fetch_uids_bodies(&folder, uidvalidity, &uids);
        }

        eprintln!("sam: feeding {total} message(s)");

        for entry in entries {
            let uidvalidity = self
                .cache()
                .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, &entry.folder))
                .map(|state| state.uidvalidity);

            // NOTE: 正文落进缓存，不再读完就扔 —— 自动机覆盖到哪里，正文就留到
            // 哪里。缓存里已经有的不再向服务器要一次：一批里先落盘的那些封走到
            // 这里时正文已在。
            let raw = match uidvalidity.and_then(|uidvalidity| {
                self.cache().and_then(|cache| {
                    cache.read_raw_body(CACHE_ACCOUNT, &entry.folder, uidvalidity, entry.uid)
                })
            }) {
                Some(cached) => cached,
                None => {
                    let Ok(fetched) = self.get_message(&entry.folder, &entry.uid.to_string(), false)
                    else {
                        continue;
                    };

                    if let Some(uidvalidity) = uidvalidity
                        && let Some(cache) = self.cache()
                    {
                        let _ = cache.write_raw(
                            CACHE_ACCOUNT,
                            &entry.folder,
                            uidvalidity,
                            entry.uid,
                            &fetched,
                        );
                    }

                    fetched
                }
            };

            let Some(parsed) = MessageParser::new().parse(&raw) else {
                continue;
            };

            let day = entry.date.get(..10).unwrap_or(entry.date.as_str());

            // NOTE: 只索引这一封自己写的那段，引用进去的旧对话不算 —— 否则一句
            // 新回复会把前面十几轮的引用一起索引，块容量全花在重复的文本上。
            let body = body_plain_text(&parsed);
            let body = Self::first_round(&body);

            if let Some(store) = sam.as_mut() {
                let evicted = store.push(entry.uid, &entry.folder, day, body, &entry.subject)?;

                // NOTE: 块丢到哪里，正文就丢到哪里。块说的是窗口，窗口之外的
                // 正文缓存不再欠。
                if !evicted.is_empty() {
                    self.drop_cached_bodies(&evicted);
                }
            }

            // NOTE: the claim is written with the block, one message at a time,
            // so a run killed midway leaves a claim describing exactly what is on
            // disk. It may lag by the message in flight; it never leads.
            if let Some(store) = sam.as_ref()
                && let Some(cache) = self.cache()
            {
                cache.write_sam_claim(
                    CACHE_ACCOUNT,
                    store
                        .blocks()
                        .iter()
                        .map(|block| block.from_date.as_str())
                        .min()
                        .unwrap_or_default(),
                    store
                        .blocks()
                        .iter()
                        .map(|block| block.to_date.as_str())
                        .max()
                        .unwrap_or_default(),
                    store.blocks().iter().map(|block| block.docs.len() as u32).sum(),
                    store.blocks().iter().map(|block| block.bytes()).sum(),
                );
            }

            fed += 1;

            if fed % 100 == 0 {
                eprintln!("sam: fed {fed}/{total}");
            }
        }

        self.sam = sam;

        if fed > 0
            && let Some(cache) = self.cache()
        {
            cache.recalc_claim_months_all(CACHE_ACCOUNT, crate::imap::cache::STRUCTURE_SAM);
        }

        Ok(fed)
    }

    /// The part of a body its author wrote, with the history below it cut away.
///
/// A reply carries every message before it, quoted. Indexing that quotes history
/// once per message: a thread of twenty replies puts the same text into the
/// automaton twenty times, and the block budget pays for all of it. What a
/// search wants to find is what somebody said, not what they answered.
///
/// The cut is the first line that looks like a quote header, which is what the
/// clients in this mailbox actually emit. A body that never looks like one is
/// indexed whole.
fn first_round(body: &str) -> &str {
    let mut offset = 0usize;

    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_start();

        let quoted = trimmed.starts_with('>')
            || trimmed.starts_with("-----Original Message")
            || trimmed.starts_with("-----原始邮件")
            || trimmed.starts_with("----- Forwarded")
            || trimmed.starts_with("发件人:")
            || trimmed.starts_with("发件时间:")
            || trimmed.starts_with("From:")
            || trimmed.starts_with("________")
            || (trimmed.starts_with("On ") && trimmed.trim_end().ends_with("wrote:"))
            || (trimmed.starts_with("在 ") && trimmed.trim_end().ends_with("写道:"));

        if quoted {
            return &body[..offset];
        }

        offset += line.len();
    }

    body
}

    /// Drops the bodies of the messages a block no longer covers.
    ///
    /// The block states a window, and a body outside it is one the cache no
    /// longer owes. A folder whose state is gone drops nothing: its rows went
    /// with it, so there is no `UIDVALIDITY` to name them by.
    fn drop_cached_bodies(&self, docs: &[(String, u32)]) {
        let Some(cache) = self.cache() else {
            return;
        };

        let mut rows: Vec<(String, i64, i64)> = Vec::new();

        for (folder, uid) in docs {
            if let Some(state) = cache.mailbox_state(CACHE_ACCOUNT, folder.as_str()) {
                rows.push((folder.clone(), state.uidvalidity as i64, *uid as i64));
            }
        }

        if rows.is_empty() {
            return;
        }

        let dropped = cache.drop_bodies(CACHE_ACCOUNT, &rows);
        log::debug!("dropped {dropped} body(ies) with the block that held them");
    }

    /// What the server holds above this folder's cursor.
    ///
    /// Asked through `STATUS`, which reads one number without selecting the
    /// mailbox — the point of a probe is to cost less than the pull it decides
    /// against.
    ///
    /// Three answers, because a folder the server will not describe is not a
    /// folder holding nothing new (see [`Probe`]).
    pub fn probe(&mut self, mailbox: &str) -> Result<Probe> {
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        // NOTE: what a resident process answered for this folder moments ago is
        // this call's answer too. Asking again would cost a round-trip per folder
        // and tell the same thing.
        if let Some(known) = self.probes.get(mailbox).copied() {
            return Ok(known);
        }

        let mbox = parse_mailbox(mailbox)?;

        let reply = self.status(mbox, vec![StatusDataItemName::UidNext].into());

        let (uid_next, mechanism) = match &reply {
            Ok(items) => (
                status_uid_next(items.as_slice()),
                crate::imap::link::Mechanism::Other,
            ),
            Err(err) => {
                // NOTE: the mechanism is recorded here and nowhere else, so a
                // folder that kept failing is told apart from one the server
                // refused once. The action still answers `Unreachable`: what
                // this note adds is the reason, not a new decision.
                let mechanism = crate::imap::link::classify(err);
                diag::cost!(
                    "op=probe mailbox={} mechanism={} retryable={}",
                    diag::quoted(mailbox),
                    mechanism.as_str(),
                    mechanism.retryable(),
                );
                (None, mechanism)
            }
        };

        let Some(uid_next) = uid_next else {
            // NOTE: a server that will not answer is not a folder known to be
            // current, and it is not a folder known to hold nothing new either.
            // Both readings would be a promise nobody made.
            return Ok(Probe::Unreachable(mechanism));
        };

        let cursor = self
            .cache()
            .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
            .map(|state| state.max_pulled_uid)
            .unwrap_or(0);

        let behind = uid_next.saturating_sub(1).saturating_sub(cursor);

        if behind == 0 {
            Ok(Probe::Current)
        } else {
            Ok(Probe::Behind(behind))
        }
    }

    /// Pulls one folder to the present, and reports what it took.
    ///
    /// The pull itself, and nothing else: what is behind is `probe`'s question,
    /// and the two are kept apart so a caller can ask the cheap one first.
    pub fn catch_up(&mut self, mailbox: &str) -> Result<u32> {
        Ok(self.cache_mailbox(mailbox, None, None, None)?.pulled)
    }

    /// Probes every folder the cache knows, and catches up the ones behind.
    ///
    /// A cache answers only as far as its last pull reached, so a command that
    /// reports on the present has to reach the present first. Probing is what
    /// keeps that from costing a search per folder: a folder whose `UIDNEXT` has
    /// not moved past its cursor is skipped without being asked anything else.
    ///
    /// A sync that cannot happen is an error, not a quiet answer about the past.
    pub fn catch_up_all(&mut self) -> Result<CatchUp> {
        if self.cache().is_none() {
            bail!(
                "this account has no local cache, so there is nothing to catch up.\n\
                 Add an `[accounts.<name>.imap.cache]` block with `enabled = true`."
            );
        }

        let targets: Vec<String> = self
            .cache()
            .map(|cache| {
                cache
                    .mailbox_states(CACHE_ACCOUNT)
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect()
            })
            .unwrap_or_default();

        self.catch_up_each(targets)
    }

    /// Catches up the folders named, and reports what each answer was.
    ///
    /// The one path a catch-up takes, whatever chose the folders: a command
    /// asking about all of them and a login sweeping one call this, so neither
    /// grows a second way to pull.
    ///
    /// A folder the server will not describe is collected, not raised: one
    /// folder's silence must not fail a read about several. A folder that
    /// answers but whose pull fails is still an error, because that failure is
    /// about every row the pull was meant to write.
    pub fn catch_up_each<I>(&mut self, targets: I) -> Result<CatchUp>
    where
        I: IntoIterator<Item = String>,
    {
        let mut out = CatchUp::default();

        for target in targets {
            match self.probe(&target)? {
                Probe::Current => {}
                Probe::Behind(_) => match self.catch_up(&target) {
                    Ok(count) => out.pulled.push((target, count)),
                    // NOTE: one folder's failed pull is collected rather than
                    // raised: the answer says that folder's freshness was not
                    // confirmed, and the folders after it are still pulled.
                    Err(err) => {
                        let mechanism = crate::imap::link::classify_anyhow(&err);
                        diag::cost!(
                            "op=catch-up mailbox={} confirmed=false mechanism={}",
                            diag::quoted(&target),
                            mechanism.as_str(),
                        );
                        out.unreachable.push(target);
                    }
                },
                // NOTE: the folder is kept apart from the ones that were pulled,
                // so an answer built from this can say its freshness was not
                // confirmed instead of claiming to be the present.
                Probe::Unreachable(mechanism) => {
                    diag::cost!(
                        "op=catch-up mailbox={} confirmed=false mechanism={}",
                        diag::quoted(&target),
                        mechanism.as_str(),
                    );
                    out.unreachable.push(target);
                }
            }
        }

        Ok(out)
    }

    /// Rebuilds the automaton from the server, newest first.
    ///
    /// A block states a date range, and that statement only holds when the text
    /// went in in the order of those dates: a message appended out of turn
    /// widens the window a block claims without widening what it holds. So the
    /// run lists what the server holds since `since`, orders it by `Date:`
    /// descending, and appends newest first — which also makes a budget that runs
    /// out keep the newest mail and drop the oldest, the way the window is meant
    /// to behave.
    ///
    /// The bodies are read from the server and not kept: the automaton holds the
    /// text it indexed, and the cache is a different budget with a different
    /// purpose.
    pub fn rebuild_sam(&mut self, since: NaiveDate) -> Result<SamRebuildReport> {
        let Some(config) = self.sam_config() else {
            bail!(
                "the account declares no `sam` block, so there is no automaton to rebuild.\n\
                 Add one with a block count above 0:\n\n\
                 [accounts.<name>.sam]\n\
                 block-bytes = \"80MB\"\n\
                 blocks = 5"
            );
        };

        let Some(dir) = self
            .cache_path()
            .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
        else {
            bail!("cannot locate the cache directory that holds the automaton");
        };

        // NOTE: the blocks go first. What is on disk was filled by whatever order
        // an earlier run walked in, and a rebuild that appended to it would mix
        // that order into the window this run states.
        self.clear_sam_blocks()?;
        self.sam = Some(crate::imap::sam::SamStore::open(
            &crate::imap::sam::sam_dir(&dir, self.cache_account()),
            config,
        )?);

        let mailboxes: Vec<String> = self
            .list_mailboxes(false)?
            .into_iter()
            .map(|mailbox| mailbox.id)
            .collect();

        let mut candidates: Vec<(String, u32, String, String)> = Vec::new();
        let folder_total = mailboxes.len();
        let mut folder_done = 0usize;

        for mailbox in &mailboxes {
            folder_done += 1;
            // NOTE: 这一趟要遍历三十个箱子、每个都要 SELECT + SEARCH + FETCH，
            // 全程没有一句输出的话，跑的人和看的人都只能干等 —— 早先一次
            // rebuild 就是这么被当成卡死杀掉的。
            eprintln!("sam: collect {folder_done}/{folder_total} `{mailbox}`");

            let Ok(mbox) = parse_mailbox(mailbox) else {
                continue;
            };
            let Ok(select) = self.select(mbox, ImapMailboxSelectOptions::default()) else {
                continue;
            };
            if select.exists.unwrap_or(0) == 0 || select.uid_validity.is_none() {
                continue;
            }

            // NOTE: 正文落进缓存时要按这一箱的 `UIDVALIDITY` 定位行，而
            // `feed_sam` 读的是缓存，不是这次 `SELECT`。缓存里还没有这一箱时先
            // 把它拉进来（只到信封），否则填进自动机的邮件拿不到正文，这一趟
            // rebuild 说的窗口就成了空话。已有的箱子不付这次往返。
            if self
                .cache()
                .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
                .is_none()
            {
                let _ = self.cache_mailbox(mailbox, None, None, None);
            }

            let keys = vec![SearchKey::SentSince(imap_date(since)?)];
            let Ok(uids) =
                self.search(Vec1::unvalidated(keys), ImapMessageSearchOptions { uid: true })
            else {
                // A server that cannot express the bound answers nothing; the
                // folder is left out rather than read whole.
                continue;
            };
            if uids.is_empty() {
                continue;
            }

            let numbers: Vec<String> = uids.iter().map(|uid| uid.get().to_string()).collect();

            for chunk in numbers.chunks(CACHE_PULL_BATCH as usize) {
                let joined = chunk.join(",");
                let Ok(sequence_set) = SequenceSet::try_from(joined.as_str()) else {
                    continue;
                };

                let Ok(data) = self.fetch(
                    sequence_set,
                    build_item_names(false, true),
                    ImapMessageFetchOptions {
                        uid: true,
                        ..Default::default()
                    },
                ) else {
                    continue;
                };

                for envelope in envelopes_of(data) {
                    let Ok(uid) = envelope.id.parse::<u32>() else {
                        continue;
                    };
                    let date = envelope
                        .date
                        .map(|date| date.to_rfc3339())
                        .unwrap_or_default();
                    candidates.push((mailbox.clone(), uid, date, envelope.subject.clone()));
                }
            }
        }

        let offered = candidates.len();
        eprintln!("sam: {offered} message(s) to feed");
        let entries: Vec<SamEntry> = candidates
            .into_iter()
            .map(|(folder, uid, date, subject)| SamEntry {
                folder,
                uid,
                date,
                subject,
            })
            .collect();

        // NOTE: the feed decides the order, the claim and the budget; the rebuild
        // only decides which messages to offer. Two writers would be two windows
        // that only look alike.
        let fed = self.feed_sam(entries)?;

        let (documents, blocks, bytes, from, to) = self
            .sam
            .as_ref()
            .map(|store| {
                (
                    store
                        .blocks()
                        .iter()
                        .map(|block| block.docs.len() as u32)
                        .sum::<u32>(),
                    store.blocks().len(),
                    store.blocks().iter().map(|block| block.bytes()).sum::<u64>(),
                    store
                        .blocks()
                        .iter()
                        .map(|block| block.from_date.clone())
                        .min()
                        .unwrap_or_default(),
                    store
                        .blocks()
                        .iter()
                        .map(|block| block.to_date.clone())
                        .max()
                        .unwrap_or_default(),
                )
            })
            .unwrap_or((0, 0, 0, String::new(), String::new()));

        Ok(SamRebuildReport {
            documents,
            blocks,
            bytes,
            from,
            to,
            unreadable: offered.saturating_sub(fed as usize) as u32,
        })
    }

    /// Indexes the bodies of a folder without keeping them.
    ///
    /// The body is fetched, read for what it says, written into the index and
    /// then dropped: a `body` clause needs the terms and the text's trigrams,
    /// not the message. That is what lets the index cover the whole pull window
    /// while the cache holds no bodies at all, and it is why `indexed_at`
    /// exists — a message that holds no body may still be fully indexed.
    ///
    /// The count a term's rarity is judged by is left empty here, and that is
    /// deliberate: an empty count keeps the identifiers (the tokens carrying a
    /// digit or a separator, which is what a ticket number, a program name and
    /// a batch id are) and drops the plain words, whose worth cannot be judged
    /// without the frequency of the whole mailbox. Judging them by a batch would
    /// be worse than not judging them.
    pub fn index_streaming(&mut self, mailbox: &str) -> Result<TermReport> {
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        if self.cache().is_none() {
            bail!(
                "the account has no `imap.cache` block, so there is nothing to index into.\n\
                 Add one and set `enabled = true`:\n\n\
                 [accounts.<name>.imap.cache]\n\
                 enabled = true"
            );
        }

        let Some(uid_validity) = self
            .cache()
            .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
            .map(|state| state.uidvalidity)
        else {
            bail!(
                "`{mailbox}` is not in the cache, so there is nothing to index: \
                 only a folder `download` has pulled can be indexed"
            );
        };

        // The envelopes are read once: the address tokens and the subject come
        // from them, and asking the cache per message would be one query per
        // message over tens of thousands of rows.
        let envelopes: HashMap<u32, Envelope> = self
            .cache()
            .map(|cache| {
                cache
                    .read_envelopes(CACHE_ACCOUNT, mailbox, uid_validity)
                    .into_iter()
                    .map(|message| (message.uid, message.envelope))
                    .collect()
            })
            .unwrap_or_default();

        let pending = self
            .cache()
            .map(|cache| cache.uids_without_index(CACHE_ACCOUNT, mailbox, uid_validity))
            .unwrap_or_default();

        let counts: HashMap<String, u32> = HashMap::new();
        let ceiling = self.terms_ceiling();

        let mut indexed = 0u32;
        let mut unparsable = 0u32;
        let mut unparsable_uids: Vec<u32> = Vec::new();
        let mut kept = 0u32;
        let mut distinct: HashSet<String> = HashSet::new();

        for batch in pending.chunks(CACHE_PULL_BATCH as usize) {
            let bodies = self.fetch_raw_bodies(mailbox, batch)?;

            let Some(cache) = self.cache() else {
                break;
            };

            for (uid, raw) in &bodies {
                let parsed = match part::parse(raw) {
                    Ok(parsed) => parsed,
                    Err(_) => {
                        unparsable += 1;
                        unparsable_uids.push(*uid);

                        // A body the parser refuses is marked as indexed anyway:
                        // retrying it every run would cost one fetch per run for
                        // ever, and the message is not indexable by this build.
                        cache.mark_indexed(CACHE_ACCOUNT, mailbox, uid_validity, *uid);
                        continue;
                    }
                };

                let envelope = envelopes.get(uid);
                let subject = envelope.map(|e| e.subject.as_str()).unwrap_or("");
                let sender = envelope.map(|e| address_text(&e.from)).unwrap_or_default();
                let recipients = envelope.map(|e| address_text(&e.to)).unwrap_or_default();
                let addresses = envelope
                    .map(|e| message_address_tokens(e, &parsed))
                    .unwrap_or_default();

                let displayed = body_terms(&body_tokens(&parsed), &counts, ceiling);
                let terms = indexed_terms(&displayed, &addresses, &attachment_names(&parsed));
                let body_text = body_plain_text(&parsed);

                if cache
                    .write_terms(CACHE_ACCOUNT, mailbox, uid_validity, *uid, &terms)
                    .is_none()
                    || cache
                        .write_display_terms(CACHE_ACCOUNT, mailbox, uid_validity, *uid, &displayed)
                        .is_none()
                    || cache
                        .write_fts(
                            CACHE_ACCOUNT,
                            mailbox,
                            uid_validity,
                            *uid,
                            subject,
                            &sender,
                            &recipients,
                            &body_text,
                        )
                        .is_none()
                {
                    bail!("cannot write the index of UID {uid} of `{mailbox}`");
                }

                cache.mark_indexed(CACHE_ACCOUNT, mailbox, uid_validity, *uid);

                indexed += 1;
                kept += terms.len() as u32;
                distinct.extend(terms);
            }

            // The claim and the cursor follow the batch, never lead it.
            let last = batch.last().copied();
            cache.bump_claim(
                CACHE_ACCOUNT,
                mailbox,
                crate::imap::cache::STRUCTURE_INDEX,
                bodies.len() as u32,
                last,
                None,
            );

            if let Some(job) = self.job_id {
                cache.touch_job(job, "index", Some(mailbox), last, bodies.len() as u32, 0);
            }
        }

        if let Some(cache) = self.cache() {
            cache.correct_claim(CACHE_ACCOUNT, mailbox, crate::imap::cache::STRUCTURE_INDEX);
        }

        Ok(TermReport {
            mailbox: mailbox.into(),
            uidvalidity: uid_validity,
            indexed,
            bulk_skipped: 0,
            no_raw: 0,
            unparsable,
            unparsable_uids,
            terms: kept,
            distinct_terms: distinct.len() as u32,
        })
    }

    /// The folders the cache holds, in the cache's own spelling.
    ///
    /// A backfill reads this instead of asking the server which folders exist:
    /// the ones it can index are exactly the ones it has pulled.
    pub fn cached_folders(&self) -> Result<Vec<String>> {
        let Some(cache) = self.cache() else {
            bail!("the account has no `imap.cache` block, so there is nothing to index into");
        };

        Ok(cache
            .mailbox_states(CACHE_ACCOUNT)
            .into_iter()
            .map(|(name, _)| name)
            .collect())
    }

    /// Derives the conversation forest of the account's cached messages, and
    /// keeps it beside the cache.
    ///
    /// The pass is the account's, not a mailbox's: a conversation is drawn
    /// across folders — a reply filed away from its parent belongs to its
    /// conversation only from here — so it reads every mailbox the cache
    /// holds and `mailbox` narrows nothing. No server is asked and no body
    /// is read: what is known of a conversation is what the cache already
    /// holds of it.
    ///
    /// What is kept is derived state, rebuilt whole by this pass and by no
    /// other: a message whose body the retention span later drops, and one
    /// whose mailbox the cache stops holding, both keep the place they have.
    ///
    /// A conversation is named after the message that started it, so caching
    /// an earlier ancestor renames the conversations below it, and a reply
    /// joins its parent's conversation the moment its parent is cached.
    /// Nothing should keep a thread id across a pass: it is what the cache
    /// holds today, not what the mail says.
    pub fn index_threads(&self) -> Result<ThreadReport> {
        let started = Instant::now();
        let Some(cache) = self.cache() else {
            bail!(
                "the account has no `imap.cache` block, so there is nothing to draw a tree from.\n\
                 Add one and set `enabled = true`:\n\n\
                 [accounts.<name>.imap.cache]\n\
                 enabled = true"
            );
        };

        // Every mailbox the cache holds, whatever its pull left behind: a
        // partial pull holds messages that really are there, and a
        // conversation is drawn from the messages there are.
        //
        // The forest is drawn over all of them at once — a parent filed in
        // another folder is what makes a conversation cross one — so the
        // messages are gathered first, each beside the row it will be
        // written back to.
        let mut rows: Vec<(String, u32, u32)> = Vec::new();
        let mut messages: Vec<thread::Message> = Vec::new();

        for (mailbox, state) in cache.mailbox_states(CACHE_ACCOUNT) {
            for (uid, message) in
                cache.read_thread_messages(CACHE_ACCOUNT, &mailbox, state.uidvalidity)
            {
                rows.push((mailbox.clone(), state.uidvalidity, uid));
                messages.push(message);
            }
        }

        let forest = thread::forest(&messages);
        let mut threads: HashSet<&str> = HashSet::new();
        let mut placed = 0u32;

        for ((mailbox, uid_validity, uid), message) in rows.iter().zip(&messages) {
            let Some(place) = forest.get(&message.id) else {
                continue;
            };

            threads.insert(place.id.as_str());
            if cache
                .write_thread(CACHE_ACCOUNT, mailbox, *uid_validity, *uid, place)
                .is_none()
            {
                bail!("cannot write the tree of `{mailbox}` into the cache");
            }

            placed += 1;
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;

        diag::cost!(
            "op=eval kind=threads messages={placed} threads={} elapsed_ms={elapsed_ms}",
            threads.len(),
        );

        Ok(ThreadReport {
            messages: placed,
            threads: threads.len() as u32,
            elapsed_ms,
        })
    }

    /// Drops the cached bodies nothing has referenced for `span`, and reports
    /// what it dropped.
    ///
    /// It is the retention span asked for by hand rather than waited for: the
    /// same rule over the whole account, and no throttle — an account whose
    /// `imap.cache.retention` is `forever` keeps every body until a run like
    /// this names a span. Only the body goes: the envelope, the terms, the
    /// vectors and the threads all stay standing, and a body that is gone is
    /// fetched back the next time a clause has to match one.
    ///
    /// `forever` names no span to forget past and drops nothing, which is
    /// the answer the same word leaves in `imap.cache.retention`. Any other
    /// spelling that is no span is refused rather than guessed at: a run
    /// that drops bodies on a mistake nobody named it for is not one to
    /// start.
    pub fn forget_idle_bodies(&self, span: &str) -> Result<ForgetReport> {
        let Some(cache) = self.cache() else {
            bail!(
                "the account has no `imap.cache` block, so there is no cache to forget bodies in.\n\
                 Add one and set `enabled = true`:\n\n\
                 [accounts.<name>.imap.cache]\n\
                 enabled = true"
            );
        };

        if span.trim().eq_ignore_ascii_case("forever") {
            return Ok(ForgetReport {
                forgotten: 0,
                days: None,
                pull_days: self.cache_pull_days,
            });
        }

        let Some(days) = parse_retention_span(span) else {
            bail!(
                "`{span}` is no span to forget bodies by: name one as `<n>d`, `<n>w`, `<n>mo`, \
                 `<n>y`, a bare number of days, or `forever`"
            );
        };

        Ok(ForgetReport {
            forgotten: cache.forget_idle_bodies(CACHE_ACCOUNT, days, self.cache_pull_days),
            days: Some(days),
            pull_days: self.cache_pull_days,
        })
    }

    /// Fetches and caches the bodies of `mailbox` the cache is missing,
    /// returning how many were fetched.
    ///
    /// A UID in `skip` is left where it is: a caller that means to index the
    /// mailbox leaves a machine's mail unread, and one that means to embed it
    /// asks for everything.
    /// Splits the uids into requests whose estimated raw size stays under
    /// `bytes`, a message over the budget getting a request of its own.
    ///
    /// The estimate is the envelope's `RFC822.SIZE`, which the server
    /// declared when the envelope was pulled: IMAP makes a message
    /// immutable, so that number does not age. It can still be off by a
    /// fraction of a percent, so the caller sums what actually arrived and
    /// lets that correct the next request.
    fn batch_by_bytes(&self, mailbox: &str, uid_validity: u32, uids: &[u32], bytes: u64) -> Vec<Vec<u32>> {
        let sizes: std::collections::HashMap<u32, u64> = self
            .cache()
            .map(|cache| cache.read_envelopes_by_uids(CACHE_ACCOUNT, mailbox, uid_validity, uids))
            .unwrap_or_default()
            .into_iter()
            .map(|row| (row.uid, row.envelope.size))
            .collect();

        let mut batches: Vec<Vec<u32>> = Vec::new();
        let mut batch: Vec<u32> = Vec::new();
        let mut total = 0u64;

        for &uid in uids {
            let size = sizes.get(&uid).copied().unwrap_or(0);

            if !batch.is_empty() && total + size > bytes {
                batches.push(std::mem::take(&mut batch));
                total = 0;
            }

            batch.push(uid);
            total += size;
        }

        if !batch.is_empty() {
            batches.push(batch);
        }

        batches
    }

    fn fetch_missing_bodies(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        limit: Option<u32>,
        skip: &HashSet<u32>,
        max_bytes: Option<u64>,
    ) -> Result<(u32, u64)> {
        let mut missing = self
            .cache()
            .map(|cache| cache.missing_raw_uids(CACHE_ACCOUNT, mailbox, uid_validity))
            .unwrap_or_default();

        missing.retain(|uid| !skip.contains(uid));

        if let Some(limit) = limit {
            missing.truncate(limit as usize);
        }

        let mut fetched = 0u32;
        let mut bytes = 0u64;

        // NOTE: a request never carries more than the caller's whole budget,
        // so a run asked for 1 MB does not open with the 50 MB request the
        // default would have made and blow through it in the first batch.
        let batch_limit = match max_bytes {
            Some(max) => batch_budget().min(max),
            None => batch_budget(),
        };

        for batch in self.batch_by_bytes(mailbox, uid_validity, &missing, batch_limit) {
            let bodies = self.fetch_raw_bodies(mailbox, &batch)?;

            // The bodies are written before the next batch is asked for, so
            // an interrupted pass keeps what it fetched rather than paying
            // for it twice.
            let write_span = diag::Span::new();
            let written = self
                .cache()
                .and_then(|cache| {
                    bodies.iter().try_fold((), |_, (uid, raw)| {
                        cache.write_raw(CACHE_ACCOUNT, mailbox, uid_validity, *uid, raw)
                    })
                })
                .is_some();
            if !written {
                bail!("cannot write the bodies of `{mailbox}` into the cache");
            }

            // One line per batch rather than per body: a pass reading a
            // mailbox writes five hundred of them at a time, and what a
            // caller weighs is the batch.
            diag::cost!(
                "op=cache-write kind=body mailbox={} rows={} bytes={} elapsed_ms={}",
                diag::quoted(mailbox),
                bodies.len(),
                bodies.iter().map(|(_, raw)| raw.len()).sum::<usize>(),
                write_span.close(diag::Spent::Write),
            );

            bytes += bodies.iter().map(|(_, raw)| raw.len() as u64).sum::<u64>();
            fetched += bodies.len() as u32;

            // NOTE: the budget is what a caller pays, not what a batch weighs:
            // it stops here rather than after the batch that crossed it, so a
            // run asked for 500 MB does not spend 1 GB because the last batch
            // happened to be large.
            if let Some(max) = max_bytes
                && bytes >= max
            {
                break;
            }
        }

        // NOTE: the recount happens once at the close of the run, not per
        // folder: the same rows are counted once instead of once per folder.

        Ok((fetched, bytes))
    }

    /// Fills the cache of `mailbox` with the bodies it does not hold yet,
    /// stopping once `max_bytes` have been fetched.
    ///
    /// Downloading and indexing are two things, and this is the first on its
    /// own: `download` runs this and then the index, while a body pass asked
    /// for its own sake is not made to pay for an index it will not use.
    pub fn download_bodies(&mut self, mailbox: &str, max_bytes: Option<u64>) -> Result<(u32, u64)> {
        // NOTE: filed under the canonical spelling, so `Inbox` from the
        // server and `inbox` from a caller address one row set.
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        // NOTE: a mailbox with no state has never been pulled, so pull its
        // envelopes first rather than refusing. That is what makes
        // `download` work right after `--clear`: the envelopes establish
        // `uidvalidity`, and the bodies then come after it.
        let uid_validity = match self
            .cache()
            .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
        {
            Some(state) => state.uidvalidity,
            None => {
                self.cache_mailbox(mailbox, None, None, None)?;

                self.cache()
                    .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
                    .map(|state| state.uidvalidity)
                    .ok_or_else(|| {
                        anyhow::anyhow!("`{mailbox}` could not be pulled into the cache")
                    })?
            }
        };

        let skip = HashSet::new();

        self.fetch_missing_bodies(mailbox, uid_validity, None, &skip, max_bytes)
    }

    /// Fetches exactly these uids, in the order given — the caller having
    /// already decided which ones the budget buys, newest first.
    ///
    /// Each batch is written before the next is asked for, so a run stopped
    /// mid-way keeps what it fetched rather than paying for it twice.
    fn fetch_uids_bodies(&mut self, mailbox: &str, uid_validity: u32, uids: &[u32]) -> Result<u32> {
        let mut fetched = 0u32;

        for batch in self.batch_by_bytes(mailbox, uid_validity, uids, batch_budget()) {
            let bodies = self.fetch_raw_bodies(mailbox, &batch)?;

            let write_span = diag::Span::new();
            let written = self
                .cache()
                .and_then(|cache| {
                    bodies.iter().try_fold((), |_, (uid, raw)| {
                        cache.write_raw(CACHE_ACCOUNT, mailbox, uid_validity, *uid, raw)
                    })
                })
                .is_some();
            if !written {
                bail!("cannot write the bodies of `{mailbox}` into the cache");
            }

            diag::cost!(
                "op=cache-write kind=body mailbox={} rows={} bytes={} elapsed_ms={}",
                diag::quoted(mailbox),
                bodies.len(),
                bodies.iter().map(|(_, raw)| raw.len()).sum::<usize>(),
                write_span.close(diag::Spent::Write),
            );

            fetched += bodies.len() as u32;

            // Same rule as the envelopes: the claim is written after the batch
            // it describes, so a kill here understates what is held and the
            // next pull refetches it.
            if let Some(cache) = self.cache() {
                let bytes: u64 = bodies.iter().map(|(_, raw)| raw.len() as u64).sum();
                let last = batch.last().copied();

                cache.bump_claim(
                    CACHE_ACCOUNT,
                    mailbox,
                    crate::imap::cache::STRUCTURE_BODIES,
                    bodies.len() as u32,
                    last,
                    None,
                );

                if let Some(job) = self.job_id {
                    cache.touch_job(
                        job,
                        "bodies",
                        Some(mailbox),
                        last,
                        bodies.len() as u32,
                        bytes,
                    );
                }
            }
        }

        Ok(fetched)
    }

    /// Fetches the raw bytes of a UID set, `BODY.PEEK[]` so that embedding
    /// a mailbox does not mark it read.
    fn fetch_raw_bodies(&mut self, mailbox: &str, uids: &[u32]) -> Result<Vec<(u32, Vec<u8>)>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }

        let mbox = parse_mailbox(mailbox)?;
        self.select(mbox, ImapMailboxSelectOptions::default())?;

        let sequence_set = uid_sequence_set(uids.to_vec())?;
        let items = MacroOrMessageDataItemNames::MessageDataItemNames(vec![
            MessageDataItemName::Uid,
            MessageDataItemName::BodyExt {
                section: None,
                partial: None,
                peek: true,
            },
        ]);
        let data = self.fetch(
            sequence_set,
            items,
            ImapMessageFetchOptions {
                uid: true,
                ..Default::default()
            },
        )?;

        let mut bodies = Vec::new();

        for (seq, items) in data {
            let items = items.into_inner();
            let uid = items
                .iter()
                .find_map(|item| match item {
                    MessageDataItem::Uid(uid) => Some(uid.get()),
                    _ => None,
                })
                .unwrap_or_else(|| seq.get());

            let raw = items.iter().find_map(|item| match item {
                MessageDataItem::BodyExt { data, .. } => {
                    data.0.as_ref().map(|data| data.as_ref().to_vec())
                }
                _ => None,
            });

            if let Some(raw) = raw {
                bodies.push((uid, raw));
            }
        }

        bodies.sort_by_key(|(uid, _)| *uid);
        Ok(bodies)
    }

    /// Adds, sets or removes flags on a UID set.
    pub fn store_flags(
        &mut self,
        mailbox: &str,
        ids: &[&str],
        flags: &[Flag],
        op: FlagOp,
    ) -> Result<()> {
        let mbox = parse_mailbox(mailbox)?;
        let sequence_set = parse_uids(ids)?;
        let imap_flags: Vec<ImapFlag<'static>> = flags.iter().map(flag_from).collect();
        let kind = match op {
            FlagOp::Add => StoreType::Add,
            FlagOp::Set => StoreType::Replace,
            FlagOp::Remove => StoreType::Remove,
        };

        self.select(mbox, ImapMailboxSelectOptions::default())?;
        self.store(
            sequence_set,
            kind,
            imap_flags,
            ImapMessageStoreOptions { uid: true },
        )?;

        Ok(())
    }

    /// Fetches one message's raw RFC 5322 bytes, marking it seen only
    /// when asked.
    ///
    /// Reading a message is referencing it: the body is what the retention
    /// span is applied to, and a message somebody read is not one to forget.
    /// Failing to record it costs nothing, so it is never allowed to cost
    /// the read.
    pub fn get_message(&mut self, mailbox: &str, id: &str, seen: bool) -> Result<Vec<u8>> {
        let mbox = parse_mailbox(mailbox)?;
        let sequence_set = parse_uids(&[id])?;

        let select = self.select(mbox, ImapMailboxSelectOptions::default())?;

        // NOTE: `BODY[]` sets `\Seen` server-side as a side effect, so
        // `--seen` costs no extra round trip where `BODY.PEEK[]` does not.
        let item_names =
            MacroOrMessageDataItemNames::MessageDataItemNames(vec![MessageDataItemName::BodyExt {
                section: None,
                partial: None,
                peek: !seen,
            }]);
        let data = self.fetch(
            sequence_set,
            item_names,
            ImapMessageFetchOptions {
                uid: true,
                ..Default::default()
            },
        )?;

        let raw = data
            .into_values()
            .flat_map(|items| items.into_inner().into_iter())
            .find_map(|item| match item {
                MessageDataItem::BodyExt { data, .. } => data.0.map(|d| d.as_ref().to_vec()),
                _ => None,
            })
            .ok_or_else(|| anyhow!("FETCH returned no body for the requested message"))?;

        // A message is designated by its UID, and a cache holding another
        // `UIDVALIDITY` holds other messages, so a reference recorded under
        // one the cache is not at updates nothing.
        if let (Some(uid), Some(uid_validity)) = (
            id.parse::<u32>().ok(),
            select.uid_validity.map(NonZeroU32::get),
        ) {
            if let Some(cache) = self.cache() {
                cache.touch_messages(CACHE_ACCOUNT, mailbox, uid_validity, &[uid]);
            }
        }

        Ok(raw)
    }

    /// Appends a message and returns its UID, from the UIDPLUS
    /// `APPENDUID` or, failing that, a UID `SEARCH` on its `Message-ID`.
    ///
    /// RFC 4315 §3 makes `APPENDUID` a SHOULD, so an acknowledged append
    /// whose UID cannot be recovered is still a success, with no UID.
    pub fn add_message(
        &mut self,
        mailbox: &str,
        flags: &[Flag],
        raw: Vec<u8>,
    ) -> Result<Option<String>> {
        let mbox = parse_mailbox(mailbox)?;
        let imap_flags: Vec<ImapFlag<'static>> = flags.iter().map(flag_from).collect();

        let (_, appenduid) = self.append(
            mbox.clone(),
            &raw,
            ImapMessageAppendOptions {
                flags: imap_flags,
                date: None,
                non_sync: false,
            },
        )?;

        if let Some((_, uid)) = appenduid {
            return Ok(Some(uid.to_string()));
        }

        // NOTE: without `APPENDUID`, which a server may omit even with
        // UIDPLUS, the UID is recovered by searching the message's own
        // `Message-ID`, which it therefore has to carry.
        let message_id = MessageParser::default()
            .parse_headers(&raw)
            .and_then(|parsed| parsed.message_id().map(str::to_string))
            .filter(|id| !id.is_empty());
        let Some(message_id) = message_id else {
            debug!("no APPENDUID and no Message-ID to search, appended UID unknown");
            return Ok(None);
        };

        self.select(mbox, ImapMailboxSelectOptions::default())?;

        let field =
            AString::try_from("Message-ID").map_err(|_| anyhow!("Invalid IMAP search header"))?;
        let value = AString::try_from(message_id.clone())
            .map_err(|_| anyhow!("Invalid IMAP search Message-ID value"))?;
        let criteria = Vec1::from(SearchKey::Header(field, value));
        let uids = self.search(criteria, ImapMessageSearchOptions { uid: true })?;

        let uid = uids.into_iter().max().map(|uid| uid.to_string());
        if uid.is_none() {
            debug!("no APPENDUID and no match for {message_id}, appended UID unknown");
        }

        Ok(uid)
    }

    /// Copies a UID set between two mailboxes.
    pub fn copy_messages(&mut self, from: &str, to: &str, ids: &[&str]) -> Result<usize> {
        let source = parse_mailbox(from)?;
        let target = parse_mailbox(to)?;
        let sequence_set = parse_uids(ids)?;

        self.select(source, ImapMailboxSelectOptions::default())?;
        let copy_uid = self.copy(sequence_set, target, ImapMessageCopyOptions { uid: true })?;

        Ok(self.copied_count(copy_uid, ids.len()))
    }

    /// Moves a UID set between two mailboxes.
    ///
    /// With RFC 6851 MOVE this is a single `UID MOVE`. Without it, it is
    /// the sequence RFC 6851 §1 describes for such servers: `UID COPY`,
    /// then `\Deleted` and, when RFC 4315 UIDPLUS is advertised, a
    /// `UID EXPUNGE` of the source UIDs `COPYUID` reported. Without
    /// UIDPLUS the messages stay flagged in the source, as
    /// `delete_messages` already does in the trash. A plain `EXPUNGE`
    /// would also remove every other `\Deleted` message.
    pub fn move_messages(&mut self, from: &str, to: &str, ids: &[&str]) -> Result<usize> {
        let source = parse_mailbox(from)?;
        let target = parse_mailbox(to)?;
        let sequence_set = parse_uids(ids)?;

        self.select(source, ImapMailboxSelectOptions::default())?;

        match (self.supports_move(), self.supports_uidplus()) {
            (true, _) => {
                let copy_uid =
                    self.r#move(sequence_set, target, ImapMessageMoveOptions { uid: true })?;
                Ok(self.copied_count(copy_uid, ids.len()))
            }
            (false, uidplus) => {
                let copy_uid = self.copy(
                    sequence_set.clone(),
                    target,
                    ImapMessageCopyOptions { uid: true },
                )?;
                let moved = self.copied_count(copy_uid.clone(), ids.len());
                if moved == 0 {
                    return Ok(0);
                }

                let to_remove = match copy_uid {
                    Some((_, source_uids, _)) => uid_sequence_set(source_uids)?,
                    None => sequence_set,
                };

                self.store(
                    to_remove.clone(),
                    StoreType::Add,
                    vec![ImapFlag::Deleted],
                    ImapMessageStoreOptions { uid: true },
                )?;

                if uidplus {
                    self.uid_expunge(to_remove)?;
                } else {
                    debug!(
                        "server lacks UIDPLUS, skipping UID EXPUNGE; \
                         messages stay flagged \\Deleted in the source"
                    );
                }

                Ok(moved)
            }
        }
    }

    /// Permanently deletes a UID set from the trash, returning whether
    /// the messages were really removed.
    ///
    /// They are flagged `\Deleted`, then `UID EXPUNGE`d one by one when
    /// the server advertises RFC 4315 UIDPLUS, which leaves every other
    /// `\Deleted` message alone. Without it they are only flagged.
    pub fn delete_messages(&mut self, mailbox: &str, ids: &[&str]) -> Result<bool> {
        let mailbox = crate::imap::cache::normalize_mailbox(mailbox);

        // A delete rewrites the cache like any other writer: refused while
        // another run owns it, and answered for once it is done.
        if let Some(job) = self.cache().and_then(|cache| cache.live_job(CACHE_ACCOUNT))
            && job.state == "running"
        {
            bail!(
                "another run is already writing this cache (pid {})",
                job.pid
            );
        }

        let mbox = parse_mailbox(mailbox)?;
        let uids = parse_uids(ids)?;

        self.select(mbox, ImapMailboxSelectOptions::default())?;
        self.store(
            uids.clone(),
            StoreType::Add,
            vec![ImapFlag::Deleted],
            ImapMessageStoreOptions { uid: true },
        )?;

        let expunged = if self.supports_uidplus() {
            self.uid_expunge(uids.clone())?;
            true
        } else {
            false
        };

        // The rows go too, and the claims with them. A message the server no
        // longer holds is one the cache cannot keep: the pull cursor only moves
        // forward, so nothing would ever remove it.
        let removed: Vec<u32> = ids.iter().filter_map(|id| id.parse().ok()).collect();
        let uid_validity = self
            .cache()
            .and_then(|cache| cache.mailbox_state(CACHE_ACCOUNT, mailbox))
            .map(|state| state.uidvalidity);

        if let (Some(cache), Some(uid_validity)) = (self.cache(), uid_validity) {
            cache.drop_messages(CACHE_ACCOUNT, mailbox, uid_validity, &removed);

            for structure in [
                crate::imap::cache::STRUCTURE_ENVELOPES,
                crate::imap::cache::STRUCTURE_BODIES,
                crate::imap::cache::STRUCTURE_INDEX,
            ] {
                cache.correct_claim(CACHE_ACCOUNT, mailbox, structure);
                cache.recalc_claim_months_all(CACHE_ACCOUNT, structure);
            }
        }

        Ok(expunged)
    }

    /// How many messages a UID `COPY` or `MOVE` really affected.
    ///
    /// A UIDPLUS `COPYUID` lists exactly those UIDs, so it is
    /// authoritative, its absence meaning nothing matched. Without
    /// UIDPLUS there is no such feedback, so the requested count answers
    /// rather than under-report a real copy as zero.
    fn copied_count(&self, copy_uid: ImapCopyUid, requested: usize) -> usize {
        match copy_uid {
            Some((_, source_uids, _)) => source_uids.len(),
            None if self.supports_uidplus() => 0,
            None => requested,
        }
    }
}

/// Derives and keeps the terms of every cached message of `mailbox` that is
/// not a machine's.
///
/// The cache is handed in rather than reached through the client, because
/// the pass reads and writes it throughout and holds it for its whole
/// length. The ceiling is what a token's count in the mailbox may reach and
/// still be a name rather than a word, and `bulk` says which senders write a
/// machine's mail — counted over the whole account, before this pass, and
/// left out of it.
fn index_cached(
    cache: &ImapCache,
    mailbox: &str,
    uid_validity: u32,
    ceiling: u32,
    bulk: &HashMap<String, bool>,
) -> Result<TermReport> {
    let span = diag::Span::new();
    let messages = cache.read_envelopes(CACHE_ACCOUNT, mailbox, uid_validity);

    // The first pass: how many messages of the mailbox carry each token,
    // which is what tells a name from a word. A machine's mail is not
    // counted, enough of it making any word of it look common — which is
    // the reading this pass exists to avoid.
    let counts = token_counts(&messages, bulk);

    let mut indexed = 0u32;
    let mut bulk_skipped = 0u32;
    let mut no_raw = 0u32;
    let mut unparsable = 0u32;
    let mut unparsable_uids: Vec<u32> = Vec::new();
    let mut kept = 0u32;
    let mut distinct: HashSet<String> = HashSet::new();
    let mut referenced: Vec<u32> = Vec::new();

    // The second pass: each message's own terms, with those counts in hand.
    for message in &messages {
        // NOTE: 机器邮件不携带任何人要找的名字，所以它的 terms 不写；但正文
        // 已经在缓存里时，全文索引没有理由再跳过它 —— 那是本地 CPU，不花带宽，
        // 而跳过意味着它的错误码、批次号永远搜不到。
        let bulk_message = is_bulk_message(&message.envelope, bulk);

        if bulk_message {
            bulk_skipped += 1;
        }

        let Some(raw) = message.raw.as_deref() else {
            // A body the cache does not hold says nothing, and `--limit`
            // bounds how many one run fetches. Counted rather than passed
            // over: a run that indexed 79% of a mailbox and said nothing
            // reads exactly like one that indexed all of it.
            no_raw += 1;
            continue;
        };

        // A body this pass reads is a reference to the message it came from,
        // before the reader is asked whether it takes it.
        referenced.push(message.uid);

        let Ok(parsed) = part::parse(raw) else {
            // One message the reader refuses is one message without terms,
            // not a mailbox without an index — but it is still one message
            // the index cannot answer for, so it is named rather than
            // dropped.
            debug!("cannot read the body of UID {} of `{mailbox}`", message.uid);
            unparsable += 1;
            unparsable_uids.push(message.uid);

            // NOTE: 解析不了的正文再读一遍也不会变；标记它，否则每一轮索引都
            // 会把它重新选出来、再失败一次。
            let _ = cache.mark_indexed(CACHE_ACCOUNT, mailbox, uid_validity, message.uid);
            continue;
        };

        let body_text = body_plain_text(&parsed);

        if !bulk_message {
            let displayed = body_terms(&body_tokens(&parsed), &counts, ceiling);
            let terms = indexed_terms(
                &displayed,
                &message_address_tokens(&message.envelope, &parsed),
                &attachment_names(&parsed),
            );

            if cache
                .write_terms(CACHE_ACCOUNT, mailbox, uid_validity, message.uid, &terms)
                .is_none()
            {
                bail!(
                    "cannot write the terms of UID {} of `{mailbox}`",
                    message.uid
                );
            }
            if cache
                .write_display_terms(
                    CACHE_ACCOUNT,
                    mailbox,
                    uid_validity,
                    message.uid,
                    &displayed,
                )
                .is_none()
            {
                bail!(
                    "cannot write the displayed terms of UID {} of `{mailbox}`",
                    message.uid
                );
            }

            kept += terms.len() as u32;
            distinct.extend(terms);
        }

        if cache
            .write_fts(
                CACHE_ACCOUNT,
                mailbox,
                uid_validity,
                message.uid,
                &message.envelope.subject,
                &address_text(&message.envelope.from),
                &address_text(&message.envelope.to),
                &body_text,
            )
            .is_none()
        {
            bail!(
                "cannot write the search text of UID {} of `{mailbox}`",
                message.uid
            );
        }

        // NOTE: 标记的是“这一封已经处理过”，不是“它的正文还在”：一次流式
        // 索引读完正文就扔，`indexed_at` 是唯一能说明它进过索引的东西。
        let _ = cache.mark_indexed(CACHE_ACCOUNT, mailbox, uid_validity, message.uid);

        indexed += 1;
    }

    // A machine's mail and a body the cache does not hold were not read, so
    // neither was referencing anything.
    cache.touch_messages(CACHE_ACCOUNT, mailbox, uid_validity, &referenced);

    // The counts are written after the terms they explain, so a run
    // interrupted in between leaves an index complete rather than counts
    // claiming terms that were never written.
    let counts: Vec<(String, u32)> = counts.into_iter().collect();
    if cache
        .write_term_counts(CACHE_ACCOUNT, mailbox, &counts)
        .is_none()
    {
        bail!("cannot record the term counts of `{mailbox}`");
    }

    diag::cost!(
        "op=eval kind=terms mailbox={} messages={} rows={} terms={kept} distinct={} elapsed_ms={}",
        diag::quoted(mailbox),
        messages.len(),
        indexed,
        distinct.len(),
        span.close(diag::Spent::Local),
    );

    Ok(TermReport {
        mailbox: mailbox.into(),
        uidvalidity: uid_validity,
        indexed,
        bulk_skipped,
        no_raw,
        unparsable,
        unparsable_uids,
        terms: kept,
        distinct_terms: distinct.len() as u32,
    })
}

/// The terms a message's own text carries: the identifiers it says and the
/// words the mailbox holds rarely.
///
/// This is the narrow set twice over — what the index keeps of a body, and
/// what a *result* shows. An address header and a file name are terms too,
/// but a message says neither of them, so a listing drawn from this set
/// cannot come to wear its address book.
fn body_terms(body: &HashSet<String>, counts: &HashMap<String, u32>, ceiling: u32) -> Vec<String> {
    let df = |term: &str| counts.get(term).copied().unwrap_or(0);
    let mut terms: Vec<String> = Vec::new();

    for term in body {
        // An identifier: letters with a digit or a separator, which is what
        // makes it a name rather than a word.
        let identifier = glossary::is_identifier(term) && df(term) <= ceiling;

        // A rare word: letters alone, held in a couple of messages of the
        // mailbox but not in one only — a word a single message says is as
        // likely a misspelling of a word every message says.
        let rare = letters_alone(term) && (2..=ceiling).contains(&df(term));

        if identifier || rare {
            terms.push(term.clone());
        }
    }

    terms.sort();
    terms
}

/// Everything one message is indexed by: the terms of its own text, the
/// people its address headers name, and the files it carries.
///
/// The address and file routes are not read through the counts — a person
/// and a file are named once and named whole — and they are indexed rather
/// than displayed: `radovan` has to find every message naming him, where
/// only the messages that *say* his name wear it.
fn indexed_terms(
    displayed: &[String],
    addresses: &HashSet<String>,
    files: &[String],
) -> Vec<String> {
    let mut terms: HashSet<String> = displayed.iter().cloned().collect();
    terms.extend(addresses.iter().cloned());

    for file in files {
        terms.insert(file.clone());

        // NOTE: a file name is kept as it is spelled, so that a query
        // written the way the file is spelled finds it; the lowercased
        // spelling is kept beside it, because every other term — and so
        // every token a query is cut into — is lowercased.
        let lowered = file.to_lowercase();
        if lowered != *file {
            terms.insert(lowered);
        }
    }

    let mut terms: Vec<String> = terms.into_iter().collect();
    terms.sort();
    terms
}

/// Whether a term is letters and nothing else.
fn letters_alone(term: &str) -> bool {
    !term.is_empty() && term.chars().all(|c| c.is_ascii_alphabetic())
}

/// How many messages of the mailbox carry each token.
///
/// A token is counted once per message however often that message says it,
/// which is what "held in at most ten messages" counts. A machine's mail is
/// not counted at all.
fn token_counts(messages: &[CachedMessage], bulk: &HashMap<String, bool>) -> HashMap<String, u32> {
    let mut counts = HashMap::new();

    for message in messages {
        if is_bulk_message(&message.envelope, bulk) {
            continue;
        }

        let Some(raw) = message.raw.as_deref() else {
            continue;
        };
        let Ok(parsed) = part::parse(raw) else {
            continue;
        };

        for token in body_tokens(&parsed) {
            *counts.entry(token).or_insert(0) += 1;
        }
    }

    counts
}

/// The tokens a message's own text carries, its markup and its signature
/// read off first.
///
/// Only the parts that are the body are read: a text file somebody attached
/// is a file, and its words are not what the message says.
/// The plain text a message's body parts carry, concatenated for the trigram
/// index.
///
/// HTML is stripped the same way the term pass strips it, so the two indexes
/// see the same words.
fn body_plain_text(message: &Message) -> String {
    let mut text = String::new();

    for leaf in part::leaves(message) {
        if part::role(message, leaf.part) != PartRole::Body {
            continue;
        }

        let html = part::mime(leaf.part) == "text/html";
        let raw = part::text(message, leaf.part);
        text.push_str(&glossary::strip(&raw, html));
        text.push(' ');
    }

    text
}

fn body_tokens(message: &Message) -> HashSet<String> {
    let mut tokens = HashSet::new();

    for leaf in part::leaves(message) {
        if part::role(message, leaf.part) != PartRole::Body {
            continue;
        }

        let html = part::mime(leaf.part) == "text/html";
        let text = part::text(message, leaf.part);
        tokens.extend(glossary::tokens(&glossary::strip(&text, html)));
    }

    tokens
}

/// The tokens a message's address headers carry.
///
/// The sender and the recipients come off the envelope the cache holds; a
/// `Cc:`, a `Bcc:` and a `Reply-To:` are read off the message's own
/// headers, which is where the three the envelope does not keep are.
///
/// This is how a person is found without knowing the language of their
/// name: `radovan` and `vykopalova` are names, not words.
/// The text of a set of addresses, name and email both, so a header search
/// finds a person by either half without the index learning a vocabulary.
fn address_text(addresses: &[Address]) -> String {
    addresses
        .iter()
        .map(|address| match address.name.as_deref() {
            Some(name) if !name.is_empty() => format!("{name} <{}>", address.email),
            _ => address.email.clone(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn message_address_tokens(envelope: &Envelope, message: &Message) -> HashSet<String> {
    let mut tokens = HashSet::new();

    for address in envelope.from.iter().chain(&envelope.to) {
        tokens.extend(address_tokens(address.name.as_deref(), &address.email));
    }

    for copies in [message.cc(), message.bcc(), message.reply_to()] {
        let Some(copies) = copies else {
            continue;
        };

        for address in copies.iter() {
            tokens.extend(address_tokens(
                address.name.as_deref(),
                address.address.as_deref().unwrap_or_default(),
            ));
        }
    }

    tokens
}

/// The tokens a name and the address it is written with carry, both of
/// them: an address is cut into the halves of itself, so the person is
/// found without anyone having typed the whole of it.
fn address_tokens(name: Option<&str>, email: &str) -> HashSet<String> {
    let text = match name.filter(|name| !name.is_empty()) {
        Some(name) => format!("{name} <{email}>"),
        None => email.to_string(),
    };

    glossary::tokens(&text)
}

/// The names of the files a message carries, each taken whole.
///
/// A part carrying a `Content-ID` is an image the body shows rather than a
/// file anyone sent, so it names nothing. A name is never split at its
/// separators: `261300057688_220375_MXUSD_071026062323.pdf` is one term, so
/// every part of it finds the message it arrived with.
fn attachment_names(message: &Message) -> Vec<String> {
    part::leaves(message)
        .filter(|leaf| part::content_id(leaf.part).is_none())
        .filter_map(|leaf| part::filename(message, leaf.part))
        .collect()
}

/// How many messages each sender wrote among `envelopes`, and how many
/// distinct subjects it wrote them about.
///
/// The sender is the whole `From`, its display name included: that is what
/// a mailbox shows, and two spellings of one address are two senders only
/// when the mail spells them that way.
fn sender_stats<'a>(
    envelopes: impl IntoIterator<Item = &'a Envelope>,
) -> HashMap<String, (u32, u32)> {
    let mut stats: HashMap<String, (u32, HashSet<String>)> = HashMap::new();

    for envelope in envelopes {
        let Some(sender) = sender_of(envelope) else {
            continue;
        };

        let entry = stats.entry(sender).or_default();
        entry.0 += 1;
        entry.1.insert(normalized_subject(&envelope.subject));
    }

    stats
        .into_iter()
        .map(|(sender, (messages, subjects))| (sender, (messages, subjects.len() as u32)))
        .collect()
}

/// How many messages each sender wrote across the whole account its cache
/// holds, and how many distinct subjects it wrote them about.
///
/// Read off the envelopes alone, because that is where a machine is visible:
/// how many messages it wrote about how few things, before anything of it is
/// read. The scope is the account's — a machine writing to `INBOX` and to
/// `Sent` is one machine, and a folder at a time reads a newsletter as a
/// person's mail — which is what lets the decision be made before a body is
/// paid for.
fn account_sender_stats(cache: &ImapCache) -> HashMap<String, (u32, u32)> {
    sender_stats(cache.read_account_envelopes(CACHE_ACCOUNT).iter())
}

/// The sender of a message as the cache spells it, `None` when it names
/// none.
///
/// The shape is the one the fingerprint is taken over, so that a sender is
/// one sender wherever the cache reads it.
fn sender_of(envelope: &Envelope) -> Option<String> {
    let from = envelope.from.first()?;

    Some(format!(
        "{} <{}>",
        from.name.as_deref().unwrap_or(""),
        from.email
    ))
}

/// Whether a sender wrote many copies of a few subjects rather than as many
/// messages as things.
fn bulk_sender(sender: &str, senders: &HashMap<String, bool>) -> bool {
    senders.get(sender).copied().unwrap_or(false)
}

/// Whether a message is a machine's.
///
/// The one question the fetch, the counts and the index all ask of a message
/// before they touch it, so it is asked in one place.
/// The first `subject` clause a filter names, if it names one.
///
/// What a hit off the automaton is re-checked against: the automaton holds the
/// body and the subject in one text and cannot say which of them matched.
fn subject_pattern(
    filter: &crate::email::search::filter::query::SearchEmailsFilterQuery,
) -> Option<&str> {
    use crate::email::search::filter::query::SearchEmailsFilterQuery as Q;

    match filter {
        Q::Subject(pattern) => Some(pattern),
        Q::And(left, right) | Q::Or(left, right) => {
            subject_pattern(left).or_else(|| subject_pattern(right))
        }
        _ => None,
    }
}

/// Whether a message comes from a sender the cache judges a machine.
fn is_bulk_message(envelope: &Envelope, bulk: &HashMap<String, bool>) -> bool {
    sender_of(envelope).is_some_and(|sender| bulk_sender(&sender, bulk))
}

/// Whether each sender of a listing is bulk, asked of the cache once per
/// sender rather than once per message.
fn bulk_senders(envelopes: &[Envelope], cache: &ImapCache) -> HashMap<String, bool> {
    let mut senders: HashMap<String, bool> = HashMap::new();

    for envelope in envelopes {
        let Some(sender) = sender_of(envelope) else {
            continue;
        };

        if !senders.contains_key(&sender) {
            let bulk = cache.is_bulk_sender(CACHE_ACCOUNT, &sender);
            senders.insert(sender, bulk);
        }
    }

    senders
}

/// What one result is ranked by: the terms it holds, then who wrote it.
///
/// A message holding more of what the query named comes first; among those
/// holding as many, a machine's mail comes after the mail a person wrote.
/// The `id` of an envelope is the UID the cache knows its terms by.
fn rank_of(envelope: &Envelope, hits: &HashMap<u32, u32>, bulk: &HashMap<String, bool>) -> Rank {
    let held = envelope
        .id
        .parse::<u32>()
        .ok()
        .and_then(|uid| hits.get(&uid).copied())
        .unwrap_or(0);
    let machine = sender_of(envelope)
        .and_then(|sender| bulk.get(&sender).copied())
        .unwrap_or(false);

    (Reverse(held), machine)
}

/// The UIDs the term postings can name for a filter, `None` when the index
/// cannot narrow it and every cached row stays a candidate.
///
/// Only `from` and `to` clauses are read this way, and only under `and`/
/// `not`: a disjunction cannot be intersected, and a token the index never
/// kept says nothing about what the mailbox holds — the candidate set stays
/// a superset, the shared matcher still deciding each row.
/// The uids the filter's `subject`, `from` and `to` clauses name, intersected;
/// `None` when a clause the header index cannot answer leaves every cached
/// message a candidate.
fn indexed_candidates(
    filter: Option<&SearchEmailsFilterQuery>,
    cache: &ImapCache,
    mailbox: &str,
    uid_validity: u32,
) -> Option<HashSet<u32>> {
    use SearchEmailsFilterQuery as Q;

    fn intersect(narrowed: &mut Option<HashSet<u32>>, set: HashSet<u32>) {
        *narrowed = Some(match narrowed.take() {
            Some(previous) => previous.intersection(&set).copied().collect(),
            None => set,
        });
    }

    fn walk(
        filter: &SearchEmailsFilterQuery,
        cache: &ImapCache,
        mailbox: &str,
        uid_validity: u32,
        narrowed: &mut Option<HashSet<u32>>,
    ) -> bool {
        match filter {
            // An `and` is narrowed by either side: the other side is evaluated
            // by the matcher after the read, so a superset is a safe candidate
            // set.
            Q::And(left, right) => {
                let left = walk(left, cache, mailbox, uid_validity, narrowed);
                let right = walk(right, cache, mailbox, uid_validity, narrowed);
                left || right
            }
            Q::Subject(pattern) => {
                let Some(set) = cache.search_headers_fts(
                    CACHE_ACCOUNT,
                    mailbox,
                    uid_validity,
                    "subject",
                    std::slice::from_ref(pattern),
                ) else {
                    return false;
                };
                intersect(narrowed, set);
                true
            }
            Q::From(pattern) => {
                let Some(set) = cache.search_headers_fts(
                    CACHE_ACCOUNT,
                    mailbox,
                    uid_validity,
                    "sender",
                    std::slice::from_ref(pattern),
                ) else {
                    return false;
                };
                intersect(narrowed, set);
                true
            }
            Q::To(pattern) => {
                let Some(set) = cache.search_headers_fts(
                    CACHE_ACCOUNT,
                    mailbox,
                    uid_validity,
                    "recipients",
                    std::slice::from_ref(pattern),
                ) else {
                    return false;
                };
                intersect(narrowed, set);
                true
            }
            // A negation, a disjunction and a clause the header index does not
            // answer leave every cached message a candidate; the matcher
            // decides them after the read.
            _ => false,
        }
    }

    let mut narrowed = None;
    walk(filter?, cache, mailbox, uid_validity, &mut narrowed);
    narrowed
}

/// How many of the query's terms each message of the mailbox holds, keyed
/// by UID.
///
/// Read backwards through the index rather than forwards per message: a
/// query names a few terms, where a mailbox's worth of message terms is not
/// what a search reads to rank a page. A term the mailbox never kept ranks
/// nothing, which is what "a query whose text is a term" means.
fn term_hits(terms: &[String], cache: &ImapCache, mailbox: &str) -> HashMap<u32, u32> {
    let mut hits: HashMap<u32, u32> = HashMap::new();

    for term in terms {
        for (found, uid) in cache.find_term(CACHE_ACCOUNT, term) {
            if found == mailbox {
                *hits.entry(uid).or_insert(0) += 1;
            }
        }
    }

    hits
}

/// The terms a query names: the tokens of the text its clauses carry.
///
/// A date, a flag and an order name no words, so a query carrying only
/// those ranks nothing and is answered in the order it asked for.
fn query_terms(filter: Option<&SearchEmailsFilterQuery>) -> Vec<String> {
    let mut text = String::new();
    collect_query_text(filter, &mut text);

    let mut terms: Vec<String> = glossary::tokens(&text).into_iter().collect();
    terms.sort();
    terms
}

/// Gathers the patterns a filter's text clauses carry into one string.
///
/// NOTE: the clauses are gathered rather than cut one by one so that the
/// tokens come out the way a body's do, a query and a body being cut by the
/// same rules.
fn collect_query_text(filter: Option<&SearchEmailsFilterQuery>, text: &mut String) {
    use SearchEmailsFilterQuery as Q;

    match filter {
        None => (),
        Some(Q::And(left, right)) | Some(Q::Or(left, right)) => {
            collect_query_text(Some(left), text);
            collect_query_text(Some(right), text);
        }
        Some(Q::Not(inner)) => collect_query_text(Some(inner), text),
        Some(Q::From(pattern))
        | Some(Q::To(pattern))
        | Some(Q::Subject(pattern))
        | Some(Q::Body(pattern)) => {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(pattern);
        }
        Some(_) => (),
    }
}

/// A subject with the long numbers a template varies taken out, so that two
/// copies of one machine's mail read as one subject.
///
/// A run number, a batch id and a serial number are what a template changes
/// between two of its messages; what it keeps is what the messages are
/// about. Six characters is the shortest run read as hexadecimal, which is
/// how a digest or a message id is spelled, and five the shortest run of
/// digits read as a template's — a month or a day is shorter than that, and
/// folding it away made a monthly payslip series read as a machine's.
///
/// NOTE: the two rules are applied to the longest run each can claim, the
/// hexadecimal one first, so that neither eats the other: taking the digits
/// of a digest first would read `0f1e2d3c` as eight numbers. A short number
/// is left standing deliberately — `qvaryfaldb13` and `qvaryfaldb04` then
/// read as two subjects where the messages differ only by it, which costs the
/// bulk verdict some precision. That trade is the right way round: a real
/// series left unindexed is a search that silently misses, while a machine's
/// mail indexed anyway is only space.
fn normalized_subject(subject: &str) -> String {
    let chars: Vec<char> = subject.chars().collect();
    let mut out = String::with_capacity(subject.len());
    let mut at = 0;

    while at < chars.len() {
        let digest = at;
        while at < chars.len() && chars[at].is_ascii_hexdigit() {
            at += 1;
        }
        if at - digest >= HEX_RUN {
            out.push('#');
            continue;
        }
        at = digest;

        while at < chars.len() && chars[at].is_ascii_digit() {
            at += 1;
        }
        if at - digest >= DIGIT_RUN {
            out.push('#');
            continue;
        }
        at = digest;

        out.extend(chars[at].to_lowercase());
        at += 1;
    }

    out
}

/// One `LIST` row: a mailbox, its delimiter and its attributes.
type ListRow = (
    ImapMailbox<'static>,
    Option<io_imap::types::core::QuotedChar>,
    Vec<FlagNameAttribute<'static>>,
);

/// Drops `\Noselect` containers (RFC 3501 section 6.3.8): they cannot hold
/// messages and would error out on any later shared-API op.
fn is_selectable(row: &ListRow) -> bool {
    !row.2.contains(&FlagNameAttribute::Noselect)
}

/// Converts one `LIST` row into the shared [`Mailbox`] shape.
fn mailbox_from(row: ListRow) -> Mailbox {
    let role = matches!(row.0, ImapMailbox::Inbox).then_some(MailboxRole::Inbox);
    let name = match row.0 {
        ImapMailbox::Inbox => "Inbox".to_string(),
        ImapMailbox::Other(other) => String::from_utf8_lossy(other.inner().as_ref()).into_owned(),
    };

    Mailbox {
        id: name.clone(),
        name,
        role,
        total: None,
        unread: None,
    }
}

/// Folds a `STATUS` response into the matching mailbox row.
fn apply_status(mailbox: &mut Mailbox, items: Vec<StatusDataItem>) {
    for item in items {
        match item {
            StatusDataItem::Messages(n) => mailbox.total = Some(u64::from(n)),
            StatusDataItem::Unseen(n) => mailbox.unread = Some(u64::from(n)),
            _ => {}
        }
    }
}

/// The `FETCH` item names a listing asks for, `BODYSTRUCTURE` included
/// only when the attachment column is drawn and `REFERENCES` only when a
/// cache pass is filling itself — the one header the envelope summary
/// cannot carry, read while the envelope is read.
fn build_item_names(
    with_attachment: bool,
    with_references: bool,
) -> MacroOrMessageDataItemNames<'static> {
    let mut names = vec![
        MessageDataItemName::Uid,
        MessageDataItemName::Flags,
        MessageDataItemName::Envelope,
        MessageDataItemName::Rfc822Size,
    ];
    if with_attachment {
        names.push(MessageDataItemName::BodyStructure);
    }
    if with_references {
        names.push(references_item());
    }
    MacroOrMessageDataItemNames::MessageDataItemNames(names)
}

/// The sequence set of one page, `None` when the window is empty. Page 1
/// is the most recent one.
fn compute_window(exists: u32, page: Option<u32>, page_size: Option<u32>) -> Option<String> {
    if exists == 0 {
        return None;
    }
    let page = page.unwrap_or(1).max(1);
    let Some(size) = page_size else {
        return Some("1:*".to_string());
    };
    if size == 0 {
        return None;
    }
    let skip = (page - 1).saturating_mul(size);
    if skip >= exists {
        return None;
    }
    let end = exists - skip;
    let start = end.saturating_sub(size - 1).max(1);
    Some(format!("{start}:{end}"))
}

/// Folds one `FETCH` row into a shared [`Envelope`].
fn envelope_from(seq: u32, items: Vec<MessageDataItem<'static>>) -> Envelope {
    let mut id = String::new();
    let mut message_id: Option<String> = None;
    let mut in_reply_to = Vec::new();
    let mut flags = BTreeSet::new();
    let mut subject = String::new();
    let mut from = Vec::new();
    let mut to = Vec::new();
    let mut date: Option<DateTime<FixedOffset>> = None;
    let mut size: u64 = 0;
    let mut has_attachment: Option<bool> = None;

    for item in items {
        match item {
            MessageDataItem::Uid(uid) => id = uid.get().to_string(),
            MessageDataItem::Flags(fs) => {
                flags = fs.into_iter().filter_map(flag_from_fetch).collect();
            }
            MessageDataItem::Envelope(env) => {
                if let Some(s) = env.subject.into_option() {
                    subject = decode_mime_bytes(s.as_ref());
                }
                if let Some(d) = env.date.into_option() {
                    date = parse_rfc2822_date(&bytes_to_string(d.as_ref()));
                }
                if let Some(m) = env.message_id.into_option() {
                    message_id = normalize_message_id(&bytes_to_string(m.as_ref()));
                }
                // NOTE: the ninth ENVELOPE element (RFC 3501 section
                // 7.4.2), so a reply's parent costs no extra round trip.
                if let Some(m) = env.in_reply_to.into_option() {
                    in_reply_to = parse_message_ids(&bytes_to_string(m.as_ref()));
                }
                from = env.from.iter().map(address_from).collect();
                to = env.to.iter().map(address_from).collect();
            }
            MessageDataItem::Rfc822Size(n) => size = u64::from(n),
            MessageDataItem::BodyStructure(structure) => {
                has_attachment = Some(body_structure_has_attachment(&structure));
            }
            _ => {}
        }
    }

    if id.is_empty() {
        id = seq.to_string();
    }

    Envelope {
        id,
        message_id,
        in_reply_to,
        flags,
        subject,
        from,
        to,
        date,
        size,
        has_attachment,
        thread: None,
    }
}

/// Converts a fetched flag into a shared [`Flag`], dropping the
/// non-flag fetch items.
fn flag_from_fetch(fetch: FlagFetch<'_>) -> Option<Flag> {
    let FlagFetch::Flag(flag) = fetch else {
        return None;
    };
    Some(Flag::from_raw(flag.to_string()))
}

/// Converts an ENVELOPE address into a shared [`Address`].
fn address_from(addr: &ImapAddress<'_>) -> Address {
    let name = addr
        .name
        .0
        .as_ref()
        .map(|s| decode_mime_bytes(s.as_ref()))
        .filter(|s| !s.is_empty());

    let mailbox = addr
        .mailbox
        .0
        .as_ref()
        .map(|s| bytes_to_string(s.as_ref()))
        .unwrap_or_default();
    let host = addr
        .host
        .0
        .as_ref()
        .map(|s| bytes_to_string(s.as_ref()))
        .unwrap_or_default();

    let email = if mailbox.is_empty() {
        host
    } else if host.is_empty() {
        mailbox
    } else {
        format!("{mailbox}@{host}")
    };

    Address { name, email }
}

/// Whether a body structure holds a part disposed as an attachment.
fn body_structure_has_attachment(structure: &BodyStructure<'_>) -> bool {
    match structure {
        BodyStructure::Single { extension_data, .. } => extension_data
            .as_ref()
            .and_then(|ext| ext.tail.as_ref())
            .and_then(|disposition| disposition.disposition.as_ref())
            .map(|(kind, _)| kind.as_ref().eq_ignore_ascii_case(b"attachment"))
            .unwrap_or(false),
        BodyStructure::Multi { bodies, .. } => {
            bodies.as_ref().iter().any(body_structure_has_attachment)
        }
    }
}

/// Maps a shared [`Flag`] onto its IMAP wire counterpart.
///
/// An IANA flag becomes the matching system flag, and a custom keyword a
/// Keyword atom, sanitised when it is not atom-safe.
fn flag_from(flag: &Flag) -> ImapFlag<'static> {
    match flag.iana() {
        Some(IanaFlag::Seen) => ImapFlag::Seen,
        Some(IanaFlag::Answered) => ImapFlag::Answered,
        Some(IanaFlag::Flagged) => ImapFlag::Flagged,
        Some(IanaFlag::Draft) => ImapFlag::Draft,
        Some(IanaFlag::Deleted) => ImapFlag::Deleted,
        Some(_) => ImapFlag::keyword(
            Atom::try_from(String::from(flag.raw()))
                .expect("canonical IANA keyword is a valid IMAP atom"),
        ),
        None => match Atom::try_from(String::from(flag.raw())) {
            Ok(atom) => ImapFlag::keyword(atom),
            Err(_) => ImapFlag::keyword(
                Atom::try_from(sanitise_atom(flag.raw()))
                    .expect("sanitised atom contains only atom-safe ASCII"),
            ),
        },
    }
}

/// Replaces every non-atom-safe byte with `_`, so a keyword carrying
/// spaces, controls or brackets survives a `STORE`.
fn sanitise_atom(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii()
                && !c.is_control()
                && !matches!(
                    c,
                    ' ' | '(' | ')' | '{' | '%' | '*' | '"' | '\\' | ']' | '\x7f'
                )
            {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Parses a shared mailbox name into an IMAP Mailbox token.
fn parse_mailbox(name: &str) -> Result<ImapMailbox<'static>> {
    String::from(name)
        .try_into()
        .map_err(|_| anyhow!("Invalid IMAP mailbox `{name}`"))
}

/// Parses stringified UIDs into an IMAP [`SequenceSet`].
fn parse_uids(ids: &[&str]) -> Result<SequenceSet> {
    let uids = ids
        .iter()
        .map(|s| s.parse().map_err(|_| anyhow!("Invalid message UID `{s}`")))
        .collect::<Result<_>>()?;

    uid_sequence_set(uids)
}

/// Builds an IMAP [`SequenceSet`] from numeric UIDs.
fn uid_sequence_set(uids: Vec<u32>) -> Result<SequenceSet> {
    if uids.is_empty() {
        bail!("Empty UID set");
    }

    let uids: Vec<NonZeroU32> = uids
        .into_iter()
        .map(|uid| NonZeroU32::new(uid).ok_or_else(|| anyhow!("Invalid message UID `{uid}`")))
        .collect::<Result<_>>()?;

    SequenceSet::try_from(uids).map_err(|_| anyhow!("Invalid UID set"))
}

/// Parses an RFC 2822 date, retrying without its day-of-week token.
fn parse_rfc2822_date(raw: &str) -> Option<DateTime<FixedOffset>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // NOTE: chrono rejects the whole timestamp when the day-of-week
    // disagrees with the date, which a surprising number of senders get
    // wrong. The token is redundant, so the retry drops it.
    DateTime::parse_from_rfc2822(trimmed)
        .or_else(|_| DateTime::parse_from_rfc2822(strip_weekday(trimmed)))
        .ok()
}

/// Drops the leading day-of-week token of an RFC 2822 date, leaving the
/// unambiguous remainder chrono parses without the weekday check.
fn strip_weekday(date: &str) -> &str {
    match date.split_once(", ") {
        Some((dow, rest)) if dow.len() == 3 && dow.bytes().all(|b| b.is_ascii_alphabetic()) => rest,
        _ => date,
    }
}

/// Renders bytes as UTF-8, falling back to latin-1 when they are not.
fn bytes_to_string(bytes: &[u8]) -> String {
    from_utf8(bytes).map(str::to_string).unwrap_or_else(|_| {
        let mut out = String::with_capacity(bytes.len());
        for b in bytes {
            out.push(*b as char);
        }
        out
    })
}

/// Decodes the RFC 2047 encoded words of an ENVELOPE string, falling back
/// to [`bytes_to_string`] on malformed input.
fn decode_mime_bytes(bytes: &[u8]) -> String {
    let decoder = Decoder::new().too_long_encoded_word_strategy(RecoverStrategy::Decode);
    decoder
        .decode(bytes)
        .unwrap_or_else(|_| bytes_to_string(bytes))
}

/// The id a partial body answer is resumed by: stable for the same mailbox
/// and filter, so a later `--resume` names this search and no other.
fn pending_search_id(mailbox: &str, uid_validity: u32, filter: &SearchEmailsFilterQuery) -> String {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    mailbox.hash(&mut hasher);
    uid_validity.hash(&mut hasher);
    format!("{filter:?}").hash(&mut hasher);
    format!("{:08x}", hasher.finish() & 0xffff_ffff)
}

/// A rough cost for a remaining fetch: the per-message rate this run just
/// paid, plus the bytes themselves at a megabyte a second.
fn estimate_fetch_seconds(count: usize, bytes: u64, seconds_per_message: f64) -> u64 {
    (count as f64 * seconds_per_message + bytes as f64 / (1024.0 * 1024.0))
        .ceil()
        .max(1.0) as u64
}

/// What reconciling the cache against the server found.
enum Freshness {
    /// The cache reaches the newest message the server holds.
    Current,
    /// The cache was behind and was caught up before answering.
    CaughtUp,
    /// The cache is behind and still is, for the reason given.
    Stale { missing: u32, reason: StaleReason },
}

/// Whether the query takes the default order — `Date:` descending — the only
/// order a scan can stop early on, the walk already being in it.
fn default_date_order(query: Option<&SearchEmailsQuery>) -> bool {
    match query.and_then(|query| query.sort.as_ref()) {
        None => true,
        Some(sort) if sort.is_empty() => true,
        // The default order is filled in before the backend sees the query,
        // so a chain naming exactly it is the default rather than a choice.
        Some(sort) => {
            sort.len() == 1
                && sort[0].0 == SearchEmailsSorterKind::Date
                && sort[0].1 == SearchEmailsSorterOrder::Descending
        }
    }
}

/// The same instant in the client's timezone, so a `searched` window reads
/// the way the user's own clock does rather than in the sender's offset.
fn local_time(date: Option<DateTime<FixedOffset>>) -> Option<DateTime<FixedOffset>> {
    date.map(|date| date.with_timezone(&chrono::Local).fixed_offset())
}

/// The `UIDNEXT` a `STATUS` answered, `None` when it carried none.
fn status_uid_next(items: &[StatusDataItem]) -> Option<u32> {
    items.iter().find_map(|item| match item {
        StatusDataItem::UidNext(next) => Some(next.get()),
        _ => None,
    })
}

/// What a search decided, accumulated where each decision is made and
/// published with the answer: the surface that answered, why each other
/// one was left, whether the cache was consulted, and what a local answer
/// covers.
struct Provenance {
    answered_by: Option<String>,
    left: Vec<SurfaceLeft>,
    cache_consulted: bool,
    server_asked: bool,
    coverage: Option<Coverage>,
    cache: Option<CacheWindows>,
    pending: Option<BodyPending>,
    stale: Option<StaleCache>,
    searched: Option<Searched>,
}

impl Provenance {
    fn new() -> Self {
        Self {
            answered_by: None,
            left: Vec::new(),
            cache_consulted: false,
            server_asked: false,
            coverage: None,
            cache: None,
            pending: None,
            stale: None,
            searched: None,
        }
    }

    /// Records that the cache is behind the server, and why it was not caught
    /// up: an answer that is not current says so rather than passing itself
    /// off as the account's present state.
    fn stale(&mut self, stale: StaleCache) {
        diag::search!(
            "op=cache stale missing={} reason={:?}",
            stale.missing,
            stale.reason,
        );
        match &mut self.stale {
            Some(existing) => {
                existing.missing = existing.missing.saturating_add(stale.missing);
                if stale.reason == StaleReason::Unreachable {
                    existing.reason = StaleReason::Unreachable;
                }
            }
            None => self.stale = Some(stale),
        }
    }

    /// Records a surface left for the next one, the reason said on the
    /// search channel where the decision is made: a fallback is never
    /// silent.
    fn leave(&mut self, surface: &SearchSurfaceConfig, reason: LeaveReason) {
        diag::search!(
            "op=surface surface={} reason={reason}",
            diag::quoted(&surface.name),
        );
        self.left.push(SurfaceLeft {
            name: surface.name.clone(),
            reason,
        });
    }

    /// Names what answered: a surface's declared name, `local` for the
    /// cache, `imap` for the undeclared server an unconfigured account
    /// still asks.
    fn answered(&mut self, by: &str) {
        self.answered_by = Some(by.to_owned());
    }

    /// Folds one mailbox's coverage into the answer's: the window that
    /// holds both.
    fn cover(&mut self, coverage: Coverage) {
        match &mut self.coverage {
            Some(existing) => existing.merge(&coverage),
            None => self.coverage = Some(coverage),
        }
    }

    /// Records what the search spent, folder by folder, so the answer says
    /// where the page came from and how much work it took.
    fn searched(&mut self, searched: Searched) {
        self.searched = Some(searched);
    }

    /// Records the windows the cache holds, with the command that would
    /// widen them.
    fn windows(&mut self, cache: CacheWindows) {
        self.cache = Some(cache);
    }

    fn finish(self) -> SearchProvenance {
        SearchProvenance {
            answered_by: self.answered_by.unwrap_or_else(|| "none".to_owned()),
            left: self.left,
            cache_consulted: self.cache_consulted,
            server_asked: self.server_asked,
            coverage: self.coverage,
            cache: self.cache,
            pending: self.pending,
            stale: self.stale,
            searched: self.searched,
        }
    }
}

/// The stale reason a mechanism amounts to.
///
/// Every mechanism but a timeout reads as "could not be reached": the caller's
/// promise is the same (the folder was not confirmed), and only the wait is
/// worth naming differently, a timeout being the one a retry may fix.
fn stale_reason_of(mechanism: crate::imap::link::Mechanism) -> StaleReason {
    match mechanism {
        crate::imap::link::Mechanism::Timeout => StaleReason::Timeout,
        _ => StaleReason::Unreachable,
    }
}

/// Records a cache the search could not bring current, so the answer says so
/// before its results rather than passing itself off as the present state.
fn record_stale(provenance: &mut Provenance, freshness: Freshness, mailbox: &str) {
    if let Freshness::Stale { missing, reason } = freshness {
        provenance.stale(StaleCache {
            missing,
            reason,
            hint: Some(cache_hint(Some(mailbox))),
        });
    }
}

/// Widens a window to hold another's ends: the oldest `since` and the newest
/// `until`.
fn widen(
    window: &mut CacheWindow,
    since: Option<DateTime<FixedOffset>>,
    until: Option<DateTime<FixedOffset>>,
) {
    window.since = match (window.since, since) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    };
    window.until = match (window.until, until) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (left, right) => left.or(right),
    };
}

/// The command that would widen the cache: the folders the query named, or
/// the whole account when it named none.
fn cache_hint(mailbox: Option<&str>) -> String {
    match mailbox {
        Some(mailbox) => format!("himalaya download -f {mailbox} --since <date>"),
        None => "himalaya download --since <date>".to_owned(),
    }
}

/// Why a surface that errored is left: `timeout` when the wait ran out,
/// `refused` for any other answer that is an error.
fn leave_reason_of(err: &anyhow::Error) -> LeaveReason {
    for cause in err.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::TimedOut {
                return LeaveReason::Timeout;
            }
        }
    }
    LeaveReason::Refused
}

/// Names why a mailbox's search is not answered by its cache.
///
/// The reason is recorded where the decision is made rather than where the
/// server is asked, and it is always one of the search channel's own:
/// `cache-absent` for a mailbox no cache covers, `cache-incomplete` for one
/// the cache holds only part of, and the server answers it instead.
fn cache_declines(mailbox: &str, reason: &str) {
    diag::search!(
        "op=surface surface=server reason={reason} mailbox={}",
        diag::quoted(mailbox),
    );
}

/// Reports what the server answered a mailbox's search with.
///
/// A server that matched nothing is a search that returns nothing, and the
/// channel says so with its own reason: nothing left to match among the
/// candidates.
fn server_answered(mailbox: &str, hits: usize) {
    if hits == 0 {
        diag::search!(
            "op=surface surface=server reason=no-candidates mailbox={} hits=0",
            diag::quoted(mailbox),
        );
    } else {
        diag::search!(
            "op=surface surface=server mailbox={} hits={hits}",
            diag::quoted(mailbox),
        );
    }
}

/// Whether the filter carries a `body` clause anywhere in its tree.
///
/// A body clause is matched against the message bytes, which the cache holds
/// only for the messages some earlier search needed them for. A cache that
/// holds no body cannot answer such a clause, and answering the rest of the
/// tree while silently dropping it would report matches the server would not
/// have. So the presence of one sends the whole search to the server.
fn has_body_clause(filter: Option<&SearchEmailsFilterQuery>) -> bool {
    use SearchEmailsFilterQuery as Q;

    match filter {
        None => false,
        Some(Q::And(left, right)) | Some(Q::Or(left, right)) => {
            has_body_clause(Some(left)) || has_body_clause(Some(right))
        }
        Some(Q::Not(inner)) => has_body_clause(Some(inner)),
        Some(Q::Body(_)) => true,
        Some(_) => false,
    }
}

/// The `SEARCH` keys of a shared filter, `ALL` when there is none.
fn search_keys(filter: Option<&SearchEmailsFilterQuery>) -> Result<Vec1<SearchKey<'static>>> {
    let key = match filter {
        None => SearchKey::All,
        Some(filter) => convert_filter(filter)?,
    };
    Ok(Vec1::from(key))
}

/// The `SORT` criteria of a shared sort, `REVERSE DATE` when there is
/// none.
fn sort_criteria(sort: Option<&[SearchEmailsSorter]>) -> Vec1<SortCriterion> {
    let criteria: Vec<SortCriterion> = match sort {
        Some(chain) if !chain.is_empty() => chain.iter().map(convert_sorter).collect(),
        _ => vec![SortCriterion {
            reverse: true,
            key: SortKey::Date,
        }],
    };

    Vec1::try_from(criteria).expect("non-empty by construction")
}

/// Translates one shared filter node into an IMAP search key.
fn convert_filter(filter: &SearchEmailsFilterQuery) -> Result<SearchKey<'static>> {
    use SearchEmailsFilterQuery as Q;

    Ok(match filter {
        Q::And(left, right) => {
            let keys = vec![convert_filter(left)?, convert_filter(right)?];
            SearchKey::And(Vec1::try_from(keys).expect("non-empty by construction"))
        }
        Q::Or(left, right) => SearchKey::Or(
            Box::new(convert_filter(left)?),
            Box::new(convert_filter(right)?),
        ),
        Q::Not(inner) => SearchKey::Not(Box::new(convert_filter(inner)?)),

        Q::Date(date) => SearchKey::SentOn(imap_date(*date)?),

        // NOTE: the shared clause is strictly after, where SENTSINCE is on
        // or after, so the day is bumped.
        Q::AfterDate(date) => {
            let bumped = date.succ_opt().unwrap_or(*date);
            SearchKey::SentSince(imap_date(bumped)?)
        }

        Q::From(pattern) => SearchKey::From(astring(pattern)?),
        Q::To(pattern) => SearchKey::To(astring(pattern)?),
        Q::Subject(pattern) => SearchKey::Subject(astring(pattern)?),
        Q::Body(pattern) => SearchKey::Body(astring(pattern)?),

        Q::Flag(flag) => match flag.iana() {
            Some(IanaFlag::Seen) => SearchKey::Seen,
            Some(IanaFlag::Answered) => SearchKey::Answered,
            Some(IanaFlag::Flagged) => SearchKey::Flagged,
            Some(IanaFlag::Draft) => SearchKey::Draft,
            Some(IanaFlag::Deleted) => SearchKey::Deleted,
            _ => SearchKey::Keyword(
                Atom::try_from(String::from(flag.raw()))
                    .map_err(|_| anyhow!("Invalid IMAP keyword `{}`", flag.raw()))?,
            ),
        },
    })
}

/// Translates one shared sorter into an IMAP sort criterion.
fn convert_sorter(sorter: &SearchEmailsSorter) -> SortCriterion {
    let SearchEmailsSorter(kind, order) = sorter;

    let key = match kind {
        SearchEmailsSorterKind::Date => SortKey::Date,
        SearchEmailsSorterKind::From => SortKey::From,
        SearchEmailsSorterKind::To => SortKey::To,
        SearchEmailsSorterKind::Subject => SortKey::Subject,
    };

    SortCriterion {
        reverse: matches!(order, SearchEmailsSorterOrder::Descending),
        key,
    }
}

/// Wraps a search pattern in an IMAP astring.
fn astring(pattern: &str) -> Result<AString<'static>> {
    AString::try_from(String::from(pattern))
        .map_err(|_| anyhow!("Invalid IMAP search pattern `{pattern}`"))
}

/// Converts a date into the IMAP wire date a search key takes.
fn imap_date(date: chrono::NaiveDate) -> Result<ImapNaiveDate> {
    ImapNaiveDate::try_from(date).map_err(|_| anyhow!("Invalid IMAP date `{date}`"))
}

/// Slices one page out of the sorted UIDs, keeping their order.
fn paginate_uids(uids: &[NonZeroU32], page: Option<u32>, page_size: Option<u32>) -> Vec<u32> {
    let total = uids.len();
    let size = page_size.map(|n| n as usize);
    let start = ((page.unwrap_or(1).max(1) - 1) as usize).saturating_mul(size.unwrap_or(0));

    if start >= total {
        return Vec::new();
    }

    let end = match size {
        Some(n) => start.saturating_add(n).min(total),
        None => total,
    };

    uids[start..end].iter().map(|u| u.get()).collect()
}

/// Slices one page out of an ordered list of hits, page 1 being its first
/// and [`DEFAULT_PAGE_SIZE`] holding when the caller names no size.
/// Whether a message falls inside a span a layer has already answered as empty.
///
/// A message carrying no `Date:` is never inside it: a date the message does not
/// claim is no reason to pass it over.
fn inside_span(
    date: Option<chrono::DateTime<chrono::FixedOffset>>,
    span: Option<(chrono::NaiveDate, chrono::NaiveDate)>,
) -> bool {
    let (Some(date), Some((from, to))) = (date, span) else {
        return false;
    };

    let day = date.date_naive();
    day >= from && day <= to
}

fn page_envelopes(
    envelopes: Vec<Envelope>,
    page: Option<u32>,
    page_size: Option<u32>,
) -> Vec<Envelope> {
    let page = page.unwrap_or(1).max(1);
    let page_size = page_size.unwrap_or(DEFAULT_PAGE_SIZE) as usize;
    let skip = (page - 1) as usize * page_size;

    envelopes.into_iter().skip(skip).take(page_size).collect()
}

/// Orders hits in the order the query asked for, or, where it asked for
/// none, by what it named and then by `Date:` descending.
///
/// `by_thread` draws the conversations instead: one conversation's hits sit
/// together — which is the whole point of asking — the conversations
/// ordered by the newest hit each of them holds.
fn order_hits(
    hits: Vec<(Rank, Envelope)>,
    sort: Option<&[SearchEmailsSorter]>,
    by_thread: bool,
) -> Vec<Envelope> {
    if by_thread {
        return order_threads(hits, sort);
    }

    let mut hits = hits;

    match sort.filter(|sort| !sort.is_empty()) {
        // NOTE: an order the caller asked for is the caller's. The terms
        // decorate a listing, they do not overrule a question.
        Some(sort) => {
            let mut envelopes: Vec<Envelope> =
                hits.into_iter().map(|(_, envelope)| envelope).collect();
            sort_envelopes(&mut envelopes, Some(sort));
            envelopes
        }
        None => {
            // The default order first — `Date:` descending — so that the rank
            // decorates it rather than replaces it: the sort below is stable,
            // and what ranks equally keeps the date order.
            hits.sort_by_key(|(_, envelope)| Reverse(envelope.date));
            hits.sort_by_key(|(rank, _)| *rank);
            hits.into_iter().map(|(_, envelope)| envelope).collect()
        }
    }
}

/// Draws the conversations of a page: the hits of one conversation
/// together, the conversations by the newest hit each of them holds, and
/// the hits inside one in the order the query asked for — or by `Date:`
/// descending.
///
/// A hit the cache places in no conversation — a mailbox the thread pass
/// never read — keeps to itself, after the conversations. The terms do not
/// rank here: a caller asking for conversations asked for an order, and a
/// rank decorates a listing rather than overruling a question.
fn order_threads(
    mut hits: Vec<(Rank, Envelope)>,
    sort: Option<&[SearchEmailsSorter]>,
) -> Vec<Envelope> {
    // What each conversation holds most recently, which is what orders the
    // conversations themselves.
    let mut newest: HashMap<String, Option<DateTime<FixedOffset>>> = HashMap::new();
    for (_, envelope) in &hits {
        let Some(thread) = &envelope.thread else {
            continue;
        };

        let held = newest.entry(thread.id.clone()).or_insert(envelope.date);
        *held = (*held).max(envelope.date);
    }

    let within = |left: &Envelope, right: &Envelope| match sort.filter(|sort| !sort.is_empty()) {
        Some(sort) => compare_with(left, right, sort),
        None => right.date.cmp(&left.date),
    };

    hits.sort_by(|(_, left), (_, right)| {
        conversation(left, right, &newest).then_with(|| within(left, right))
    });

    hits.into_iter().map(|(_, envelope)| envelope).collect()
}

/// Orders two hits by the conversation each belongs to: the newest
/// conversation first, and a hit the cache places in none after them all.
fn conversation(
    left: &Envelope,
    right: &Envelope,
    newest: &HashMap<String, Option<DateTime<FixedOffset>>>,
) -> Ordering {
    let left_thread = left.thread.as_ref();
    let right_thread = right.thread.as_ref();

    let held = |thread: Option<&Thread>| {
        thread
            .and_then(|thread| newest.get(&thread.id))
            .copied()
            .flatten()
    };

    fn named(thread: Option<&Thread>) -> Option<&str> {
        thread.map(|thread| thread.id.as_str())
    }

    left_thread
        .is_none()
        .cmp(&right_thread.is_none())
        .then_with(|| held(right_thread).cmp(&held(left_thread)))
        .then_with(|| named(left_thread).cmp(&named(right_thread)))
}

/// Gives each envelope the conversation the cache places it in, a message
/// the tree does not place keeping none.
fn place_threads(envelopes: &mut [Envelope], threads: &HashMap<u32, Thread>) {
    for envelope in envelopes {
        if let Ok(uid) = envelope.id.parse::<u32>() {
            envelope.thread = threads.get(&uid).cloned();
        }
    }
}

/// Reorders a `FETCH` response into the requested UID order, dropping the
/// UIDs the server skipped.
/// The envelopes of a fetch response, ordered by UID.
///
/// `reorder_envelopes` takes the order up front, which a listing has — the
/// sorted UID list it asked for — and a cache fill does not. So this reads
/// the UIDs off the response itself.
fn envelopes_of(data: BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>) -> Vec<Envelope> {
    let mut pairs: Vec<(u32, Envelope)> = data
        .into_iter()
        .map(|(seq, items)| {
            let items = items.into_inner();
            let uid = items
                .iter()
                .find_map(|item| match item {
                    MessageDataItem::Uid(uid) => Some(uid.get()),
                    _ => None,
                })
                .unwrap_or_else(|| seq.get());
            (uid, envelope_from(seq.get(), items))
        })
        .collect();

    pairs.sort_by_key(|(uid, _)| *uid);
    pairs.into_iter().map(|(_, envelope)| envelope).collect()
}

/// The `References` chain of each message of a `FETCH` response, read into
/// normalised ids and keyed by UID, a message carrying none being absent.
fn message_refs_of(
    data: &BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>,
) -> HashMap<u32, Vec<String>> {
    let mut refs: HashMap<u32, Vec<String>> = HashMap::new();

    for (seq, items) in data {
        let uid = items
            .as_ref()
            .iter()
            .find_map(|item| match item {
                MessageDataItem::Uid(uid) => Some(uid.get()),
                _ => None,
            })
            .unwrap_or_else(|| seq.get());

        let ids: Vec<String> = items
            .as_ref()
            .iter()
            .filter_map(|item| match item {
                // NOTE: the cache pass asks for this one header section and
                // no other, so the name the fields carry is not read back.
                MessageDataItem::BodyExt {
                    section: Some(Section::HeaderFields(None, _)),
                    data,
                    ..
                } => data.0.as_ref(),
                _ => None,
            })
            .flat_map(|bytes| references_ids(bytes.as_ref()))
            .collect();

        if !ids.is_empty() {
            refs.insert(uid, ids);
        }
    }

    refs
}

/// The ids a fetched `References` header carries, its field name dropped and
/// its folding left to the brackets: a chain wrapped over several lines is
/// one list, its ids delimiting each other.
fn references_ids(bytes: &[u8]) -> Vec<String> {
    let raw = bytes_to_string(bytes);
    let value = match raw.split_once(':') {
        Some((name, value)) if name.trim().eq_ignore_ascii_case("references") => value,
        _ => raw.as_str(),
    };

    parse_message_ids(value)
}

fn reorder_envelopes(
    data: BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>,
    order: &[u32],
) -> Vec<Envelope> {
    let by_uid: BTreeMap<u32, Envelope> = data
        .into_iter()
        .map(|(seq, items)| {
            let items = items.into_inner();
            let uid = items.iter().find_map(|item| match item {
                MessageDataItem::Uid(u) => Some(u.get()),
                _ => None,
            });
            let envelope = envelope_from(seq.get(), items);
            (uid.unwrap_or(seq.get()), envelope)
        })
        .collect();

    order
        .iter()
        .filter_map(|u| by_uid.get(u).cloned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timed_out_surface_is_left_for_its_timeout() {
        let err = anyhow!(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out"
        ));
        assert_eq!(leave_reason_of(&err), LeaveReason::Timeout);

        let wrapped = err.context("the search could not be asked");
        assert_eq!(leave_reason_of(&wrapped), LeaveReason::Timeout);
    }

    #[test]
    fn any_other_error_is_a_refusal() {
        let err = anyhow!(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset"
        ));
        assert_eq!(leave_reason_of(&err), LeaveReason::Refused);

        let err = anyhow!("the server said NO");
        assert_eq!(leave_reason_of(&err), LeaveReason::Refused);
    }

    #[test]
    fn parses_a_well_formed_date() {
        let date = parse_rfc2822_date("Fri, 17 Jul 2026 10:00:00 +0000").unwrap();
        assert_eq!(date.to_rfc3339(), "2026-07-17T10:00:00+00:00");
    }

    #[test]
    fn parses_despite_a_wrong_weekday() {
        let date = parse_rfc2822_date("Thu, 17 Jul 2026 10:00:00 +0000").unwrap();
        assert_eq!(date.to_rfc3339(), "2026-07-17T10:00:00+00:00");
    }

    #[test]
    fn parses_without_a_weekday() {
        let date = parse_rfc2822_date("17 Jul 2026 10:00:00 +0000").unwrap();
        assert_eq!(date.to_rfc3339(), "2026-07-17T10:00:00+00:00");
    }

    #[test]
    fn rejects_empty_and_garbage() {
        assert!(parse_rfc2822_date("   ").is_none());
        assert!(parse_rfc2822_date("not a date").is_none());
    }

    /// A raw message the reader takes.
    fn parsed(raw: &str) -> Message<'_> {
        part::parse(raw.as_bytes()).expect("a message the reader takes")
    }

    /// One cached message, its body left out and nothing having referenced
    /// it.
    fn cached(uid: u32, email: &str, name: &str, subject: &str) -> CachedMessage {
        CachedMessage {
            uid,
            message_id: None,
            fingerprint: String::new(),
            envelope: Envelope {
                id: uid.to_string(),
                message_id: None,
                in_reply_to: Vec::new(),
                flags: BTreeSet::new(),
                subject: subject.into(),
                from: vec![Address {
                    name: Some(name.into()),
                    email: email.into(),
                }],
                to: Vec::new(),
                date: None,
                size: 0,
                has_attachment: None,
                thread: None,
            },
            raw: None,
            referenced_at: None,
        }
    }

    fn set(terms: &[&str]) -> HashSet<String> {
        terms.iter().map(|term| term.to_string()).collect()
    }

    fn counts(pairs: &[(&str, u32)]) -> HashMap<String, u32> {
        pairs
            .iter()
            .map(|(term, df)| (term.to_string(), *df))
            .collect()
    }

    #[test]
    fn a_page_asked_for_by_conversation_draws_one_conversation_at_a_time() {
        let dated = |id: &str, day: u32, thread: Option<&str>| -> Envelope {
            let mut envelope = cached(0, "alice@example.org", "Alice", "x").envelope;
            envelope.id = id.into();
            envelope.date =
                DateTime::parse_from_rfc3339(&format!("2026-03-{day:02}T10:00:00Z")).ok();
            envelope.thread = thread.map(|id| Thread {
                id: id.into(),
                parent: None,
                depth: 0,
            });
            envelope
        };

        // Two conversations, one of them answered twice, and a hit the cache
        // places in none.
        let hits: Vec<(Rank, Envelope)> = [
            dated("1", 10, Some("a@x")),
            dated("2", 11, Some("b@x")),
            dated("3", 12, Some("a@x")),
            dated("4", 13, None),
            dated("5", 14, Some("b@x")),
        ]
        .into_iter()
        .map(|envelope| (Rank::default(), envelope))
        .collect();

        let ids: Vec<String> = order_hits(hits, None, true)
            .into_iter()
            .map(|envelope| envelope.id)
            .collect();

        // The conversation holding the newest hit first, its hits newest
        // first, and what the cache places in none after them all.
        assert_eq!(ids, ["5", "2", "3", "1", "4"]);
    }

    #[test]
    fn a_term_is_a_name_and_not_a_word() {
        let body = set(&[
            "inc885304",
            "end_date",
            "hwadm",
            "the",
            "payment",
            "common",
            "2026-03-11",
        ]);
        let addresses = set(&["radovan"]);
        let files = vec!["Checking-1107.xlsx".to_string()];
        let counts = counts(&[
            ("inc885304", 1),
            ("end_date", 2),
            ("hwadm", 3),
            ("the", 20_000),
            ("payment", 1),
            ("common", 40),
            ("2026-03-11", 1),
        ]);

        let displayed = body_terms(&body, &counts, TERM_CEILING);
        let terms = indexed_terms(&displayed, &addresses, &files);

        // An identifier, a rare word, a person the message names, a file it
        // carries.
        for term in ["inc885304", "end_date", "hwadm", "radovan"] {
            assert!(terms.contains(&term.to_string()), "{term}: {terms:?}");
        }
        assert!(
            terms.contains(&"Checking-1107.xlsx".to_string()),
            "{terms:?}"
        );

        // A word of every message, a word one message says, a word of forty,
        // and a date, which is a filter rather than a name.
        for term in ["the", "payment", "common", "2026-03-11"] {
            assert!(!terms.contains(&term.to_string()), "{term}: {terms:?}");
        }

        // What the address headers name and what the files are named is
        // indexed but not displayed: a message says neither of them.
        assert!(displayed.contains(&"hwadm".to_string()), "{displayed:?}");
        for term in ["radovan", "Checking-1107.xlsx"] {
            assert!(
                !displayed.contains(&term.to_string()),
                "{term}: {displayed:?}"
            );
        }

        // The ceiling is the account's to lower: at one, a word three
        // messages say is not rare enough to keep, where an identifier one
        // of them says still is.
        let displayed = body_terms(&body, &counts, 1);
        let terms = indexed_terms(&displayed, &addresses, &files);

        assert!(!terms.contains(&"hwadm".to_string()), "{terms:?}");
        assert!(!terms.contains(&"end_date".to_string()), "{terms:?}");
        assert!(terms.contains(&"inc885304".to_string()), "{terms:?}");
        // Whoever the message names is a term at any ceiling.
        assert!(terms.contains(&"radovan".to_string()), "{terms:?}");
    }

    #[test]
    #[ignore = "the bulk verdict is suspended; these assert the old one"]
    fn a_message_holding_what_the_query_names_ranks_first() {
        let dir = tempfile::tempdir().unwrap();
        let cache = ImapCache::open(dir.path(), "test").unwrap();

        // UID 1 says the name the query asks for, UID 2 merely carries its
        // letters — the substring matcher matches both — and UID 3 is a
        // machine's, which holds the name too.
        cache
            .write_terms(CACHE_ACCOUNT, "INBOX", 1, 1, &["inc885304".into()])
            .unwrap();
        cache
            .write_terms(CACHE_ACCOUNT, "INBOX", 1, 3, &["inc885304".into()])
            .unwrap();
        cache
            .write_bulk_sender(CACHE_ACCOUNT, "Robot <robot@example.org>", 100, 1)
            .unwrap();

        let hits = term_hits(&["inc885304".to_string()], &cache, "INBOX");
        assert_eq!(hits.get(&1), Some(&1));
        assert_eq!(hits.get(&3), Some(&1));
        assert_eq!(hits.get(&2), None, "a message saying no term ranks by none");

        // A term another mailbox holds ranks nothing here.
        cache
            .write_terms(CACHE_ACCOUNT, "Sent", 1, 9, &["inc885304".into()])
            .unwrap();
        assert_eq!(
            term_hits(&["inc885304".to_string()], &cache, "INBOX").len(),
            2
        );

        let envelopes = [
            cached(2, "alice@example.org", "Alice", "x").envelope,
            cached(3, "robot@example.org", "Robot", "y").envelope,
            cached(1, "alice@example.org", "Alice", "z").envelope,
        ];
        let bulk = bulk_senders(&envelopes, &cache);
        assert_eq!(bulk.get("Robot <robot@example.org>"), Some(&true));
        assert_eq!(bulk.get("Alice <alice@example.org>"), Some(&false));

        let ranked: Vec<(Rank, Envelope)> = envelopes
            .iter()
            .cloned()
            .map(|envelope| (rank_of(&envelope, &hits, &bulk), envelope))
            .collect();

        let ordered = order_hits(ranked, None, false);
        let ids: Vec<&str> = ordered.iter().map(|env| env.id.as_str()).collect();

        // The message that says the name first, then the machine that says
        // it — a machine ranks below a person holding as much, not below
        // one holding nothing — and the message merely carrying the letters
        // last.
        assert_eq!(ids, ["1", "3", "2"]);

        // An order the caller asked for is the caller's: the ranks decorate
        // a listing, they do not overrule a question.
        let dated = order_hits(
            envelopes
                .iter()
                .cloned()
                .map(|envelope| (rank_of(&envelope, &hits, &bulk), envelope))
                .collect(),
            Some(&[SearchEmailsSorter(
                SearchEmailsSorterKind::Subject,
                SearchEmailsSorterOrder::Ascending,
            )]),
            false,
        );
        let subjects: Vec<&str> = dated.iter().map(|env| env.subject.as_str()).collect();
        assert_eq!(subjects, ["x", "y", "z"]);
    }

    #[test]
    fn a_references_header_is_read_the_way_the_fetch_returns_it() {
        // NOTE: the section holds the whole line: the field name, the folding
        // and the blank line that closes the header.
        assert_eq!(
            references_ids(b"References: <a@x.org> <b@x.org>\r\n\r\n"),
            ["a@x.org", "b@x.org"]
        );
        assert_eq!(
            references_ids(b"References: <a@x.org>\r\n\t<b@x.org>\r\n\r\n"),
            ["a@x.org", "b@x.org"],
            "a folded chain is one list, the brackets delimiting its ids",
        );
        assert_eq!(
            references_ids(b"References: a@x.org b@x.org\r\n\r\n"),
            ["a@x.org", "b@x.org"],
            "a bracketless value still yields its ids, its field name dropped",
        );

        assert!(references_ids(b"References: \r\n\r\n").is_empty());

        // A response that carries no field name is read all the same.
        assert_eq!(references_ids(b"<a@x.org>\r\n"), ["a@x.org"]);
    }

    #[test]
    fn a_page_is_taken_from_the_order_the_hits_came_in() {
        let envelopes: Vec<Envelope> = (1..=5)
            .map(|uid| cached(uid, "alice@example.org", "Alice", "x").envelope)
            .collect();

        let ids = |page, size| -> Vec<String> {
            page_envelopes(envelopes.clone(), page, size)
                .iter()
                .map(|env| env.id.clone())
                .collect()
        };

        assert_eq!(ids(Some(1), Some(2)), ["1", "2"]);
        assert_eq!(ids(Some(2), Some(2)), ["3", "4"]);
        assert_eq!(ids(Some(3), Some(2)), ["5"]);
        assert!(ids(Some(4), Some(2)).is_empty());
        assert_eq!(ids(None, None).len(), 5, "no page size holds nothing back");
    }

    #[test]
    fn a_query_names_the_words_of_its_text_clauses() {
        let query = |text: &str| text.parse::<SearchEmailsQuery>().unwrap().filter;

        // A date and a flag name no words.
        assert!(query_terms(query("date 2026-03-11").as_ref()).is_empty());
        assert!(query_terms(None).is_empty());

        // A text clause is cut the way a body is.
        assert_eq!(
            query_terms(query("subject INC885304").as_ref()),
            ["inc885304"]
        );
        assert_eq!(
            query_terms(query("from radovan and body hwadm").as_ref()),
            ["hwadm", "radovan"]
        );
    }

    #[test]
    fn a_file_is_named_both_ways_it_is_spelled() {
        let files = vec!["Checking-1107.xlsx".to_string()];
        let terms = indexed_terms(&[], &HashSet::new(), &files);

        // The name whole and as spelled, so that a query written the way the
        // file is spelled finds it, and lowercased, because that is what a
        // query is cut into.
        assert!(
            terms.contains(&"Checking-1107.xlsx".to_string()),
            "{terms:?}"
        );
        assert!(
            terms.contains(&"checking-1107.xlsx".to_string()),
            "{terms:?}"
        );
        // Never split at its separators.
        assert!(!terms.contains(&"checking".to_string()), "{terms:?}");
    }

    #[test]
    fn a_file_is_named_and_the_image_a_body_shows_is_not() {
        let message = parsed(
            "Content-Type: multipart/mixed; boundary=\"m\"\r\n\
             \r\n\
             --m\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             see attached\r\n\
             --m\r\n\
             Content-Type: application/pdf; name=\"261300057688_220375_MXUSD_071026062323.pdf\"\r\n\
             Content-Disposition: attachment\r\n\
             \r\n\
             PDF\r\n\
             --m\r\n\
             Content-Type: image/png; name=\"image011.png\"\r\n\
             Content-ID: <image011@example.org>\r\n\
             Content-Disposition: inline\r\n\
             \r\n\
             PNG\r\n\
             --m--\r\n",
        );

        // A part carrying a Content-ID is an image the body cites, not a
        // file anyone sent, and a name is taken whole rather than split.
        assert_eq!(
            attachment_names(&message),
            ["261300057688_220375_MXUSD_071026062323.pdf"]
        );
    }

    #[test]
    fn the_words_of_an_attached_file_are_not_the_words_of_the_message() {
        let message = parsed(
            "Content-Type: multipart/mixed; boundary=\"m\"\r\n\
             \r\n\
             --m\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             the server hwadm is down\r\n\
             --m\r\n\
             Content-Type: text/plain; name=\"report.txt\"\r\n\
             Content-Disposition: attachment\r\n\
             \r\n\
             logsentences\r\n\
             --m--\r\n",
        );

        let tokens = body_tokens(&message);

        assert!(tokens.contains("hwadm"), "{tokens:?}");
        assert!(!tokens.contains("logsentences"), "{tokens:?}");
    }

    #[test]
    fn the_people_a_message_copies_are_terms_too() {
        let mut envelope = cached(1, "robot@example.org", "Robot", "x").envelope;
        envelope.to = vec![Address {
            name: Some("Alice".into()),
            email: "alice@example.org".into(),
        }];

        let message = parsed(
            "To: Alice <alice@example.org>\r\n\
             Cc: Radovan Vykopal <radovan.vykopal@example.org>\r\n\
             \r\n\
             hello\r\n",
        );

        let tokens = message_address_tokens(&envelope, &message);

        // The sender and the recipient come off the envelope, the copy off
        // the message's own headers — and a person's name is found this way
        // without knowing the language of it.
        for name in ["robot", "alice", "radovan", "vykopal", "radovan.vykopal"] {
            assert!(tokens.contains(name), "{name}: {tokens:?}");
        }
    }

    #[test]
    fn a_subject_is_read_without_its_numbers() {
        // The run number a machine changes between two copies of one
        // message is what the normalization takes out. Five digits is the
        // shortest run it treats as a machine's: a four-digit year is what a
        // person's payslips differ by, and folding those together was worse
        // than leaving a run unfolded.
        assert_eq!(
            normalized_subject("Lock alert - batch qvaryfaldb12345"),
            normalized_subject("Lock alert - batch qvaryfaldb12346")
        );
        assert_eq!(normalized_subject("Lock alert"), "lock alert");

        // A serial number goes the same way.
        assert_eq!(
            normalized_subject("REQ1258982"),
            normalized_subject("REQ1259878")
        );

        // A date does not, and that is the price of the rule above: every part
        // of `2026-10-10` is shorter than a run, so two days of the same report
        // stay two subjects.
        assert_ne!(
            normalized_subject("Report for 2026-10-10"),
            normalized_subject("Report for 2026-10-11")
        );

        // A run long enough to be hexadecimal is a digest, not eight
        // numbers.
        assert_eq!(normalized_subject("digest 0f1e2d3c4b5a"), "digest #");
    }

    #[test]
    #[ignore = "the bulk verdict is suspended; these assert the old one"]
    fn a_senders_counts_are_the_accounts_and_not_a_mailboxs() {
        let dir = tempfile::tempdir().unwrap();
        let cache = ImapCache::open(dir.path(), "test").unwrap();

        // Six copies of one subject in INBOX and four in Sent: a folder at a
        // time reads ten messages about ten things, and the machine only
        // shows when both are counted together.
        let inbox: Vec<CachedMessage> = (0..6)
            .map(|n| {
                cached(
                    n,
                    "robot@example.org",
                    "Robot",
                    &format!("Lock alert - batch qvaryfaldb{n:05}"),
                )
            })
            .chain((0..3).map(|n| {
                let subjects = [
                    "Question about the invoice",
                    "Meeting tomorrow",
                    "Lunch on friday",
                ];
                cached(100 + n, "alice@example.org", "Alice", subjects[n as usize])
            }))
            .collect();
        let sent: Vec<CachedMessage> = (10..14)
            .map(|n| {
                cached(
                    n,
                    "robot@example.org",
                    "Robot",
                    &format!("Lock alert - batch qvaryfaldb{n:05}"),
                )
            })
            .collect();

        cache
            .upsert_envelopes(CACHE_ACCOUNT, "Inbox", 1, &inbox)
            .unwrap();
        cache
            .upsert_envelopes(CACHE_ACCOUNT, "Sent", 1, &sent)
            .unwrap();

        let senders = account_sender_stats(&cache);
        let bulk: HashMap<String, bool> = senders
            .iter()
            .map(|(sender, (messages, subjects))| (sender.clone(), is_bulk(*messages, *subjects)))
            .collect();

        // Ten copies of one subject against three messages about three
        // things: the machine divides, the person does not.
        assert_eq!(senders["Robot <robot@example.org>"], (10, 1));
        assert_eq!(senders["Alice <alice@example.org>"], (3, 3));
        assert!(bulk_sender("Robot <robot@example.org>", &bulk));
        assert!(!bulk_sender("Alice <alice@example.org>", &bulk));

        // A sender the cache never saw wrote nothing.
        assert!(!bulk_sender("Nobody <nobody@example.org>", &bulk));

        // And another account's mail is another account's.
        let other = sender_stats(
            (0..10)
                .map(|n| {
                    cached(
                        n,
                        "robot@other.org",
                        "Robot",
                        &format!("Lock alert - batch qvaryfaldb{n:05}"),
                    )
                    .envelope
                })
                .collect::<Vec<Envelope>>()
                .iter(),
        );

        assert_eq!(other["Robot <robot@other.org>"], (10, 1));
        assert_eq!(other.len(), 1);
    }
}
