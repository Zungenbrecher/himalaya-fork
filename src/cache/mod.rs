//! # imap cache
//!
//! What Himalaya keeps between runs about an IMAP mailbox, so a search can
//! be answered without asking a server whose `SEARCH` does not implement
//! text keys.
//!
//! ## The index
//!
//! *The index* is every structure here that a search reads instead of, or
//! ahead of, the mail itself: the terms a body says (`terms`), how many
//! messages of a folder say each (`term_counts`), which names a result shows
//! (`display_terms`), which senders are machines (`bulk_senders`), and the
//! conversations the headers form (`threads`). None of it is a second source
//! of truth and none of it is kept by hand: all of it is derived from what
//! the cache holds, and the same run that fetches a body builds the parts of
//! it that body feeds. There is no flag for any of it — a search that had to
//! be asked whether to index would be a search that answers with half of
//! what it knows.
//!
//! A provider that answers every text clause with an empty set (163.com, and
//! Strato before it) leaves the client no way to search at all: the answer
//! arrives as `OK` with nothing in it, so the failure is silent. The fix is
//! the one the local backends already have — hold the envelopes and the raw
//! bytes, and evaluate `matches_filter` over them — and the only reason IMAP
//! cannot is that it holds nothing.
//!
//! ## What is kept
//!
//! A `mailboxes` row per mailbox: its `UIDVALIDITY`, its `UIDNEXT`, the
//! highest UID pulled, and whether the pull covered the mailbox. One
//! `messages` row per message, keyed by `(account, mailbox, uidvalidity,
//! uid)` and carrying the envelope as JSON plus the raw message once a body
//! clause has needed it.
//!
//! Such a row also carries the time it was last *referenced*: the moment a
//! body was downloaded into it, a search matched it, or a pass read its
//! body. That is what the retention span is applied to, a body a search goes
//! on answering with being worth keeping however old the mail it came from.
//! A file an earlier build wrote gains the column rather than being
//! discarded for it, and its rows are filled as it does: nothing has
//! referenced them until the column exists to be written to, and reading the
//! age of the mail into that absence would strip a whole upgraded cache of
//! its bodies on the first prune.
//!
//! The `References` chain the message carries sits beside it: a
//! `message_refs` row per reference, in the order the header lists the ids,
//! which is the one header an IMAP `ENVELOPE` cannot carry — its ten fields
//! being fixed by RFC 3501 section 7.4.2.
//!
//! A `threads` row per message holds the conversation it belongs to, the
//! message it answers and how deep it sits. The tree is the account's, not a
//! mailbox's — a reply filed away from its parent is drawn beside it only
//! from here — so the pass that derives it reads every mailbox the cache
//! holds. It is derived state and nothing but its own pass ever rewrites it:
//! a message whose body the retention span drops keeps its place.
//!
//! The terms a message carries sit beside it, a `terms` row per
//! `(message, term)`, read backwards through an index on `(account, term)`,
//! because that is the direction a name is looked for in: "which messages
//! say `hwadm`" rather than only "which messages say something like it".
//! `display_terms` holds the narrower set a *result* shows — the names the
//! message's own text says, not the ones its address headers carry — which
//! is the one thing about a term a reader cannot work out from the term
//! itself: `radovan.vykopal` is a name whether a body wrote it or a `From:`
//! did. `term_counts` holds how many messages of a mailbox carry each
//! token, which is the rarity that tells a name from a word, and
//! `bulk_senders` holds how many messages each sender wrote about how many
//! subjects, which is the ratio that tells a machine from a person.
//!
//! ## A count belongs to a mailbox
//!
//! The rarity a term is read by is the rarity it has in the mailbox it was
//! read from, so `term_counts` is keyed by mailbox as much as by account.
//! An account-wide count would have to answer "how many messages of the
//! whole account" from a pass that read one mailbox, and the answer would
//! be whatever the mailbox indexed last said.
//!
//! ## What is not
//!
//! **No index.** No full-text table, no per-field index over subject, from,
//! to or folder. An envelope is a couple hundred bytes, so a mailbox of a
//! few hundred thousand is tens of megabytes — a linear scan over that is
//! milliseconds, and an index would add a schema, an invalidation path and a
//! failure mode to buy nothing. This is also what the local backends do:
//! `matches_filter` is a linear scan, and `imap-mcp-server` has no index at
//! all.
//!
//! ## Identity
//!
//! A UID means nothing outside the `UIDVALIDITY` it was issued under, and a
//! `Message-ID` is absent from bulk mail and duplicated across other mail.
//! So a row is keyed by the UID, carries its `Message-ID`, and carries a
//! fingerprint of `(date, from, subject, size)` for the messages that have
//! neither a stable id nor one at all.
//!
//! ## Failure
//!
//! The cache is an optimisation. A missing, unreadable, schema-mismatched or
//! unwritable one is rebuilt or ignored rather than surfaced, the rule
//! `src/mbox/cache.rs` states for its own.

pub mod cli;
mod claims;
pub mod sam;

pub use claims::{
    Claim, STRUCTURE_BODIES, STRUCTURE_ENVELOPES, STRUCTURE_INDEX, STRUCTURE_SAM,
};

use std::{
    collections::{HashMap, HashSet, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    path::Path,
};

use chrono::{DateTime, Duration, FixedOffset, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json;

use crate::{
    diag,
    email::{
        envelope::Envelope,
        search::provenance::Coverage,
        thread::{Message, Thread},
    },
};

/// The message octets a cached row hands back: the body it holds, if any.
///
/// What a read weighs, the envelope beside it being a few hundred bytes
/// against a body's thousands.
fn message_bytes(message: &CachedMessage) -> usize {
    message.raw.as_ref().map(Vec::len).unwrap_or(0)
}

/// The schema version. Bumped when a change makes an existing file
/// unreadable, which is what makes the file be discarded rather than migrated.
const SCHEMA_VERSION: i64 = 1;

/// How many messages a sender's subjects divide its messages by to make it
/// a machine rather than a person.
const BULK_RATIO: u32 = 10;

/// The `(UIDVALIDITY, UIDNEXT, highest UID pulled)` a mailbox is at, plus
/// whether the pull covered every message the server reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxState {
    pub uidvalidity: u32,
    pub uidnext: u32,
    /// The highest UID pulled, the cursor an incremental fetch resumes from.
    pub max_pulled_uid: u32,
    /// Whether `max_pulled_uid` covers the whole mailbox. A partial pull
    /// answers from itself **and** the server, and claims no total.
    pub complete: bool,
}

/// The name a mailbox is filed under, normalised once at the cache boundary.
///
/// RFC 3501 §5.1 makes INBOX case-insensitive, so a server returning `Inbox`
/// and a caller naming `inbox` address the same mailbox. Filing each spelling
/// under its own row is how one mailbox came to occupy two — and how a read
/// naming another spelling missed every row it should have found.
pub fn normalize_mailbox(name: &str) -> &str {
    if name.eq_ignore_ascii_case("inbox") {
        "INBOX"
    } else {
        name
    }
}

/// One message as the cache holds it.
#[derive(Clone, Debug)]
pub struct CachedMessage {
    pub uid: u32,
    pub message_id: Option<String>,
    pub fingerprint: String,
    pub envelope: Envelope,
    pub raw: Option<Vec<u8>>,
    /// When the message was last referenced, as Unix seconds, `None` for a
    /// row nothing has referenced since the column was added.
    ///
    /// The prune reads the column rather than this field — it decides an
    /// account's rows in one scan — so only a caller asking what the cache
    /// holds of one message reads it.
    #[allow(dead_code)]
    pub referenced_at: Option<i64>,
}

/// What one scan of the idle bodies found: the rows the span has passed, and
/// what decided each of them.
///
/// The two rules are the ones the span has always been applied by — the
/// reference marker a row carries, and the `Date:` a row without one is read
/// by — and reporting which of them decided what is what makes a prune
/// readable: a pass dropping nothing by marker and everything by fallback is
/// a cache nothing has referenced since the column existed.
#[derive(Default)]
struct IdleBodies {
    /// The `(mailbox, uidvalidity, uid)` of every idle row.
    rows: Vec<(String, i64, i64)>,
    /// How many were judged by their reference marker.
    by_marker: u32,
    /// How many by their `Date:`, the fallback for a row without a marker.
    by_date: u32,
    /// The octets the bodies of those rows hold.
    bytes: usize,
}

impl IdleBodies {
    /// Reports the scan and what it dropped into the cost channel.
    ///
    /// The prose is the one the pass has always logged; what the fields add
    /// is the rule each body was judged by and what the scan weighed.
    fn report(&self, account: &str, days: u32, dropped: u32, span: &diag::Span) {
        diag::cost!(
            "op=cache-prune account={} days={days} by_marker={} by_date={} dropped={dropped} \
             bytes={} elapsed_ms={}: dropped {dropped} body(ies) past the retention span",
            diag::quoted(account),
            self.by_marker,
            self.by_date,
            self.bytes,
            span.close(diag::Spent::Write),
        );
    }
}

/// The local cache of one account.
pub struct ImapCache {
    conn: Connection,
}

impl ImapCache {
    /// Opens, creating and migrating as needed, the cache of `account` under
    /// `dir`.
    ///
    /// Returns `None` when the file cannot be opened or its schema does not
    /// match this build — the caller falls back to the server, which is
    /// always correct and only slower.
    pub fn open(dir: &Path, account: &str) -> Option<Self> {
        std::fs::create_dir_all(dir).ok()?;
        let path = dir.join(format!("{}.sqlite3", sanitize(account)));
        let conn = Connection::open(&path).ok()?;

        // NOTE: a login writing this file and a command writing it at the same
        // moment is the shape of a normal day now, and WAL allows one writer:
        // without a timeout the second one gets `SQLITE_BUSY` as an error rather
        // than a wait.
        conn.busy_timeout(std::time::Duration::from_secs(60)).ok()?;

        if let Err(err) = Self::init(&conn) {
            diag::cost!(
                "op=cache-open: cannot initialise imap cache {}: {err}",
                path.display()
            );
            return None;
        }

        // NOTE: the schema is this build's now, so a row filed under another
        // spelling of INBOX can be moved where the reads will look for it.
        Self::normalize_inbox_rows(&conn);

        Some(Self { conn })
    }

    /// Files every row of an INBOX spelling other than `INBOX` under the
    /// canonical one, so one mailbox occupies one row set.
    ///
    /// `OR IGNORE` leaves a row that collides with one already filed under
    /// `INBOX` where it is rather than aborting: the duplicate is what this
    /// normalisation stops growing, not a reason to refuse to open.
    fn normalize_inbox_rows(conn: &Connection) {
        const MOVES: &[(&str, &str)] = &[
            ("mailboxes", "name"),
            ("messages", "mailbox"),
            ("terms", "mailbox"),
            ("display_terms", "mailbox"),
            ("message_refs", "mailbox"),
            ("threads", "mailbox"),
        ];

        for (table, column) in MOVES {
            let _ = conn.execute(
                &format!(
                    "UPDATE OR IGNORE {table} SET {column} = 'INBOX'
                     WHERE {column} <> 'INBOX' AND {column} = 'INBOX' COLLATE NOCASE"
                ),
                [],
            );
        }
    }

    fn init(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;

            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mailboxes (
                account        TEXT    NOT NULL,
                name           TEXT    NOT NULL,
                uidvalidity    INTEGER NOT NULL,
                uidnext        INTEGER NOT NULL,
                max_pulled_uid INTEGER NOT NULL,
                complete       INTEGER NOT NULL DEFAULT 0,
                synced_at      INTEGER NOT NULL,
                PRIMARY KEY (account, name)
            );

            CREATE TABLE IF NOT EXISTS messages (
                account       TEXT    NOT NULL,
                mailbox       TEXT    NOT NULL,
                uidvalidity   INTEGER NOT NULL,
                uid           INTEGER NOT NULL,
                message_id    TEXT,
                fingerprint   TEXT    NOT NULL,
                envelope      TEXT    NOT NULL,
                raw           BLOB,
                referenced_at INTEGER,
                PRIMARY KEY (account, mailbox, uidvalidity, uid)
            );

            CREATE INDEX IF NOT EXISTS idx_messages_message_id
                ON messages(account, mailbox, message_id);

            CREATE TABLE IF NOT EXISTS terms (
                account     TEXT    NOT NULL,
                mailbox     TEXT    NOT NULL,
                uidvalidity INTEGER NOT NULL,
                uid         INTEGER NOT NULL,
                term        TEXT    NOT NULL,
                PRIMARY KEY (account, mailbox, uidvalidity, uid, term)
            );

            CREATE INDEX IF NOT EXISTS idx_terms_term
                ON terms(account, term);

            CREATE TABLE IF NOT EXISTS display_terms (
                account     TEXT    NOT NULL,
                mailbox     TEXT    NOT NULL,
                uidvalidity INTEGER NOT NULL,
                uid         INTEGER NOT NULL,
                term        TEXT    NOT NULL,
                PRIMARY KEY (account, mailbox, uidvalidity, uid, term)
            );

            CREATE TABLE IF NOT EXISTS message_refs (
                account     TEXT    NOT NULL,
                mailbox     TEXT    NOT NULL,
                uidvalidity INTEGER NOT NULL,
                uid         INTEGER NOT NULL,
                reference   TEXT    NOT NULL,
                PRIMARY KEY (account, mailbox, uidvalidity, uid, reference)
            );

            CREATE TABLE IF NOT EXISTS threads (
                account     TEXT    NOT NULL,
                mailbox     TEXT    NOT NULL,
                uidvalidity INTEGER NOT NULL,
                uid         INTEGER NOT NULL,
                thread_id   TEXT    NOT NULL,
                parent_id   TEXT,
                depth       INTEGER NOT NULL,
                PRIMARY KEY (account, mailbox, uidvalidity, uid)
            );

            CREATE TABLE IF NOT EXISTS term_counts (
                account TEXT    NOT NULL,
                mailbox TEXT    NOT NULL,
                term    TEXT    NOT NULL,
                df      INTEGER NOT NULL,
                PRIMARY KEY (account, mailbox, term)
            );

            CREATE TABLE IF NOT EXISTS bulk_senders (
                account  TEXT    NOT NULL,
                sender   TEXT    NOT NULL,
                messages INTEGER NOT NULL,
                subjects INTEGER NOT NULL,
                PRIMARY KEY (account, sender)
            );

            CREATE TABLE IF NOT EXISTS pending_searches (
                search_id  TEXT    NOT NULL,
                account    TEXT    NOT NULL,
                mailbox    TEXT    NOT NULL,
                uidvalidity INTEGER NOT NULL,
                uid        INTEGER NOT NULL,
                bytes      INTEGER NOT NULL,
                date       TEXT,
                PRIMARY KEY (search_id, account, mailbox, uidvalidity, uid)
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS headers_fts USING fts5(
                subject,
                sender,
                recipients,
                account UNINDEXED,
                mailbox UNINDEXED,
                uidvalidity UNINDEXED,
                uid UNINDEXED,
                tokenize = 'trigram'
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS body_fts USING fts5(
                body,
                account UNINDEXED,
                mailbox UNINDEXED,
                uidvalidity UNINDEXED,
                uid UNINDEXED,
                tokenize = 'trigram'
            );

            -- What each stored structure claims to cover, one row per
            -- account, folder and structure. `covered` and `total` are kept
            -- apart so a caller can see the shape of a gap rather than only
            -- that one exists, and `claimed_through_uid` may never run ahead
            -- of the rows it describes.
            CREATE TABLE IF NOT EXISTS claims (
                account             TEXT    NOT NULL,
                folder              TEXT    NOT NULL,
                structure           TEXT    NOT NULL,
                covered             INTEGER NOT NULL DEFAULT 0,
                total               INTEGER NOT NULL DEFAULT 0,
                bytes               INTEGER NOT NULL DEFAULT 0,
                from_uid            INTEGER,
                to_uid              INTEGER,
                date_from           TEXT,
                date_to             TEXT,
                claimed_through_uid INTEGER,
                tokenizer           TEXT,
                unparsable          INTEGER NOT NULL DEFAULT 0,
                consistent          INTEGER NOT NULL DEFAULT 0,
                updated_at          INTEGER NOT NULL,
                verified_at         INTEGER,
                PRIMARY KEY (account, folder, structure)
            );

            -- The month-by-month shape of a claim, which is what answers
            -- which dates are covered when the answer is not a range.
            CREATE TABLE IF NOT EXISTS claim_months (
                account   TEXT    NOT NULL,
                folder    TEXT    NOT NULL,
                structure TEXT    NOT NULL,
                month     TEXT    NOT NULL,
                covered   INTEGER NOT NULL DEFAULT 0,
                total     INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (account, folder, structure, month)
            );

            -- The task in flight: what it is doing, how far it got, and how
            -- to resume it. Written by the run itself, never by a caller.
            CREATE TABLE IF NOT EXISTS jobs (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                account         TEXT    NOT NULL,
                kind            TEXT    NOT NULL,
                phase           TEXT    NOT NULL,
                state           TEXT    NOT NULL,
                params          TEXT    NOT NULL,
                current_folder  TEXT,
                cursor_uid      INTEGER,
                pending_folders TEXT,
                folder_progress TEXT,
                done_count      INTEGER NOT NULL DEFAULT 0,
                total_count     INTEGER NOT NULL DEFAULT 0,
                bytes           INTEGER NOT NULL DEFAULT 0,
                pid             INTEGER NOT NULL,
                started_at      INTEGER NOT NULL,
                updated_at      INTEGER NOT NULL,
                error           TEXT
            );

            CREATE INDEX IF NOT EXISTS jobs_live ON jobs(account, state);
            ",
        )?;

        let current: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| {
                r.get(0)
            })
            .optional()?;

        match current.as_deref() {
            None => {
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema', ?1)",
                    params![SCHEMA_VERSION.to_string()],
                )?;
            }
            Some(version) if version == SCHEMA_VERSION.to_string() => {}
            Some(other) => {
                // A file this build does not understand is discarded, not
                // migrated: the cache is derived state and rebuilding is free.
                diag::cost!(
                    "op=cache-schema: imap cache schema {other} != {SCHEMA_VERSION}, discarding"
                );
                conn.execute_batch(
                    "DROP TABLE IF EXISTS terms;
                     DROP TABLE IF EXISTS display_terms;
                     DROP TABLE IF EXISTS message_refs;
                     DROP TABLE IF EXISTS threads;
                     DROP TABLE IF EXISTS term_counts;
                     DROP TABLE IF EXISTS bulk_senders;
                     DROP TABLE IF EXISTS messages;
                     DROP TABLE IF EXISTS mailboxes;",
                )?;
                conn.execute("DELETE FROM meta", [])?;
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema', ?1)",
                    params![SCHEMA_VERSION.to_string()],
                )?;
            }
        }

        Self::migrate(conn);

        // A metadata search reads the envelopes and nothing else, and the
        // bodies sharing their rows are what makes that read expensive: a body
        // pushes its row's pages apart, so scanning a mailbox by the table
        // costs one seek per message however few columns are asked for. Every
        // column such a search reads is carried here, so the scan stays inside
        // this index — contiguous, and tens of megabytes where the table is
        // gigabytes.
        //
        // Built after the migration and never before: the marker column is one
        // of the columns carried, and a file that predates it cannot index it.
        if let Err(err) = conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_messages_envelope_scan
                 ON messages(account, mailbox, uidvalidity, uid, message_id,
                             fingerprint, envelope, referenced_at);",
        ) {
            log::debug!("cannot index the imap cache's envelopes: {err}");
        }

        Ok(())
    }

    /// Adds the columns an earlier build's file lacks, one `ALTER TABLE` per
    /// column and nothing when they are all there.
    ///
    /// A file this build cannot read is discarded rather than migrated — the
    /// schema match above — but a column added to a table that already
    /// exists is a change such a file survives, and bumping the version for
    /// it would throw away every cached body over a column nothing has
    /// written to yet. What fails here is logged and left: a cache that
    /// cannot be read falls back to the server, the rule this module states.
    ///
    /// A column a file is *gaining* is filled as it is added, and only then,
    /// which is what tells the two readings of an absent marker apart. Every
    /// row of a file that has just gained the column was referenced by
    /// nobody — not because nobody referenced it, but because nothing could
    /// record one — so the migration is read as the reference it stands in
    /// for and gives such a file one whole span to be read in. A row left
    /// `NULL` afterwards is a row of a file that already had the column,
    /// which is the absence the `Date:` fallback is for. `init` runs on the
    /// open path, every time a cache is opened; filling the rows here rather
    /// than in a pass of its own is what keeps the fill to the one open that
    /// adds the column.
    fn migrate(conn: &Connection) {
        let Ok(mut stmt) = conn.prepare("PRAGMA table_info(messages)") else {
            return;
        };

        // An absent table reads as no column at all, which is how a file
        // whose tables the mismatch above just dropped is skipped.
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
            return;
        };
        let columns: HashSet<String> = rows.filter_map(|row| row.ok()).collect();

        if columns.is_empty() {
            return;
        }

        if !columns.contains("referenced_at") {
            if let Err(err) =
                conn.execute("ALTER TABLE messages ADD COLUMN referenced_at INTEGER", [])
            {
                diag::cost!(
                    "op=cache-migrate: cannot add `messages.referenced_at` to the imap cache: {err}"
                );
                return;
            }

            Self::backfill_referenced_at(conn);
        }

        // NOTE: the mark a streaming index needs. It cannot be read off `raw`
        // any more, a body being something the run discards after indexing it,
        // so "has this message been indexed" gets a column of its own. A message
        // already holding an index row is backfilled as indexed, which is what
        // keeps the first run after this migration from refetching every body
        // the cache already answered for.
        if !columns.contains("sam_at") {
            if let Err(err) = conn.execute("ALTER TABLE messages ADD COLUMN sam_at INTEGER", []) {
                diag::cost!(
                    "op=cache-migrate: cannot add `messages.sam_at` to the imap cache: {err}"
                );
                return;
            }

            // NOTE: every row that exists now is marked as already handled, so
            // the automaton fills from the next message on. Leaving them empty
            // would make the first search after this migration pull every body
            // the account holds — three gigabytes — to catch up on mail nobody
            // asked the automaton about.
            let _ = conn.execute("UPDATE messages SET sam_at = 1", []);
        }

        if !columns.contains("indexed_at") {
            if let Err(err) = conn.execute("ALTER TABLE messages ADD COLUMN indexed_at INTEGER", [])
            {
                diag::cost!(
                    "op=cache-migrate: cannot add `messages.indexed_at` to the imap cache: {err}"
                );
                return;
            }

            let _ = conn.execute(
                "UPDATE messages SET indexed_at = strftime('%s','now')
                  WHERE indexed_at IS NULL
                    AND rowid IN (SELECT rowid FROM body_fts)",
                [],
            );
        }

        // NOTE: `unseen` is the local read state, and it answers nothing about
        // the server. A provider may report every message as `\Seen` regardless
        // of what it really holds, so the cache keeps its own mark instead of
        // inheriting that flag. Existing rows start as read: the migration
        // cannot invent a state for mail it has been answering about since
        // before the column existed.
        if !columns.contains("unseen") {
            if let Err(err) = conn.execute(
                "ALTER TABLE messages ADD COLUMN unseen INTEGER NOT NULL DEFAULT 0",
                [],
            ) {
                diag::cost!(
                    "op=cache-migrate: cannot add `messages.unseen` to the imap cache: {err}"
                );
                return;
            }

            let _ = conn.execute("UPDATE messages SET unseen = 0", []);
        }

        // NOTE: an earlier build kept one full-text table over subject and
        // body. Split it into the two indexes this build reads and drop it:
        // the subject moves to `headers_fts`, the body to `body_fts`, and the
        // sender and recipients stay empty until the next indexing pass fills
        // them. Clearing the new tables first keeps a migration interrupted
        // halfway from writing the same row twice.
        let legacy_fts: bool = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master
                  WHERE type = 'table' AND name = 'messages_fts'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| count > 0)
            .unwrap_or(false);

        if legacy_fts {
            let _ = conn.execute("DELETE FROM headers_fts", []);
            let _ = conn.execute("DELETE FROM body_fts", []);
            let _ = conn.execute(
                "INSERT INTO headers_fts(rowid, subject, account, mailbox, uidvalidity, uid)
                 SELECT rowid, subject, account, mailbox, uidvalidity, uid FROM messages_fts",
                [],
            );
            let _ = conn.execute(
                "INSERT INTO body_fts(rowid, body, account, mailbox, uidvalidity, uid)
                 SELECT rowid, body, account, mailbox, uidvalidity, uid FROM messages_fts",
                [],
            );
            let _ = conn.execute("DROP TABLE messages_fts", []);
        }
    }

    /// How many rows one `backfill_referenced_at` statement writes.
    ///
    /// A cache holds a body per message and a body is large, so one
    /// statement over the whole table would hold every page it touched open
    /// until it committed — the WAL growing towards the size of the cache to
    /// write one timestamp into each row. A batch commits on its own, so the
    /// WAL only ever holds the pages of one batch and a fill that is
    /// interrupted has still written what it wrote.
    const BACKFILL_BATCH: usize = 500;

    /// Fills the marker of every row of a file that has just gained the
    /// column with the instant of the migration, in batches, and hands the
    /// pages back to the database.
    ///
    /// Every row, whether it holds a body or only an envelope: the marker
    /// says when the message was last referenced, and a message whose
    /// envelope the pull read was referenced by that pull. Filling the rows
    /// holding a body alone would leave the others to be judged by their
    /// `Date:` the moment a body arrives.
    ///
    /// A statement that fails stops the pass and leaves what it wrote. A
    /// marker is a wider grace than no marker, and a migration that cannot
    /// finish is a cache that falls back to the server: nothing is dropped
    /// to make it finish, a row being what the whole change is about.
    fn backfill_referenced_at(conn: &Connection) {
        let span = diag::Span::new();
        let mut written = 0usize;

        loop {
            // The rows one batch wrote no longer match the filter, so each
            // pass takes the next ones and the loop ends on the empty one.
            let done = conn.execute(
                "UPDATE messages SET referenced_at = unixepoch()
                 WHERE rowid IN (
                     SELECT rowid FROM messages
                     WHERE referenced_at IS NULL
                     LIMIT ?1
                 )",
                params![Self::BACKFILL_BATCH as i64],
            );

            match done {
                Ok(0) => break,
                Ok(rows) => written += rows,
                Err(err) => {
                    diag::cost!(
                        "op=cache-backfill: cannot backfill `messages.referenced_at` in the imap cache: {err}"
                    );
                    break;
                }
            }
        }

        if written == 0 {
            return;
        }

        // The batches are committed, so the WAL holds a copy of every page
        // they touched until a checkpoint writes them back. Handing them
        // back now keeps a cache that was merely opened from carrying a
        // second copy of its own rows beside it until the next writer gets
        // round to it. `PASSIVE` waits for nobody: a database another reader
        // holds is left to it rather than an `open` blocking on it, and a
        // checkpoint that cannot run costs the wait and nothing else.
        if let Err(err) = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE)") {
            diag::cost!(
                "op=cache-backfill: cannot checkpoint the imap cache after backfilling: {err}"
            );
        }

        diag::cost!(
            "op=cache-backfill rows={written} elapsed_ms={}: backfilled the reference marker of {written} cached message(s)",
            span.close(diag::Spent::Write),
        );
    }

    /// The cached state of `mailbox`, `None` when it was never pulled.
    /// The name the cache filed a mailbox under, resolved from the name a
    /// caller gave it.
    ///
    /// A caller may name a mailbox by the role it plays (`inbox`) where the
    /// cache holds what the server calls it (`INBOX`), and RFC 3501 §5.1
    /// makes INBOX case-insensitive. Every cached read resolves its name
    /// here first, so a lookup never misses for a difference of case alone.
    pub fn canonical_mailbox(&self, account: &str, mailbox: &str) -> Option<String> {
        self.conn
            .query_row(
                "SELECT name FROM mailboxes WHERE account = ?1 AND name = ?2 COLLATE NOCASE",
                params![account, mailbox],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn mailbox_state(&self, account: &str, mailbox: &str) -> Option<MailboxState> {
        self.conn
            .query_row(
                // NOTE: the name compares case-insensitively, because the
                // caller may name a mailbox by the role it plays (`inbox`)
                // where the cache filed it under what the server calls it
                // (`INBOX`). RFC 3501 §5.1 makes INBOX case-insensitive, and
                // other names are compared the same way here so a lookup
                // never misses for a difference of case alone.
                "SELECT uidvalidity, uidnext, max_pulled_uid, complete
                 FROM mailboxes WHERE account = ?1 AND name = ?2 COLLATE NOCASE",
                params![account, mailbox],
                |r| {
                    Ok(MailboxState {
                        uidvalidity: r.get::<_, i64>(0)? as u32,
                        uidnext: r.get::<_, i64>(1)? as u32,
                        max_pulled_uid: r.get::<_, i64>(2)? as u32,
                        complete: r.get::<_, i64>(3)? != 0,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Every mailbox the cache holds, in name order, with the state its last
    /// pull left it at.
    ///
    /// What a search scoped to the account reads to know which mailboxes take
    /// part and under which `UIDVALIDITY` their rows were written, none of
    /// them being selected to find out.
    /// Records that a message has been read into the automaton.
    pub fn mark_sam(&self, account: &str, mailbox: &str, uid_validity: u32, uid: u32) -> Option<()> {
        self.conn
            .execute(
                "UPDATE messages SET sam_at = 1
                  WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                    AND uidvalidity = ?3 AND uid = ?4",
                params![account, mailbox, uid_validity as i64, uid as i64],
            )
            .ok()?;

        Some(())
    }

    /// The UIDs of a mailbox whose body has not reached the automaton yet.
    ///
    /// Reads `sam_at`, which the migration fills for every row that predates it:
    /// only mail that arrived since is ever pending here, so a first run does
    /// not pull the account's whole history into a block budget that could not
    /// hold it anyway.
    pub fn uids_without_sam(
        &self,
        account: &str,
        mailbox: &str,
        uid_validity: u32,
    ) -> Vec<u32> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid FROM messages
              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                AND uidvalidity = ?3 AND sam_at IS NULL
              ORDER BY uid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uid_validity as i64], |r| {
            r.get::<_, i64>(0)
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).map(|uid| uid as u32).collect()
    }

    /// The UIDs of a mailbox whose body is held but whose full-text row is not.
    ///
    /// Read off `body_fts` rather than `indexed_at`: rows written before the
    /// marker existed carry no timestamp while the index does hold them, so the
    /// marker alone would offer a message the index already answers.
    pub fn uids_without_fts(
        &self,
        account: &str,
        mailbox: &str,
        uid_validity: u32,
    ) -> Vec<u32> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid FROM messages m
              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                AND uidvalidity = ?3 AND raw IS NOT NULL
                AND indexed_at IS NULL
                AND NOT EXISTS (SELECT 1 FROM body_fts f WHERE f.rowid = m.rowid)
              ORDER BY uid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uid_validity as i64], |r| {
            r.get::<_, i64>(0)
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).map(|uid| uid as u32).collect()
    }

    /// The UIDs of a mailbox whose body has not been indexed yet.
    ///
    /// Read off `indexed_at` rather than off `raw`: a streaming index discards
    /// the body it read, so holding one says nothing about whether it was
    /// indexed, and not holding one says nothing about whether it was.
    pub fn uids_without_index(
        &self,
        account: &str,
        mailbox: &str,
        uid_validity: u32,
    ) -> Vec<u32> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid FROM messages
              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                AND uidvalidity = ?3 AND indexed_at IS NULL
              ORDER BY uid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uid_validity as i64], |r| {
            r.get::<_, i64>(0)
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).map(|uid| uid as u32).collect()
    }

    /// Records that a message's body has been read into the index.
    pub fn mark_indexed(
        &self,
        account: &str,
        mailbox: &str,
        uid_validity: u32,
        uid: u32,
    ) -> Option<()> {
        self.conn
            .execute(
                "UPDATE messages SET indexed_at = strftime('%s','now')
                  WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                    AND uidvalidity = ?3 AND uid = ?4",
                params![
                    account,
                    mailbox,
                    uid_validity as i64,
                    uid as i64
                ],
            )
            .ok()?;

        Some(())
    }

    /// Marks messages seen or unseen in the local cache.
    ///
    /// The write is local-first: a caller may still push it to the server, but
    /// the answer this cache gives afterwards is this one, whatever the server
    /// said — and a failed push changes nothing here.
    pub fn set_unseen(
        &self,
        account: &str,
        mailbox: &str,
        uid_validity: u32,
        uids: &[u32],
        unseen: bool,
    ) -> Option<u32> {
        let mut changed = 0u32;

        for uid in uids {
            changed += self
                .conn
                .execute(
                    "UPDATE messages SET unseen = ?5
                      WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                        AND uidvalidity = ?3 AND uid = ?4",
                    params![
                        account,
                        mailbox,
                        uid_validity as i64,
                        *uid as i64,
                        if unseen { 1i64 } else { 0i64 },
                    ],
                )
                .ok()? as u32;
        }

        Some(changed)
    }

    /// How many messages the cache holds as unseen, in one mailbox or the
    /// account as a whole.
    pub fn count_unseen(&self, account: &str, mailbox: Option<&str>) -> u32 {
        let count = match mailbox {
            Some(mailbox) => self.conn.query_row(
                "SELECT count(*) FROM messages
                  WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND unseen = 1",
                params![account, mailbox],
                |r| r.get::<_, i64>(0),
            ),
            None => self.conn.query_row(
                "SELECT count(*) FROM messages WHERE account = ?1 AND unseen = 1",
                params![account],
                |r| r.get::<_, i64>(0),
            ),
        };

        count.unwrap_or(0) as u32
    }

    /// Drops one structure's claim, for a structure whose rows are gone.
    ///
    /// A claim states what a structure covers. A structure removed whole covers
    /// nothing, and a row left behind states a count no reader can check against
    /// anything — `status` would print it as if the structure still answered.
    pub fn drop_claim(&self, account: &str, folder: &str, structure: &str) -> Option<()> {
        self.conn
            .execute(
                "DELETE FROM claims WHERE account = ?1 AND folder = ?2 AND structure = ?3",
                params![account, folder, structure],
            )
            .ok()?;

        Some(())
    }

    /// The messages the cache holds as unseen, newest first.
    ///
    /// Ordered by UID rather than `Date:`: the date lives inside the envelope,
    /// and a sort over a JSON field would read every row to answer one page.
    pub fn unread_envelopes(
        &self,
        account: &str,
        mailbox: Option<&str>,
        limit: u32,
    ) -> Vec<(String, Envelope)> {
        let mut out = Vec::new();

        let rows = match mailbox {
            Some(mailbox) => {
                let Ok(mut stmt) = self.conn.prepare(
                    "SELECT mailbox, envelope FROM messages
                      WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND unseen = 1
                      ORDER BY uid DESC LIMIT ?3",
                ) else {
                    return out;
                };

                stmt.query_map(params![account, mailbox, limit as i64], |r| {
                    let mailbox: String = r.get(0)?;
                    let envelope: String = r.get(1)?;
                    Ok((mailbox, serde_json::from_str::<Envelope>(&envelope).ok()))
                })
                .map(|rows| {
                    rows.filter_map(|row| row.ok())
                        .filter_map(|(mailbox, envelope)| envelope.map(|e| (mailbox, e)))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
            }
            None => {
                let Ok(mut stmt) = self.conn.prepare(
                    "SELECT mailbox, envelope FROM messages
                      WHERE account = ?1 AND unseen = 1
                      ORDER BY uid DESC LIMIT ?2",
                ) else {
                    return out;
                };

                stmt.query_map(params![account, limit as i64], |r| {
                    let mailbox: String = r.get(0)?;
                    let envelope: String = r.get(1)?;
                    Ok((mailbox, serde_json::from_str::<Envelope>(&envelope).ok()))
                })
                .map(|rows| {
                    rows.filter_map(|row| row.ok())
                        .filter_map(|(mailbox, envelope)| envelope.map(|e| (mailbox, e)))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
            }
        };

        out.extend(rows);
        out
    }

    /// Drops the rows of the given messages, and everything derived from them.
    ///
    /// A message deleted from the server is one the cache no longer has: leaving
    /// the row behind would keep it in every listing, every search and every
    /// claim, and nothing would ever correct it — the pull cursor only moves
    /// forward.
    pub fn drop_messages(
        &self,
        account: &str,
        mailbox: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Option<u32> {
        let mut dropped = 0u32;

        for uid in uids {
            let rowid: Option<i64> = self
                .conn
                .query_row(
                    "SELECT rowid FROM messages
                      WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                        AND uidvalidity = ?3 AND uid = ?4",
                    params![account, mailbox, uid_validity as i64, *uid as i64],
                    |r| r.get(0),
                )
                .optional()
                .ok()?;

            let Some(rowid) = rowid else {
                continue;
            };

            for table in ["headers_fts", "body_fts"] {
                self.conn
                    .execute(
                        &format!("DELETE FROM {table} WHERE rowid = ?1"),
                        params![rowid],
                    )
                    .ok()?;
            }
            self.conn
                .execute("DELETE FROM messages WHERE rowid = ?1", params![rowid])
                .ok()?;

            for table in ["message_refs", "terms", "display_terms", "threads"] {
                self.conn
                    .execute(
                        &format!(
                            "DELETE FROM {table}
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                                AND uidvalidity = ?3 AND uid = ?4"
                        ),
                        params![account, mailbox, uid_validity as i64, *uid as i64],
                    )
                    .ok()?;
            }

            dropped += 1;
        }

        Some(dropped)
    }

    /// The UIDs this mailbox holds rows for at `uid_validity`.
    ///
    /// A pull asks this rather than trusting its cursor alone. A cursor states
    /// where the last run stopped, not which messages are held: a row dropped
    /// from the middle of a mailbox — by a retention pass, by a hand-run
    /// `DELETE`, by a configuration that once excluded what it now includes —
    /// sits behind the cursor and would never be pulled again, and no later run
    /// would report the hole.
    pub fn cached_uids(
        &self,
        account: &str,
        mailbox: &str,
        uid_validity: u32,
    ) -> std::collections::HashSet<u32> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid FROM messages
              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3",
        ) else {
            return Default::default();
        };

        let Ok(rows) =
            stmt.query_map(params![account, mailbox, uid_validity as i64], |r| {
                r.get::<_, i64>(0)
            })
        else {
            return Default::default();
        };

        rows.filter_map(|uid| uid.ok())
            .map(|uid| uid as u32)
            .collect()
    }

    /// The highest UID this mailbox holds rows for, `None` when it holds none.
    ///
    /// A pull resumes from its cursor, and that cursor is trusted no further
    /// than these rows: a cache whose tail was dropped — by a retention pass,
    /// by `--forget-idle` on bodies, by a hand-run `DELETE` — would otherwise
    /// keep a cursor ahead of its data and never pull what the gap lost.
    pub fn highest_uid(&self, account: &str, mailbox: &str) -> Option<u32> {
        self.conn
            .query_row(
                "SELECT max(uid) FROM messages WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
                |r| r.get::<_, Option<i64>>(0),
            )
            .ok()
            .flatten()
            .map(|uid| uid as u32)
    }

    /// The UIDs a mailbox holds above a mark, oldest first.
    ///
    /// What a pull brought in, without asking the server again: the mark is the
    /// highest UID read before the pull, so everything above it is what
    /// arrived. A login turns these into events, one per message.
    pub fn uids_above(&self, account: &str, mailbox: &str, uid: u32) -> Vec<u32> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid FROM messages
              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uid > ?3
              ORDER BY uid ASC",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uid as i64], |row| {
            row.get::<_, i64>(0)
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).map(|uid| uid as u32).collect()
    }

    pub fn mailbox_states(&self, account: &str) -> Vec<(String, MailboxState)> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT name, uidvalidity, uidnext, max_pulled_uid, complete
             FROM mailboxes WHERE account = ?1
             ORDER BY name",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account], |r| {
            Ok((
                r.get::<_, String>(0)?,
                MailboxState {
                    uidvalidity: r.get::<_, i64>(1)? as u32,
                    uidnext: r.get::<_, i64>(2)? as u32,
                    max_pulled_uid: r.get::<_, i64>(3)? as u32,
                    complete: r.get::<_, i64>(4)? != 0,
                },
            ))
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// The window one mailbox's rows cover: the oldest and newest `Date:`
    /// the cache holds of it, and when the pull that wrote them last ran.
    ///
    /// The range comes from the rows, never from what a pull was asked to
    /// hold: a pull bounded by `imap.cache.pull` leaves the coverage where
    /// its data ends, and a search below `since` is known not to be
    /// exhaustive rather than reported as "no match".
    pub fn coverage(&self, account: &str, mailbox: &str) -> Coverage {
        self.coverage_of(account, mailbox, false)
    }

    /// The window the bodies of one mailbox cover: the oldest and newest
    /// `Date:` of a message the cache still holds a body for. What a body
    /// clause can trust, where [`Self::coverage`] is what an envelope clause
    /// can.
    pub fn body_coverage(&self, account: &str, mailbox: &str) -> Coverage {
        self.coverage_of(account, mailbox, true)
    }

    /// How many messages of one mailbox the cache holds.
    pub fn count_messages(&self, account: &str, mailbox: &str) -> u32 {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
                |r| r.get::<_, i64>(0),
            )
            .ok()
            .map(|count| count as u32)
            .unwrap_or(0)
    }

    fn coverage_of(&self, account: &str, mailbox: &str, bodies_only: bool) -> Coverage {
        let at = self
            .conn
            .query_row(
                "SELECT synced_at FROM mailboxes WHERE account = ?1 AND name = ?2 COLLATE NOCASE",
                params![account, mailbox],
                |r| r.get::<_, i64>(0),
            )
            .ok()
            .and_then(|secs| DateTime::from_timestamp(secs, 0));

        /// Only the date is read out of a row: an envelope is a few hundred
        /// bytes of JSON, and the coverage wants one field of it.
        #[derive(serde::Deserialize)]
        struct Row {
            date: Option<DateTime<FixedOffset>>,
        }

        let mut coverage = Coverage {
            since: None,
            until: None,
            at,
        };

        let sql = if bodies_only {
            "SELECT envelope FROM messages
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND raw IS NOT NULL"
        } else {
            "SELECT envelope FROM messages WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE"
        };

        let Ok(mut stmt) = self.conn.prepare(sql) else {
            return coverage;
        };
        let Ok(rows) = stmt.query_map(params![account, mailbox], |r| r.get::<_, String>(0)) else {
            return coverage;
        };

        for row in rows.filter_map(|row| row.ok()) {
            let Ok(row) = serde_json::from_str::<Row>(&row) else {
                continue;
            };
            let Some(date) = row.date else {
                continue;
            };
            coverage.since = Some(coverage.since.map_or(date, |since| since.min(date)));
            coverage.until = Some(coverage.until.map_or(date, |until| until.max(date)));
        }

        coverage
    }

    /// Records where `mailbox` stands. Written after the rows it describes,
    /// so a crash mid-pull leaves the cursor behind the data rather than
    /// ahead of it.
    pub fn set_mailbox_state(
        &self,
        account: &str,
        mailbox: &str,
        state: &MailboxState,
    ) -> Option<()> {
        self.conn
            .execute(
                "INSERT INTO mailboxes(account, name, uidvalidity, uidnext, max_pulled_uid, complete, synced_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, unixepoch())
                 ON CONFLICT(account, name) DO UPDATE SET
                     uidvalidity = excluded.uidvalidity,
                     uidnext = excluded.uidnext,
                     max_pulled_uid = excluded.max_pulled_uid,
                     complete = excluded.complete,
                     synced_at = excluded.synced_at",
                params![
                    account,
                    mailbox,
                    state.uidvalidity as i64,
                    state.uidnext as i64,
                    state.max_pulled_uid as i64,
                    state.complete as i64,
                ],
            )
            .ok()?;
        Some(())
    }

    /// The envelopes cached for `mailbox` at `uidvalidity`, which is what a
    /// search evaluates `matches_filter` over.
    ///
    /// This reads the bodies as well, which only a query carrying a `body`
    /// clause and the passes deriving something from a body need;
    /// [`Self::read_envelopes_without_bodies`] is what a metadata search reads.
    pub fn read_envelopes(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<CachedMessage> {
        let span = diag::Span::new();
        let messages = self.read_envelope_rows(account, mailbox, uidvalidity);

        diag::cost!(
            "op=cache-read kind=envelopes mailbox={} rows={} bytes={} elapsed_ms={}",
            diag::quoted(mailbox),
            messages.len(),
            messages.iter().map(message_bytes).sum::<usize>(),
            span.close(diag::Spent::Local),
        );

        messages
    }

    /// The envelopes of exactly these uids, bodies included.
    ///
    /// A body clause already knows its candidates from the metadata pass:
    /// reading the whole mailbox again would pull gigabytes of bodies the
    /// question never asked about.
    pub fn read_envelopes_by_uids(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uids: &[u32],
    ) -> Vec<CachedMessage> {
        let span = diag::Span::new();
        let mut messages = Vec::new();

        for chunk in uids.chunks(500) {
            let marks = chunk.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let sql = format!(
                "SELECT uid, message_id, fingerprint, envelope, raw, referenced_at
                 FROM messages
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid IN ({marks})
                 ORDER BY uid"
            );
            let Ok(mut stmt) = self.conn.prepare(&sql) else {
                continue;
            };

            let mut bind: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Text(account.to_owned()),
                rusqlite::types::Value::Text(mailbox.to_owned()),
                rusqlite::types::Value::Integer(uidvalidity as i64),
            ];
            bind.extend(
                chunk
                    .iter()
                    .map(|uid| rusqlite::types::Value::Integer(*uid as i64)),
            );

            let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(bind), |r| {
                Ok((
                    r.get::<_, i64>(0)? as u32,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            }) else {
                continue;
            };

            messages.extend(rows.filter_map(|row| {
                let (uid, message_id, fingerprint, envelope, raw, referenced_at) = row.ok()?;
                // A row whose envelope no longer deserialises is skipped
                // rather than failing the search.
                let envelope: Envelope = serde_json::from_str(&envelope).ok()?;
                Some(CachedMessage {
                    uid,
                    message_id,
                    fingerprint,
                    envelope,
                    raw,
                    referenced_at,
                })
            }));
        }

        diag::cost!(
            "op=cache-read kind=envelopes-by-uid mailbox={} rows={} bytes={} elapsed_ms={}",
            diag::quoted(mailbox),
            messages.len(),
            messages.iter().map(message_bytes).sum::<usize>(),
            span.close(diag::Spent::Local),
        );

        messages
    }

    /// The envelopes cached for `mailbox` at `uidvalidity`, **without the
    /// bodies**, which is what a search evaluates `matches_filter` over when
    /// the query carries no `body` clause.
    ///
    /// An envelope is a couple hundred bytes and a body tens of kilobytes, so
    /// reading the bodies a clause cannot use costs what the mailbox holds
    /// rather than what the question needs: on a mailbox whose bodies are
    /// cached that is the difference between scanning megabytes and scanning
    /// gigabytes, for an answer that never looked at them.
    pub fn read_envelopes_without_bodies(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<CachedMessage> {
        let span = diag::Span::new();
        let messages = self.read_envelope_rows_without_bodies(account, mailbox, uidvalidity);

        diag::cost!(
            "op=cache-read kind=envelopes mailbox={} rows={} bytes={} elapsed_ms={}",
            diag::quoted(mailbox),
            messages.len(),
            messages.iter().map(message_bytes).sum::<usize>(),
            span.close(diag::Spent::Local),
        );

        messages
    }

    /// The rows themselves, read by [`Self::read_envelopes`], which times what
    /// they cost and how much of the mailbox they carry.
    fn read_envelope_rows(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<CachedMessage> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid, message_id, fingerprint, envelope, raw, referenced_at
             FROM messages
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3
             ORDER BY uid",
        ) else {
            return Vec::new();
        };

        let rows = stmt.query_map(params![account, mailbox, uidvalidity as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u32,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        });

        let Ok(rows) = rows else {
            return Vec::new();
        };

        rows.filter_map(|row| {
            let (uid, message_id, fingerprint, envelope, raw, referenced_at) = row.ok()?;
            // A row whose envelope no longer deserialises is skipped rather
            // than failing the search: one bad row must not cost the answer.
            let envelope: Envelope = serde_json::from_str(&envelope).ok()?;
            Some(CachedMessage {
                uid,
                message_id,
                fingerprint,
                envelope,
                raw,
                referenced_at,
            })
        })
        .collect()
    }

    /// The rows themselves, read by [`Self::read_envelopes_without_bodies`]:
    /// the same columns bar `raw`, which is never asked for and so never
    /// travels from the database.
    fn read_envelope_rows_without_bodies(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<CachedMessage> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid, message_id, fingerprint, envelope, referenced_at
             FROM messages
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3
             ORDER BY uid",
        ) else {
            return Vec::new();
        };

        let rows = stmt.query_map(params![account, mailbox, uidvalidity as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u32,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?,
            ))
        });

        let Ok(rows) = rows else {
            return Vec::new();
        };

        rows.filter_map(|row| {
            let (uid, message_id, fingerprint, envelope, referenced_at) = row.ok()?;
            let envelope: Envelope = serde_json::from_str(&envelope).ok()?;
            Some(CachedMessage {
                uid,
                message_id,
                fingerprint,
                envelope,
                raw: None,
                referenced_at,
            })
        })
        .collect()
    }

    /// The `meta` key the last prune of this account's cache is recorded
    /// under, so a cache opened in a loop prunes once a day rather than once
    /// a read.
    const PRUNED_AT: &'static str = "pruned-at";

    /// How long one account's cache waits between two prunes of its bodies.
    const PRUNE_INTERVAL_SECS: i64 = 24 * 60 * 60;

    /// Drops the body of every message last referenced more than `days` ago,
    /// keeping its envelope, and returns how many bodies it dropped.
    ///
    /// The body is what makes a cache heavy and the envelope what makes it
    /// answer: a message whose body is gone is still listed, still evaluated
    /// by its headers and still ranked by the terms read from the body while
    /// it was there. This is a read of the cache rather than a job — it runs
    /// where the cache is opened, and at most once a day, so a cache nobody
    /// reads is a cache nobody prunes.
    ///
    /// What the span is applied to is the last reference to the message, not
    /// the mail's own age: a search that goes on matching a message is a
    /// search that goes on needing its body, however old the mail it came
    /// from. A row nothing has referenced since the marker was introduced is
    /// read by its `Date:` instead, and one carrying neither keeps its body:
    /// a date the message does not claim is no reason to forget it.
    pub fn prune_bodies(&self, account: &str, days: u32, pull_days: Option<u32>) -> u32 {
        let now = Utc::now();
        let pruned_recently = self
            .meta_get(Self::PRUNED_AT)
            .and_then(|at| at.parse::<i64>().ok())
            .is_some_and(|at| now.timestamp() - at < Self::PRUNE_INTERVAL_SECS);
        if pruned_recently {
            return 0;
        }

        // NOTE: the record is written even when nothing was dropped, because
        // what it throttles is the scan and not the drop.
        let span = diag::Span::new();
        let idle = self.idle_bodies(
            account,
            now - Duration::days(days as i64),
            pull_days.map(|pull| now - Duration::days(pull as i64)),
        );
        let dropped = self.drop_bodies(account, &idle.rows);

        self.meta_set(Self::PRUNED_AT, &now.timestamp().to_string());

        idle.report(account, days, dropped, &span);

        dropped
    }

    /// Drops the body of every message of `account` last referenced more
    /// than `days` ago and sent before `pull_days`, and returns how many
    /// bodies it dropped.
    ///
    /// The rule [`Self::prune_bodies`] applies, asked for rather than waited
    /// for: the once-a-day throttle is a property of the automatic pass — a
    /// cache opened in a loop prunes once — and this is a caller asking for
    /// the prune now, which is why it neither reads the record nor writes
    /// one.
    pub fn forget_idle_bodies(&self, account: &str, days: u32, pull_days: Option<u32>) -> u32 {
        let now = Utc::now();
        let span = diag::Span::new();
        let idle = self.idle_bodies(
            account,
            now - Duration::days(days as i64),
            pull_days.map(|pull| now - Duration::days(pull as i64)),
        );
        let dropped = self.drop_bodies(account, &idle.rows);

        idle.report(account, days, dropped, &span);

        dropped
    }

    /// The `(mailbox, uidvalidity, uid)` of every message of `account` whose
    /// body may be forgotten: last referenced before `cutoff`, **and** sent
    /// before `pull_cutoff`.
    ///
    /// Two spans bound it and a body has to fall outside both. `cutoff` is
    /// the retention span, measured from the last reference to the message.
    /// `pull_cutoff` is the pull span, measured from the message's own
    /// `Date:`: a body inside what the cache still pulls keeps its place
    /// whatever its age, because dropping it would only mean fetching it
    /// back on the next run. The pull window is a promise the cache makes,
    /// and one that pruned inside it would break its own promise.
    ///
    /// A pull that reaches everything has nothing outside its window, so
    /// `pull_cutoff` being `None` forgets nothing at all — `retention` and
    /// `pull` both have to name a span for either to bite.
    ///
    /// A row the marker was never written to — one an earlier build cached,
    /// or one nothing has referenced since — is read by its `Date:` instead:
    /// the mail's own age is the best guess at the age of the reference to
    /// it, and what the retention span was always applied by. A row carrying
    /// neither is left out: a date the message does not claim is no reason to
    /// forget it.
    fn idle_bodies(
        &self,
        account: &str,
        cutoff: DateTime<Utc>,
        pull_cutoff: Option<DateTime<Utc>>,
    ) -> IdleBodies {
        let Some(pull_cutoff) = pull_cutoff else {
            // NOTE: `pull = forever` keeps every message inside the window,
            // so none of them is outside it and none of them is forgotten.
            return IdleBodies::default();
        };

        let Ok(mut stmt) = self.conn.prepare(
            "SELECT mailbox, uidvalidity, uid, envelope, referenced_at, length(raw) FROM messages
             WHERE account = ?1 AND raw IS NOT NULL",
        ) else {
            return IdleBodies::default();
        };

        let Ok(rows) = stmt.query_map(params![account], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, i64>(5)?,
            ))
        }) else {
            return IdleBodies::default();
        };

        let mut idle = IdleBodies::default();

        for row in rows.filter_map(|row| row.ok()) {
            let (mailbox, uidvalidity, uid, envelope, referenced_at, bytes) = row;

            let sent: Option<DateTime<Utc>> = serde_json::from_str::<Envelope>(&envelope)
                .ok()
                .and_then(|envelope| envelope.date)
                .map(|date| date.with_timezone(&Utc));

            // A marker the clock cannot map back to an instant is no marker,
            // and the `Date:` decides as it does for an absent one.
            let marked = referenced_at.and_then(|at| DateTime::from_timestamp(at, 0));
            let referenced: Option<DateTime<Utc>> = marked.or(sent);

            if !referenced.is_some_and(|referenced| referenced < cutoff) {
                continue;
            }

            // NOTE: the pull window is a floor under the body, and a date
            // that cannot be read is not shown to be outside it.
            match sent {
                Some(sent) if sent < pull_cutoff => {}
                _ => continue,
            }

            // Which of the two rules passed the judgement, which is what the
            // prune reports: a marker is what a reference was recorded in, a
            // `Date:` the fallback for a row nothing recorded one for.
            if marked.is_some() {
                idle.by_marker += 1;
            } else {
                idle.by_date += 1;
            }
            idle.bytes += bytes as usize;

            idle.rows.push((mailbox, uidvalidity, uid));
        }

        idle
    }

    /// Drops the `raw` bytes of the messages named, returning how many it
    /// dropped. Nothing else is touched: the envelope, the terms, the vectors
    /// and the threads all outlive the body they were read from.
    ///
    /// Two callers: the retention prune, dropping what age passed over, and the
    /// automaton, dropping the bodies of a block it gave up. Both name rows as
    /// `(mailbox, uidvalidity, uid)`.
    pub fn drop_bodies(&self, account: &str, idle: &[(String, i64, i64)]) -> u32 {
        let mut dropped = 0u32;

        for (mailbox, uidvalidity, uid) in idle {
            let done = self.conn.execute(
                "UPDATE messages SET raw = NULL
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4",
                params![account, mailbox, uidvalidity, uid],
            );
            if done.is_ok() {
                dropped += 1;
            }
        }

        dropped
    }

    /// One `meta` value, `None` when the key is absent or unreadable.
    fn meta_get(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .ok()
    }

    /// Writes one `meta` value in place of the one it held.
    fn meta_set(&self, key: &str, value: &str) {
        let _ = self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        );
    }

    /// Writes the envelopes of one incremental pull. The body is left alone:
    /// the second stage fills it in, and only for the candidates a body
    /// clause leaves.
    pub fn upsert_envelopes(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        messages: &[CachedMessage],
    ) -> Option<()> {
        let tx = self.conn.unchecked_transaction().ok()?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO messages(account, mailbox, uidvalidity, uid, message_id, fingerprint, envelope)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(account, mailbox, uidvalidity, uid) DO UPDATE SET
                         message_id = excluded.message_id,
                         fingerprint = excluded.fingerprint,
                         envelope = excluded.envelope",
                )
                .ok()?;

            for m in messages {
                let envelope = serde_json::to_string(&m.envelope).ok()?;
                stmt.execute(params![
                    account,
                    mailbox,
                    uidvalidity as i64,
                    m.uid as i64,
                    m.message_id,
                    m.fingerprint,
                    envelope,
                ])
                .ok()?;
            }
        }
        tx.commit().ok()?;
        Some(())
    }

    /// One message's raw bytes, looked up by the key that names it.
    ///
    /// The single-message read a `read` pays for: the rows are keyed by
    /// (account, mailbox, uidvalidity, uid), so this is one index seek rather
    /// than a scan of every body the folder holds.
    pub fn read_raw_body(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
    ) -> Option<Vec<u8>> {
        self.conn
            .query_row(
                "SELECT raw FROM messages
                  WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                    AND uidvalidity = ?3 AND uid = ?4 AND raw IS NOT NULL",
                rusqlite::params![account, mailbox, uidvalidity, uid],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .ok()
    }

    /// The raw bytes of every cached message whose body the cache holds.
    ///
    /// What a pass over bodies has to work with: a message whose body was
    /// never fetched is absent here rather than empty.
    pub fn read_raw_bodies(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<(u32, Vec<u8>)> {
        let span = diag::Span::new();
        let bodies = self.read_raw_body_rows(account, mailbox, uidvalidity);

        diag::cost!(
            "op=cache-read kind=bodies mailbox={} rows={} bytes={} elapsed_ms={}",
            diag::quoted(mailbox),
            bodies.len(),
            bodies.iter().map(|(_, raw)| raw.len()).sum::<usize>(),
            span.close(diag::Spent::Local),
        );

        bodies
    }

    /// The bodies themselves, read by [`Self::read_raw_bodies`], which times
    /// what they cost and how much they weigh.
    fn read_raw_body_rows(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<(u32, Vec<u8>)> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid, raw FROM messages
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND raw IS NOT NULL
             ORDER BY uid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uidvalidity as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u32, r.get::<_, Vec<u8>>(1)?))
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// The UIDs of the cached messages whose body the cache does not hold.
    pub fn missing_raw_uids(&self, account: &str, mailbox: &str, uidvalidity: u32) -> Vec<u32> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid FROM messages
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND raw IS NULL
             ORDER BY uid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uidvalidity as i64], |r| {
            Ok(r.get::<_, i64>(0)? as u32)
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// Records what a partial body answer left unfetched, keyed by the id a
    /// later `--resume` names. The rows replace any the id held before: a
    /// pending set is the state of one search, not a log of them.
    pub fn write_pending_search(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        search_id: &str,
        entries: &[(u32, u64, Option<String>)],
    ) {
        let _ = self.conn.execute(
            "DELETE FROM pending_searches WHERE search_id = ?1 AND account = ?2",
            params![search_id, account],
        );

        for (uid, bytes, date) in entries {
            let _ = self.conn.execute(
                "INSERT OR REPLACE INTO pending_searches
                 (search_id, account, mailbox, uidvalidity, uid, bytes, date)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    search_id,
                    account,
                    mailbox,
                    uidvalidity as i64,
                    *uid as i64,
                    *bytes as i64,
                    date
                ],
            );
        }
    }

    /// The uids a pending search recorded, newest first, each with its
    /// mailbox and byte size so a resume needs no second envelope read.
    pub fn read_pending_search(&self, account: &str, search_id: &str) -> Vec<(String, u32, u32, u64)> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT mailbox, uidvalidity, uid, bytes FROM pending_searches
             WHERE search_id = ?1 AND account = ?2
             ORDER BY date DESC, uid DESC",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![search_id, account], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u32,
                r.get::<_, i64>(2)? as u32,
                r.get::<_, i64>(3)? as u64,
            ))
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// Forgets a pending search once its remainder has been fetched.
    pub fn clear_pending_search(&self, account: &str, search_id: &str) {
        let _ = self.conn.execute(
            "DELETE FROM pending_searches WHERE search_id = ?1 AND account = ?2",
            params![search_id, account],
        );
    }

    /// Stores the raw bytes of one message, the stage the body clause needs,
    /// marking the message referenced as it does: a body that had to be
    /// downloaded was read, and the download is one of the references the
    /// retention span is measured from.
    pub fn write_raw(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
        raw: &[u8],
    ) -> Option<()> {
        self.conn
            .execute(
                "UPDATE messages SET raw = ?5, referenced_at = MAX(COALESCE(referenced_at, 0), unixepoch())
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4",
                params![account, mailbox, uidvalidity as i64, uid as i64, raw],
            )
            .ok()?;
        Some(())
    }

    /// How many messages one `touch_messages` statement writes.
    ///
    /// One search can match a mailbox's worth of messages at once, and
    /// SQLite caps how many parameters one statement carries, so the uids
    /// are written in batches and a wide search still records what it read.
    const TOUCH_BATCH: usize = 500;

    /// Marks the messages of `uids` as referenced now, returning how many
    /// rows that touched.
    ///
    /// The marker is the instant of the last reference to the message: a
    /// body written into the cache, a search that matched it, a body a pass
    /// read. The update is monotonic — the later of what the row holds and
    /// now — so a clock that went backwards never moves a marker back and
    /// shortens the life of what it just referenced.
    ///
    /// A UID the cache does not hold, and a `UIDVALIDITY` its rows were not
    /// written under, update nothing: whoever cannot record a reference has
    /// lost nothing, which is why every caller may ignore the answer.
    pub fn touch_messages(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uids: &[u32],
    ) -> usize {
        let span = diag::Span::new();
        let mut touched = 0usize;

        for batch in uids.chunks(Self::TOUCH_BATCH) {
            let placeholders = std::iter::repeat_n("?", batch.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "UPDATE messages SET referenced_at = MAX(COALESCE(referenced_at, 0), unixepoch())
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid IN ({placeholders})"
            );

            let mut args: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Text(account.to_string()),
                rusqlite::types::Value::Text(mailbox.to_string()),
                rusqlite::types::Value::Integer(uidvalidity as i64),
            ];
            args.extend(batch.iter().map(|uid| (*uid as i64).into()));

            if let Ok(done) = self.conn.execute(&sql, rusqlite::params_from_iter(args)) {
                touched += done;
            }
        }

        diag::cost!(
            "op=cache-mark mailbox={} rows={touched} bytes=0 elapsed_ms={}",
            diag::quoted(mailbox),
            span.close(diag::Spent::Write),
        );

        touched
    }

    /// The `Message-ID` of every cached message, which is what a
    /// `UIDVALIDITY` change is resolved against.
    pub fn message_ids(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<(u32, String)> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid, message_id FROM messages
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND message_id IS NOT NULL",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![account, mailbox, uidvalidity as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?))
        }) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok()).collect()
    }

    /// Drops one mailbox's rows, the answer to a `UIDVALIDITY` change whose
    /// messages did not pair up.
    ///
    /// Drops every row this account holds, leaving the schema standing.
    ///
    /// A rebuild trusts nothing that is already on disk: what an earlier
    /// configuration wrote cannot be told apart from what the current one
    /// would write, so the only honest starting point is an empty account.
    /// The claim and the job records go too — a claim over rows that no
    /// longer exist is a boundary stating nothing.
    pub fn reset_account(&self, account: &str) -> Option<()> {
        for table in [
            "headers_fts",
            "body_fts",
            "messages",
            "mailboxes",
            "terms",
            "display_terms",
            "message_refs",
            "threads",
            "term_counts",
            "bulk_senders",
            "pending_searches",
            "claims",
            "claim_months",
            "jobs",
        ] {
            self.conn
                .execute(
                    &format!("DELETE FROM {table} WHERE account = ?1"),
                    params![account],
                )
                .ok()?;
        }

        Some(())
    }

    /// The mailboxes this account holds rows for, minus the ones `keep` names.
    ///
    /// A pull only ever adds. A mailbox deleted on the server, or one an
    /// earlier run cached and the current configuration does not name, keeps
    /// its rows and keeps answering searches long after it stopped being true,
    /// and nothing else ever reports it: the pull cursor moves forward only.
    pub fn mailboxes_except(&self, account: &str, keep: &[String]) -> Vec<String> {
        self.mailbox_states(account)
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| !keep.iter().any(|kept| kept.eq_ignore_ascii_case(name)))
            .collect()
    }

    /// The terms go with them: they were read from bodies that are gone,
    /// and a term outliving what says it is a wrong answer kept. The
    /// reference chains go with them too, a UID under another `UIDVALIDITY`
    /// designating another message.
    pub fn drop_mailbox(&self, account: &str, mailbox: &str) -> Option<()> {
        // NOTE: the full-text rows first, by the key they carry. They hold no
        // rowid into `messages`, so deleting the messages would otherwise leave
        // the terms standing and let a search answer from text nobody holds.
        for table in ["headers_fts", "body_fts"] {
            self.conn
                .execute(
                    &format!(
                        "DELETE FROM {table} WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE"
                    ),
                    params![account, mailbox],
                )
                .ok()?;
        }
        self.conn
            .execute(
                "DELETE FROM messages WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;
        self.conn
            .execute(
                "DELETE FROM threads WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;
        self.conn
            .execute(
                "DELETE FROM message_refs WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;
        self.conn
            .execute(
                "DELETE FROM mailboxes WHERE account = ?1 AND name = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;

        self.drop_terms(account, mailbox)?;
        Some(())
    }

    /// Drops one mailbox's terms: what it was indexed by, what it showed,
    /// and the counts they were read by.
    pub fn drop_terms(&self, account: &str, mailbox: &str) -> Option<()> {
        self.conn
            .execute(
                "DELETE FROM terms WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;
        self.conn
            .execute(
                "DELETE FROM display_terms WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;
        self.conn
            .execute(
                "DELETE FROM term_counts WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;
        Some(())
    }

    /// Drops the index rows of one mailbox, keeping every message row.    ///
    /// What a search reads is derived from the bodies; dropping it says nothing
    /// about the mail. `indexed_at` goes back to null with the rows, so the next
    /// index pass reads the same bodies and writes them again.
    pub fn clear_index(&self, account: &str, mailbox: &str) -> Option<()> {
        for table in ["headers_fts", "body_fts"] {
            self.conn
                .execute(
                    &format!(
                        "DELETE FROM {table} WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE"
                    ),
                    params![account, mailbox],
                )
                .ok()?;
        }

        self.drop_terms(account, mailbox)?;

        self.conn
            .execute(
                "UPDATE messages SET indexed_at = NULL
                  WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;

        Some(())
    }

    /// Writes one message's searchable text into the two trigram indexes,
    /// replacing whatever an earlier pass wrote for it.
    ///
    /// The rowid is the `messages` one, so a hit maps back to a row without a
    /// second key to keep in step. A header row is always written; a body row
    /// only while there is body text to carry, its absence being what retention
    /// leaves behind.
    pub fn write_fts(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
        subject: &str,
        sender: &str,
        recipients: &str,
        body: &str,
    ) -> Option<()> {
        let rowid: i64 = self
            .conn
            .query_row(
                "SELECT rowid FROM messages
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                   AND uidvalidity = ?3 AND uid = ?4",
                params![account, mailbox, uidvalidity as i64, uid as i64],
                |row| row.get(0),
            )
            .ok()?;

        self.conn
            .execute("DELETE FROM headers_fts WHERE rowid = ?1", params![rowid])
            .ok()?;
        self.conn
            .execute(
                "INSERT INTO headers_fts(rowid, subject, sender, recipients, account, mailbox, uidvalidity, uid)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    rowid,
                    subject,
                    sender,
                    recipients,
                    account,
                    mailbox,
                    uidvalidity as i64,
                    uid as i64
                ],
            )
            .ok()?;

        self.conn
            .execute("DELETE FROM body_fts WHERE rowid = ?1", params![rowid])
            .ok()?;
        if !body.is_empty() {
            self.conn
                .execute(
                    "INSERT INTO body_fts(rowid, body, account, mailbox, uidvalidity, uid)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        rowid,
                        body,
                        account,
                        mailbox,
                        uidvalidity as i64,
                        uid as i64
                    ],
                )
                .ok()?;
        }

        Some(())
    }

    /// The UIDs of a mailbox whose indexed body contains every term, `None`
    /// when the index cannot answer: no body row, an unread body, or a term
    /// the trigram tokenizer is too short for.
    pub fn search_body_fts(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        terms: &[String],
    ) -> Option<std::collections::HashSet<u32>> {
        self.search_fts_terms(
            "body_fts",
            None,
            true,
            account,
            mailbox,
            uidvalidity,
            terms,
        )
    }

    /// The UIDs of a mailbox whose header row contains every term in `field`,
    /// `None` when the index cannot answer. `field` names the column it
    /// answers: `subject`, `sender` or `recipients`.
    pub fn search_headers_fts(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        field: &str,
        terms: &[String],
    ) -> Option<std::collections::HashSet<u32>> {
        self.search_fts_terms(
            "headers_fts",
            Some(field),
            false,
            account,
            mailbox,
            uidvalidity,
            terms,
        )
    }

    fn search_fts_terms(
        &self,
        table: &str,
        field: Option<&str>,
        needs_raw: bool,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        terms: &[String],
    ) -> Option<std::collections::HashSet<u32>> {
        let indexed: i64 = self
            .conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE account = ?1"),
                params![account],
                |row| row.get(0),
            )
            .ok()?;
        if indexed == 0 {
            return None;
        }

        // NOTE: 索引只覆盖被索引过的那部分邮件。有正文却从未索引的邮件意味着
        // 这一箱的否定答案不可信 —— 答 None，让搜索回落到子串匹配，而不是把
        // “索引里没有”说成“邮件里没有”。头字段的行是每封都写的，只有正文
        // 行才需要 `raw` 在不在。
        let raw_clause = if needs_raw { "AND raw IS NOT NULL" } else { "" };
        let unindexed: i64 = self
            .conn
            .query_row(
                &format!(
                    "SELECT count(*) FROM messages m
                      WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                        AND uidvalidity = ?3 {raw_clause}
                        AND NOT EXISTS (SELECT 1 FROM {table} f WHERE f.rowid = m.rowid)"
                ),
                params![account, mailbox, uidvalidity as i64],
                |row| row.get(0),
            )
            .ok()?;

        if unindexed > 0 {
            return None;
        }

        let mut result: Option<std::collections::HashSet<u32>> = None;

        for term in terms {
            let term = term.trim();
            if term.chars().count() < 3 {
                return None;
            }

            // NOTE: `MATCH` is what lets the trigram index answer: a
            // `LIKE '%term%'` reads every row of the table, which is the cost
            // the index exists to avoid. The term is quoted so a spelling
            // carrying a hyphen or a star is a string, not syntax; the column
            // filter keeps a `subject` hit out of `sender`.
            let quoted = format!("\"{}\"", term.replace('"', "\"\""));
            let pattern = match field {
                Some(field) => format!("{field}:{quoted}"),
                None => quoted,
            };

            let mut stmt = self
                .conn
                .prepare(&format!(
                    "SELECT uid FROM {table}
                      WHERE {table} MATCH ?1
                        AND account = ?2
                        AND mailbox = ?3 COLLATE NOCASE
                        AND uidvalidity = ?4"
                ))
                .ok()?;
            let rows = stmt
                .query_map(
                    params![pattern, account, mailbox, uidvalidity as i64],
                    |row| row.get::<_, i64>(0),
                )
                .ok()?;
            let set: std::collections::HashSet<u32> =
                rows.filter_map(|row| row.ok()).map(|uid| uid as u32).collect();

            result = Some(match result {
                Some(previous) => previous.intersection(&set).copied().collect(),
                None => set,
            });
        }

        result
    }

    /// Writes the terms one message carries, replacing whatever it carried
    /// before.
    ///
    /// The rows of that message go first: a term is derived state, and a
    /// term a body no longer says must not go on lying in the index.
    pub fn write_terms(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
        terms: &[String],
    ) -> Option<()> {
        let tx = self.conn.unchecked_transaction().ok()?;
        {
            tx.execute(
                "DELETE FROM terms
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4",
                params![account, mailbox, uidvalidity as i64, uid as i64],
            )
            .ok()?;

            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO terms(account, mailbox, uidvalidity, uid, term)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .ok()?;

            for term in terms {
                stmt.execute(params![
                    account,
                    mailbox,
                    uidvalidity as i64,
                    uid as i64,
                    term
                ])
                .ok()?;
            }
        }
        tx.commit().ok()?;
        Some(())
    }

    /// Writes how many messages of `mailbox` hold each token.
    ///
    /// The count is the rarity a term is read by, and a rarity is a
    /// property of one mailbox: `the` is a word of every one of them,
    /// `hwadm` a server one of them talks about. Indexing another mailbox
    /// leaves this one's counts where they are.
    ///
    /// A mailbox's counts are written whole rather than merged into, so a
    /// token the mailbox no longer says keeps no count at all.
    pub fn write_term_counts(
        &self,
        account: &str,
        mailbox: &str,
        counts: &[(String, u32)],
    ) -> Option<()> {
        let tx = self.conn.unchecked_transaction().ok()?;
        {
            tx.execute(
                "DELETE FROM term_counts WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE",
                params![account, mailbox],
            )
            .ok()?;

            let mut stmt = tx
                .prepare(
                    "INSERT INTO term_counts(account, mailbox, term, df)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(account, mailbox, term) DO UPDATE SET df = excluded.df",
                )
                .ok()?;

            for (term, df) in counts {
                stmt.execute(params![account, mailbox, term, *df as i64])
                    .ok()?;
            }
        }
        tx.commit().ok()?;
        Some(())
    }

    /// Writes the narrower set of terms one message displays, replacing
    /// whatever it displayed before.
    ///
    /// The set a reader cannot work out from a term itself: an address
    /// header naming `radovan.vykopal` says the same name a body would, and
    /// only what wrote it tells which of them the message *says*. Whoever
    /// indexes the message is what knows it, so it is written down here
    /// rather than guessed from the term when a result is drawn.
    pub fn write_display_terms(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
        terms: &[String],
    ) -> Option<()> {
        let tx = self.conn.unchecked_transaction().ok()?;
        {
            tx.execute(
                "DELETE FROM display_terms
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4",
                params![account, mailbox, uidvalidity as i64, uid as i64],
            )
            .ok()?;

            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO display_terms(account, mailbox, uidvalidity, uid, term)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .ok()?;

            for term in terms {
                stmt.execute(params![
                    account,
                    mailbox,
                    uidvalidity as i64,
                    uid as i64,
                    term
                ])
                .ok()?;
            }
        }
        tx.commit().ok()?;
        Some(())
    }

    /// The terms the messages of `uids` display, keyed by the UID that
    /// carries them and empty for a UID displaying none.
    ///
    /// A mailbox the cache never indexed answers empty rather than failing,
    /// and a UID the cache no longer holds is simply absent: what a listing
    /// decorates itself with is what it finds.
    pub fn read_display_terms(
        &self,
        account: &str,
        mailbox: &str,
        uids: &[u32],
    ) -> HashMap<u32, Vec<String>> {
        let mut terms: HashMap<u32, Vec<String>> = HashMap::new();
        if uids.is_empty() {
            return terms;
        }

        let Some(state) = self.mailbox_state(account, mailbox) else {
            return terms;
        };

        let Ok(mut stmt) = self.conn.prepare(
            "SELECT term FROM display_terms
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4
             ORDER BY term",
        ) else {
            return terms;
        };

        for uid in uids {
            let Ok(rows) = stmt.query_map(
                params![account, mailbox, state.uidvalidity as i64, *uid as i64],
                |r| r.get::<_, String>(0),
            ) else {
                continue;
            };

            let found: Vec<String> = rows.filter_map(|row| row.ok()).collect();
            if !found.is_empty() {
                terms.insert(*uid, found);
            }
        }

        terms
    }

    /// Writes the `References` chain one message carries, in the order the
    /// header lists it, replacing whatever it carried before.
    ///
    /// The rows of that message go first: the chain is derived state, and one
    /// a message no longer carries must not go on lying in the table.
    pub fn write_message_refs(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
        references: &[String],
    ) -> Option<()> {
        let tx = self.conn.unchecked_transaction().ok()?;
        {
            tx.execute(
                "DELETE FROM message_refs
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4",
                params![account, mailbox, uidvalidity as i64, uid as i64],
            )
            .ok()?;

            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO message_refs(account, mailbox, uidvalidity, uid, reference)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .ok()?;

            for reference in references {
                stmt.execute(params![
                    account,
                    mailbox,
                    uidvalidity as i64,
                    uid as i64,
                    reference
                ])
                .ok()?;
            }
        }
        tx.commit().ok()?;
        Some(())
    }

    /// The `References` chain one cached message carries.
    ///
    /// Read back in the order the header listed the ids, a chain being the
    /// line it draws from a message to its oldest ancestor rather than a set
    /// of parents.
    pub fn read_message_refs(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
    ) -> Vec<String> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT reference FROM message_refs
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4
             ORDER BY rowid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(
            params![account, mailbox, uidvalidity as i64, uid as i64],
            |r| r.get::<_, String>(0),
        ) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// Every message of `mailbox` as a thread is drawn from it: the row the
    /// message sits in, and the message itself, its chain read beside its
    /// envelope.
    ///
    /// One query per mailbox rather than one per message, the join being
    /// what makes a message and its chain arrive together. A message
    /// carrying no `References:` appears once, its chain having no row.
    pub fn read_thread_messages(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> Vec<(u32, Message)> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT m.uid, m.message_id, m.fingerprint, m.envelope, r.reference
             FROM messages m
             LEFT JOIN message_refs r
                 ON r.account = m.account AND r.mailbox = m.mailbox
                AND r.uidvalidity = m.uidvalidity AND r.uid = m.uid
             WHERE m.account = ?1 AND m.mailbox = ?2 COLLATE NOCASE AND m.uidvalidity = ?3
             ORDER BY m.uid, r.rowid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uidvalidity as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u32,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        }) else {
            return Vec::new();
        };

        let mut messages: Vec<(u32, Message)> = Vec::new();

        for row in rows.filter_map(|row| row.ok()) {
            let (uid, message_id, fingerprint, envelope, reference) = row;

            // A row whose envelope no longer deserialises is skipped rather
            // than failing the pass: one bad row must not cost the tree.
            let Some(envelope) = serde_json::from_str::<Envelope>(&envelope).ok() else {
                continue;
            };

            // NOTE: a message is the node its `Message-ID` names, or, where
            // it carries none, the fingerprint kept of it.
            let id = message_id.unwrap_or(fingerprint);

            match messages.last_mut() {
                Some((last, message)) if *last == uid => {
                    message.references.extend(reference);
                }
                _ => messages.push((
                    uid,
                    Message {
                        id,
                        references: reference.into_iter().collect(),
                        in_reply_to: envelope.in_reply_to.clone(),
                        subject: envelope.subject.clone(),
                        date: envelope.date,
                    },
                )),
            }
        }

        messages
    }

    /// The conversation every cached message of `mailbox` sits in, keyed by
    /// UID, which is what a search shows and orders by.
    ///
    /// The rows of the `UIDVALIDITY` the mailbox is at, and no others: a
    /// message the cache holds under two of them is two rows, and only the
    /// one its messages were written under places it.
    pub fn read_threads(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
    ) -> HashMap<u32, Thread> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT uid, thread_id, parent_id, depth FROM threads
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3",
        ) else {
            return HashMap::new();
        };

        let Ok(rows) = stmt.query_map(params![account, mailbox, uidvalidity as i64], |r| {
            Ok((
                r.get::<_, i64>(0)? as u32,
                Thread {
                    id: r.get::<_, String>(1)?,
                    parent: r.get::<_, Option<String>>(2)?,
                    depth: r.get::<_, i64>(3)? as u32,
                },
            ))
        }) else {
            return HashMap::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// Records where one cached message sits in the account's forest.
    ///
    /// An upsert, never a delete: the mapping only ever gains members, and a
    /// message the cache stopped holding keeps the place it had.
    pub fn write_thread(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
        thread: &Thread,
    ) -> Option<()> {
        self.conn
            .execute(
                "INSERT INTO threads(account, mailbox, uidvalidity, uid, thread_id, parent_id, depth)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(account, mailbox, uidvalidity, uid) DO UPDATE SET
                     thread_id = excluded.thread_id,
                     parent_id = excluded.parent_id,
                     depth = excluded.depth",
                params![
                    account,
                    mailbox,
                    uidvalidity as i64,
                    uid as i64,
                    thread.id,
                    thread.parent,
                    thread.depth as i64,
                ],
            )
            .ok()?;
        Some(())
    }

    /// Adds to the document frequency of each term, creating the row when absent.
    ///
    /// What an arrival needs: the terms a new message says are the only ones
    /// whose df moves, so the folder's counts are bumped rather than recounted.
    pub fn bump_term_counts(
        &self,
        account: &str,
        mailbox: &str,
        added: &[(String, u32)],
    ) -> Option<()> {
        if added.is_empty() {
            return Some(());
        }

        let tx = self.conn.unchecked_transaction().ok()?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO term_counts(account, mailbox, term, df)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(account, mailbox, term) DO UPDATE SET df = df + excluded.df",
                )
                .ok()?;

            for (term, n) in added {
                stmt.execute(params![account, mailbox, term, *n as i64])
                    .ok()?;
            }
        }
        tx.commit().ok()?;
        Some(())
    }

    /// How many messages of `mailbox` hold `term`, `None` when the cache
    /// never counted it.
    pub fn read_term_df(&self, account: &str, mailbox: &str, term: &str) -> Option<u32> {
        self.conn
            .query_row(
                "SELECT df FROM term_counts
                 WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND term = ?3",
                params![account, mailbox, term],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|df| df as u32)
    }

    /// The terms one cached message carries, in alphabetical order.
    pub fn read_message_terms(
        &self,
        account: &str,
        mailbox: &str,
        uidvalidity: u32,
        uid: u32,
    ) -> Vec<String> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT term FROM terms
             WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND uidvalidity = ?3 AND uid = ?4
             ORDER BY term",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(
            params![account, mailbox, uidvalidity as i64, uid as i64],
            |r| r.get::<_, String>(0),
        ) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// Every cached message holding `term`: the index read backwards.
    ///
    /// The `UIDVALIDITY` a UID was issued under is not part of the answer
    /// because it does not have to be: a mailbox whose `UIDVALIDITY` changed
    /// has its terms dropped with its messages, so what is found here
    /// belongs to the mailbox the cache holds now.
    ///
    /// The rarity of the term is not part of it either, a count belonging to
    /// one mailbox rather than to the account: whoever needs it asks
    /// [`Self::read_term_df`] for the mailbox at hand.
    pub fn find_term(&self, account: &str, term: &str) -> Vec<(String, u32)> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT mailbox, uid FROM terms
             WHERE account = ?1 AND term = ?2
             ORDER BY mailbox, uid",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, term], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u32))
        }) else {
            return Vec::new();
        };

        rows.filter_map(|row| row.ok()).collect()
    }

    /// The envelope of every cached message of the account, whichever
    /// mailbox holds it.
    ///
    /// What a sender's counts are read from. The `raw` column is not read
    /// and not wanted: a machine is recognised by how many messages it wrote
    /// about how few things, which an envelope says on its own — and a body
    /// is the very thing such a pass is deciding not to fetch.
    ///
    /// A message the cache holds in two mailboxes counts twice, which is
    /// what the mail did.
    pub fn read_account_envelopes(&self, account: &str) -> Vec<Envelope> {
        let Ok(mut stmt) = self
            .conn
            .prepare("SELECT envelope FROM messages WHERE account = ?1")
        else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };

        // A row whose envelope no longer deserialises is skipped rather than
        // failing the count: one bad row must not cost the answer.
        rows.filter_map(|row| row.ok())
            .filter_map(|envelope| serde_json::from_str(&envelope).ok())
            .collect()
    }

    /// Writes how many messages a sender wrote and how many distinct
    /// subjects it wrote them about.
    ///
    /// The counts are the account's own, over every mailbox its cache holds:
    /// the same machine writing to `INBOX` and to `Sent` is one machine, and
    /// a folder at a time would read a newsletter as a person's mail.
    pub fn write_bulk_sender(
        &self,
        account: &str,
        sender: &str,
        messages: u32,
        subjects: u32,
    ) -> Option<()> {
        self.conn
            .execute(
                "INSERT INTO bulk_senders(account, sender, messages, subjects)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account, sender) DO UPDATE SET
                     messages = excluded.messages,
                     subjects = excluded.subjects",
                params![account, sender, messages as i64, subjects as i64],
            )
            .ok()?;
        Some(())
    }

    /// Whether a sender is bulk.
    ///
    /// A sender the cache never counted, and one whose subjects it counted
    /// none of, is not bulk: the counts are read off the mail itself, and an
    /// absence says nothing about it.
    pub fn is_bulk_sender(&self, account: &str, sender: &str) -> bool {
        self.conn
            .query_row(
                "SELECT messages, subjects FROM bulk_senders
                 WHERE account = ?1 AND sender = ?2",
                params![account, sender],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .ok()
            .flatten()
            .is_some_and(|(messages, subjects)| is_bulk(messages as u32, subjects as u32))
    }
}

/// Whether two counts are those of a bulk sender.
///
/// A sender repeating a few subjects over many messages is a machine, where
/// a person writing as many messages writes them about as many things. The
/// ten is [`BULK_RATIO`], and a sender whose subjects were counted none of
/// is not bulk.
pub(crate) fn is_bulk(_messages: u32, _subjects: u32) -> bool {
    // NOTE: suspended. The verdict was costing more than it saved: it withheld
    // the body of mail from a real person replying ten times in one thread, and
    // an ITSM ticket per subject read as a machine's, so a trade that was meant
    // to keep the index small was keeping it incomplete instead. A search that
    // silently misses is the failure this tool exists to avoid — space is not.
    //
    // The counts stay in `bulk_senders`, so the verdict can be turned back on
    // without a pass over the mail; only the answer is withheld.
    let _ = (BULK_RATIO,);
    false
}

/// The fallback identity of a message: what distinguishes it when it carries
/// no `Message-ID`, which bulk mail routinely does not.
///
/// `(date, from, subject, size)` is not unique in principle — two identical
/// newsletters differ only by their `Date:` header, and that is enough — but
/// it is stable across a `UIDVALIDITY` change, which is what it is for.
pub fn fingerprint(envelope: &Envelope) -> String {
    let from = envelope
        .from
        .first()
        .map(|a| format!("{} <{}>", a.name.as_deref().unwrap_or(""), a.email))
        .unwrap_or_default();
    let date = envelope.date.map(|d| d.to_rfc3339()).unwrap_or_default();

    // Standard-library hashing, so the cache pulls no hashing crate of its
    // own; `Address` and the primitives all implement `Hash`.
    let mut hasher = DefaultHasher::new();
    date.hash(&mut hasher);
    from.hash(&mut hasher);
    envelope.subject.hash(&mut hasher);
    envelope.size.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// A file name an account name can be: an account is an arbitrary TOML key,
/// a file name is not.
pub(crate) fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::{address::Address, flag::Flag};
    use chrono::DateTime;
    use std::collections::BTreeSet;

    fn envelope(id: &str, subject: &str) -> Envelope {
        Envelope {
            id: id.into(),
            message_id: Some(format!("<{id}@example.org>")),
            in_reply_to: Vec::new(),
            flags: BTreeSet::<Flag>::new(),
            subject: subject.into(),
            from: vec![Address {
                name: Some("Alice".into()),
                email: "alice@example.org".into(),
            }],
            to: Vec::new(),
            date: DateTime::parse_from_rfc3339("2026-10-09T10:00:00+08:00").ok(),
            size: 1234,
            has_attachment: None,
            thread: None,
        }
    }

    fn cache() -> (tempfile::TempDir, ImapCache) {
        let dir = tempfile::tempdir().unwrap();
        let cache = ImapCache::open(dir.path(), "test").unwrap();
        (dir, cache)
    }

    /// One envelope dated `date`, read back under `uid`.
    fn dated(uid: u32, date: &str) -> Envelope {
        Envelope {
            date: DateTime::parse_from_rfc3339(date).ok(),
            ..envelope(&uid.to_string(), "hi")
        }
    }

    /// One cached message whose body is left out and which nothing has
    /// referenced yet.
    fn cached(uid: u32, date: &str) -> CachedMessage {
        CachedMessage {
            uid,
            message_id: Some(format!("<{uid}@example.org>")),
            fingerprint: format!("f{uid}"),
            envelope: dated(uid, date),
            raw: None,
            referenced_at: None,
        }
    }

    /// A body written the way a cache file of an earlier build holds one:
    /// the bytes, and no marker — which is what the span falls back to the
    /// envelope's `Date:` for.
    fn write_body_without_a_marker(cache: &ImapCache, uid: u32, raw: &[u8]) {
        cache
            .conn
            .execute(
                "UPDATE messages SET raw = ?1, referenced_at = NULL
                 WHERE account = 'test' AND mailbox = 'Inbox' AND uidvalidity = 1 AND uid = ?2",
                params![raw, uid as i64],
            )
            .unwrap();
    }

    #[test]
    fn round_trips_envelopes() {
        let (_dir, cache) = cache();
        let messages = vec![CachedMessage {
            uid: 42,
            message_id: Some("<42@example.org>".into()),
            fingerprint: "fp".into(),
            envelope: envelope("42", "工资详情"),
            raw: None,
            referenced_at: None,
        }];
        cache
            .upsert_envelopes("test", "Inbox", 1, &messages)
            .unwrap();

        let read = cache.read_envelopes("test", "Inbox", 1);
        assert_eq!(read.len(), 1);
        // The point of the whole exercise: a CJK subject survives the round
        // trip, so a CJK needle can be matched against it later.
        assert_eq!(read[0].envelope.subject, "工资详情");
        assert_eq!(read[0].uid, 42);
    }

    #[test]
    fn a_different_uidvalidity_is_a_different_mailbox() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[CachedMessage {
                    uid: 1,
                    message_id: None,
                    fingerprint: "a".into(),
                    envelope: envelope("1", "old"),
                    raw: None,
                    referenced_at: None,
                }],
            )
            .unwrap();
        // The rows of a superseded UIDVALIDITY must not answer for the new one.
        assert!(cache.read_envelopes("test", "Inbox", 2).is_empty());
    }

    #[test]
    fn round_trips_state_and_cursor() {
        let (_dir, cache) = cache();
        assert!(cache.mailbox_state("test", "Inbox").is_none());
        cache
            .set_mailbox_state(
                "test",
                "Inbox",
                &MailboxState {
                    uidvalidity: 7,
                    uidnext: 100,
                    max_pulled_uid: 99,
                    complete: true,
                },
            )
            .unwrap();
        let state = cache.mailbox_state("test", "Inbox").unwrap();
        assert_eq!(state.uidvalidity, 7);
        assert_eq!(state.max_pulled_uid, 99);
        assert!(state.complete);
    }

    #[test]
    fn a_body_past_the_span_is_dropped_and_the_envelope_stays() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[
                    cached(1, "2020-01-01T00:00:00+00:00"),
                    cached(2, "2026-10-01T00:00:00+00:00"),
                ],
            )
            .unwrap();

        // The bodies of a cache written before anything recorded a
        // reference: their `Date:` decides, which is what the span was
        // applied by before the marker existed.
        for uid in [1u32, 2] {
            write_body_without_a_marker(&cache, uid, b"Subject: hi\r\n\r\nbody");
        }

        // Two years back from now: the body past the span goes, the one
        // inside it stays.
        assert_eq!(cache.prune_bodies("test", 730, Some(365)), 1);

        let read = cache.read_envelopes("test", "Inbox", 1);
        assert!(
            read[0].raw.is_none(),
            "a body past the span should be dropped"
        );
        assert!(
            read[1].raw.is_some(),
            "a body inside the span should be kept"
        );
    }

    #[test]
    fn a_body_referenced_since_is_kept_however_old_the_mail_is() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[cached(1, "2020-01-01T00:00:00+00:00")],
            )
            .unwrap();
        write_body_without_a_marker(&cache, 1, b"Subject: hi\r\n\r\nbody");

        // The span is applied to the last reference and not to the mail's
        // age: a message searched again is a message whose body is needed
        // again, however old it is.
        assert_eq!(cache.touch_messages("test", "Inbox", 1, &[1]), 1);
        assert_eq!(cache.prune_bodies("test", 730, Some(365)), 0);
        assert!(cache.read_envelopes("test", "Inbox", 1)[0].raw.is_some());
    }

    #[test]
    fn a_downloaded_body_is_a_reference() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[cached(1, "2020-01-01T00:00:00+00:00")],
            )
            .unwrap();
        assert!(
            cache.read_envelopes("test", "Inbox", 1)[0]
                .referenced_at
                .is_none(),
            "an envelope alone references nothing",
        );

        cache
            .write_raw("test", "Inbox", 1, 1, b"Subject: hi\r\n\r\nbody")
            .unwrap();
        assert!(
            cache.read_envelopes("test", "Inbox", 1)[0]
                .referenced_at
                .is_some(),
            "a body written into the cache references the message it came from",
        );
    }

    #[test]
    fn a_marker_is_only_ever_moved_forward() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[cached(1, "2026-10-01T00:00:00+00:00")],
            )
            .unwrap();

        // A marker ahead of the clock, as a reference recorded before the
        // clock went backwards leaves one.
        let ahead = Utc::now().timestamp() + 3600;
        cache
            .conn
            .execute("UPDATE messages SET referenced_at = ?1", params![ahead])
            .unwrap();

        assert_eq!(cache.touch_messages("test", "Inbox", 1, &[1]), 1);
        assert_eq!(
            cache.read_envelopes("test", "Inbox", 1)[0].referenced_at,
            Some(ahead),
            "a reference never moves a marker back",
        );
    }

    #[test]
    fn a_forget_asked_for_by_hand_is_not_throttled() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[
                    cached(1, "2020-01-01T00:00:00+00:00"),
                    cached(2, "2020-01-02T00:00:00+00:00"),
                ],
            )
            .unwrap();
        for uid in [1u32, 2] {
            write_body_without_a_marker(&cache, uid, b"Subject: hi\r\n\r\nbody");
        }

        // The automatic prune runs once a day: a second call in the same day
        // finds the throttle rather than the bodies.
        assert_eq!(cache.prune_bodies("test", 730, Some(365)), 2);
        assert_eq!(cache.prune_bodies("test", 730, Some(365)), 0);

        // A forget asked for by hand runs when it is asked, however recently
        // the automatic pass ran.
        for uid in [1u32, 2] {
            write_body_without_a_marker(&cache, uid, b"Subject: hi\r\n\r\nbody");
        }
        assert_eq!(cache.forget_idle_bodies("test", 730, Some(365)), 2);

        // And it is no throttle of its own: asking again drops what the
        // second call finds idle.
        write_body_without_a_marker(&cache, 1, b"Subject: hi\r\n\r\nbody");
        assert_eq!(cache.forget_idle_bodies("test", 730, Some(365)), 1);
    }

    /// Leaves a cache file the way an earlier build wrote one: the rows are
    /// there, the column recording a reference is not.
    fn drop_the_marker_column(cache: &ImapCache) {
        // The scan index carries the marker column, and a file that never had
        // the column never had the index either: an earlier build wrote
        // neither, so both go.
        cache
            .conn
            .execute_batch(
                "DROP INDEX IF EXISTS idx_messages_envelope_scan;
                 ALTER TABLE messages DROP COLUMN referenced_at;",
            )
            .unwrap();
    }

    #[test]
    fn a_file_gaining_the_marker_column_has_its_rows_backfilled() {
        let dir = tempfile::tempdir().unwrap();

        // A file an earlier build wrote: an old mail, a body, and no column
        // to have recorded a reference in.
        {
            let cache = ImapCache::open(dir.path(), "test").unwrap();
            cache
                .upsert_envelopes(
                    "test",
                    "Inbox",
                    1,
                    &[cached(1, "2020-01-01T00:00:00+00:00")],
                )
                .unwrap();
            write_body_without_a_marker(&cache, 1, b"Subject: hi\r\n\r\nbody");
            drop_the_marker_column(&cache);
        }

        let cache = ImapCache::open(dir.path(), "test").unwrap();
        let read = cache.read_envelopes("test", "Inbox", 1);
        assert_eq!(read.len(), 1, "the rows a migration must not cost");
        assert!(
            read[0].referenced_at.is_some(),
            "the migration is the reference its rows are given",
        );

        // The point of the backfill: a cache whose mail is six years old is
        // not read as one whose every body was referenced when the mail was
        // written, and keeps them for a span from the day it was upgraded.
        assert_eq!(cache.prune_bodies("test", 30, Some(365)), 0);
        assert!(
            cache.read_envelopes("test", "Inbox", 1)[0].raw.is_some(),
            "an upgraded file is granted one span before its bodies go",
        );

        assert_eq!(cache.touch_messages("test", "Inbox", 1, &[1]), 1);
    }

    #[test]
    fn the_backfill_happens_once() {
        let dir = tempfile::tempdir().unwrap();

        {
            let cache = ImapCache::open(dir.path(), "test").unwrap();
            cache
                .upsert_envelopes(
                    "test",
                    "Inbox",
                    1,
                    &[
                        cached(1, "2020-01-01T00:00:00+00:00"),
                        cached(2, "2020-01-02T00:00:00+00:00"),
                    ],
                )
                .unwrap();
            drop_the_marker_column(&cache);
        }

        let cache = ImapCache::open(dir.path(), "test").unwrap();
        assert!(
            cache
                .read_envelopes("test", "Inbox", 1)
                .iter()
                .all(|m| m.referenced_at.is_some()),
            "the open that adds the column fills every row",
        );

        // One row left unmarked while the column is there, which is what a
        // file the marker was introduced in holds for a message nothing has
        // read since.
        cache
            .conn
            .execute("UPDATE messages SET referenced_at = NULL WHERE uid = 1", [])
            .unwrap();
        drop(cache);

        // The second open finds the column and fills nothing: the fill
        // belongs to the addition of the column, not to every open of the
        // file, or no row would ever reach the span the fallback measures.
        let reopened = ImapCache::open(dir.path(), "test").unwrap();
        let read = reopened.read_envelopes("test", "Inbox", 1);
        assert_eq!(
            read[0].referenced_at, None,
            "a marker cleared after the migration is not filled again",
        );
        assert!(
            read[1].referenced_at.is_some(),
            "and the row the migration wrote keeps its marker",
        );
    }

    #[test]
    fn the_backfill_walks_every_row_in_batches() {
        let dir = tempfile::tempdir().unwrap();
        const ROWS: u32 = 1200;
        assert!(
            ROWS as usize > 2 * ImapCache::BACKFILL_BATCH,
            "the file has to be wider than the batch it is written in",
        );

        {
            let cache = ImapCache::open(dir.path(), "test").unwrap();
            let messages: Vec<CachedMessage> = (1..=ROWS)
                .map(|uid| cached(uid, "2020-01-01T00:00:00+00:00"))
                .collect();
            cache
                .upsert_envelopes("test", "Inbox", 1, &messages)
                .unwrap();
            cache
                .conn
                .execute("UPDATE messages SET raw = ?1", params![b"body".as_slice()])
                .unwrap();
            drop_the_marker_column(&cache);
        }

        let cache = ImapCache::open(dir.path(), "test").unwrap();
        let read = cache.read_envelopes("test", "Inbox", 1);
        assert_eq!(read.len(), ROWS as usize);
        assert!(
            read.iter().all(|m| m.referenced_at.is_some()),
            "every row of every batch is written, the last one included",
        );
        assert_eq!(
            cache.prune_bodies("test", 30, Some(365)),
            0,
            "and the whole file is inside the span it was granted",
        );
    }

    #[test]
    fn raw_is_written_after_the_envelope() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[CachedMessage {
                    uid: 5,
                    message_id: None,
                    fingerprint: "f".into(),
                    envelope: envelope("5", "hi"),
                    raw: None,
                    referenced_at: None,
                }],
            )
            .unwrap();
        assert!(cache.read_envelopes("test", "Inbox", 1)[0].raw.is_none());
        cache
            .write_raw("test", "Inbox", 1, 5, b"Subject: hi\r\n\r\nbody")
            .unwrap();
        assert_eq!(
            cache.read_envelopes("test", "Inbox", 1)[0].raw.as_deref(),
            Some(&b"Subject: hi\r\n\r\nbody"[..])
        );
    }

    #[test]
    fn dropping_a_mailbox_drops_its_rows() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[CachedMessage {
                    uid: 1,
                    message_id: None,
                    fingerprint: "f".into(),
                    envelope: envelope("1", "x"),
                    raw: None,
                    referenced_at: None,
                }],
            )
            .unwrap();
        cache.drop_mailbox("test", "Inbox").unwrap();
        assert!(cache.read_envelopes("test", "Inbox", 1).is_empty());
        assert!(cache.mailbox_state("test", "Inbox").is_none());
    }

    #[test]
    fn terms_are_read_the_way_a_message_is_written() {
        let (_dir, cache) = cache();
        cache
            .write_terms(
                "test",
                "Inbox",
                1,
                42,
                &["hwadm".into(), "inc885304".into()],
            )
            .unwrap();

        // A message's own terms, in order, and nothing of another message's.
        assert_eq!(
            cache.read_message_terms("test", "Inbox", 1, 42),
            ["hwadm", "inc885304"]
        );
        assert!(cache.read_message_terms("test", "Inbox", 1, 43).is_empty());
        assert!(
            cache.read_message_terms("test", "Inbox", 2, 42).is_empty(),
            "another UIDVALIDITY is another mailbox",
        );
    }

    #[test]
    fn a_term_is_read_backwards_from_the_messages_holding_it() {
        let (_dir, cache) = cache();
        cache
            .write_terms("test", "Inbox", 1, 42, &["hwadm".into()])
            .unwrap();
        cache
            .write_terms("test", "Sent", 1, 7, &["hwadm".into()])
            .unwrap();
        cache
            .write_terms("test", "Inbox", 1, 43, &["other".into()])
            .unwrap();

        assert_eq!(
            cache.find_term("test", "hwadm"),
            [("Inbox".to_string(), 42), ("Sent".to_string(), 7)]
        );
        assert!(cache.find_term("test", "nothing").is_empty());
    }

    #[test]
    fn rewriting_a_message_replaces_its_terms() {
        let (_dir, cache) = cache();
        cache
            .write_terms("test", "Inbox", 1, 42, &["old".into(), "kept".into()])
            .unwrap();
        cache
            .write_terms("test", "Inbox", 1, 42, &["kept".into()])
            .unwrap();

        // A term the body no longer says is not left lying in the index.
        assert_eq!(cache.read_message_terms("test", "Inbox", 1, 42), ["kept"]);
    }

    #[test]
    fn the_terms_a_result_displays_are_read_back() {
        let (_dir, cache) = cache();
        cache
            .write_display_terms("test", "Inbox", 1, 42, &["hwadm".into()])
            .unwrap();
        cache
            .write_display_terms("test", "Inbox", 1, 43, &["other".into()])
            .unwrap();

        // A mailbox the cache never recorded a state for answers nothing,
        // which is what a listing decorates itself with: what it finds.
        assert!(cache.read_display_terms("test", "Inbox", &[42]).is_empty());

        cache
            .set_mailbox_state(
                "test",
                "Inbox",
                &MailboxState {
                    uidvalidity: 1,
                    uidnext: 3,
                    max_pulled_uid: 2,
                    complete: true,
                },
            )
            .unwrap();

        let terms = cache.read_display_terms("test", "Inbox", &[42, 43, 99]);
        assert_eq!(terms.get(&42), Some(&vec!["hwadm".to_string()]));
        assert_eq!(terms.get(&43), Some(&vec!["other".to_string()]));
        assert_eq!(terms.get(&99), None, "a UID the cache never indexed");

        // A message rewritten displays what it says now, and a dropped
        // mailbox displays nothing at all.
        cache
            .write_display_terms("test", "Inbox", 1, 42, &["kept".into()])
            .unwrap();
        assert_eq!(
            cache.read_display_terms("test", "Inbox", &[42]).get(&42),
            Some(&vec!["kept".to_string()])
        );

        cache.drop_terms("test", "Inbox").unwrap();
        assert!(
            cache
                .read_display_terms("test", "Inbox", &[42, 43])
                .is_empty()
        );
    }

    #[test]
    fn the_count_a_term_was_kept_by_is_read_back() {
        let (_dir, cache) = cache();
        assert_eq!(cache.read_term_df("test", "Inbox", "hwadm"), None);

        cache
            .write_term_counts(
                "test",
                "Inbox",
                &[("hwadm".into(), 3), ("inc885304".into(), 1)],
            )
            .unwrap();

        assert_eq!(cache.read_term_df("test", "Inbox", "hwadm"), Some(3));
        assert_eq!(cache.read_term_df("test", "Inbox", "inc885304"), Some(1));
        assert_eq!(cache.read_term_df("test", "Inbox", "the"), None);

        // A count is a property of the mailbox it was counted in, so what
        // one says about a term another says nothing about.
        assert_eq!(cache.read_term_df("test", "Sent", "hwadm"), None);

        cache
            .write_term_counts("test", "Sent", &[("hwadm".into(), 40)])
            .unwrap();

        assert_eq!(cache.read_term_df("test", "Inbox", "hwadm"), Some(3));
        assert_eq!(cache.read_term_df("test", "Sent", "hwadm"), Some(40));
    }

    #[test]
    #[ignore = "the bulk verdict is suspended; these assert the old one"]
    fn a_sender_repeating_a_few_subjects_is_bulk() {
        let (_dir, cache) = cache();
        let robot = "Robot <robot@example.org>";

        // Ten messages about one subject divide by ten, which is the mark.
        cache.write_bulk_sender("test", robot, 10, 1).unwrap();
        assert!(cache.is_bulk_sender("test", robot));

        // Nine do not.
        cache.write_bulk_sender("test", robot, 9, 1).unwrap();
        assert!(!cache.is_bulk_sender("test", robot));

        // A person writing as many messages writes them about as many
        // things.
        cache
            .write_bulk_sender("test", "Alice <alice@example.org>", 200, 190)
            .unwrap();
        assert!(!cache.is_bulk_sender("test", "Alice <alice@example.org>"));

        // A sender the cache never counted is not bulk, and neither is one
        // whose subjects it counted none of.
        assert!(!cache.is_bulk_sender("test", "Nobody <nobody@example.org>"));
        cache.write_bulk_sender("test", robot, 100, 0).unwrap();
        assert!(!cache.is_bulk_sender("test", robot));
    }

    #[test]
    fn a_mailboxs_counts_are_rewritten_whole() {
        let (_dir, cache) = cache();
        cache
            .write_term_counts("test", "Inbox", &[("hwadm".into(), 3), ("the".into(), 900)])
            .unwrap();
        cache
            .write_term_counts("test", "Inbox", &[("hwadm".into(), 4)])
            .unwrap();

        assert_eq!(cache.read_term_df("test", "Inbox", "hwadm"), Some(4));
        // A token the mailbox no longer says keeps no count at all.
        assert_eq!(cache.read_term_df("test", "Inbox", "the"), None);
    }

    #[test]
    fn terms_go_where_the_messages_they_were_read_from_go() {
        let (_dir, cache) = cache();
        cache
            .write_terms("test", "Inbox", 1, 42, &["hwadm".into()])
            .unwrap();
        cache
            .write_terms("test", "Sent", 1, 7, &["hwadm".into()])
            .unwrap();
        cache
            .write_term_counts("test", "Inbox", &[("hwadm".into(), 2)])
            .unwrap();
        cache
            .write_term_counts("test", "Sent", &[("hwadm".into(), 5)])
            .unwrap();

        cache.drop_terms("test", "Inbox").unwrap();
        assert!(cache.read_message_terms("test", "Inbox", 1, 42).is_empty());
        assert_eq!(cache.read_message_terms("test", "Sent", 1, 7), ["hwadm"]);
        // The counts go with the terms they were read by.
        assert_eq!(cache.read_term_df("test", "Inbox", "hwadm"), None);
        assert_eq!(cache.read_term_df("test", "Sent", "hwadm"), Some(5));

        // A dropped mailbox drops its terms with its rows.
        cache.drop_mailbox("test", "Sent").unwrap();
        assert!(cache.find_term("test", "hwadm").is_empty());
        assert_eq!(cache.read_term_df("test", "Sent", "hwadm"), None);
    }

    #[test]
    fn message_ids_are_listed_for_re_pairing() {
        let (_dir, cache) = cache();
        cache
            .upsert_envelopes(
                "test",
                "Inbox",
                1,
                &[
                    CachedMessage {
                        uid: 1,
                        message_id: Some("<a@x>".into()),
                        fingerprint: "f1".into(),
                        envelope: envelope("1", "a"),
                        raw: None,
                        referenced_at: None,
                    },
                    CachedMessage {
                        uid: 2,
                        message_id: None,
                        fingerprint: "f2".into(),
                        envelope: envelope("2", "b"),
                        raw: None,
                        referenced_at: None,
                    },
                ],
            )
            .unwrap();
        let ids = cache.message_ids("test", "Inbox", 1);
        assert_eq!(ids, vec![(1u32, "<a@x>".to_string())]);
    }

    #[test]
    fn the_chain_a_message_carries_is_read_back_in_order() {
        let (_dir, cache) = cache();
        cache
            .write_message_refs(
                "test",
                "Inbox",
                1,
                42,
                &["a@x.org".into(), "b@x.org".into(), "c@x.org".into()],
            )
            .unwrap();

        assert_eq!(
            cache.read_message_refs("test", "Inbox", 1, 42),
            ["a@x.org", "b@x.org", "c@x.org"],
            "the chain is the line it draws, not a set of parents",
        );
        assert!(cache.read_message_refs("test", "Inbox", 1, 43).is_empty());
        assert!(
            cache.read_message_refs("test", "Inbox", 2, 42).is_empty(),
            "another UIDVALIDITY is another message",
        );

        // A message rewritten carries the chain it says now, and a mailbox
        // dropped carries none.
        cache
            .write_message_refs("test", "Inbox", 1, 42, &["b@x.org".into()])
            .unwrap();
        assert_eq!(cache.read_message_refs("test", "Inbox", 1, 42), ["b@x.org"]);

        cache.drop_mailbox("test", "Inbox").unwrap();
        assert!(cache.read_message_refs("test", "Inbox", 1, 42).is_empty());
    }

    #[test]
    fn the_mailboxes_the_cache_holds_are_listed_with_their_state() {
        let (_dir, cache) = cache();
        assert!(cache.mailbox_states("test").is_empty());

        cache
            .set_mailbox_state(
                "test",
                "Inbox",
                &MailboxState {
                    uidvalidity: 7,
                    uidnext: 100,
                    max_pulled_uid: 40,
                    complete: false,
                },
            )
            .unwrap();
        cache
            .set_mailbox_state(
                "test",
                "Sent",
                &MailboxState {
                    uidvalidity: 8,
                    uidnext: 12,
                    max_pulled_uid: 11,
                    complete: true,
                },
            )
            .unwrap();

        let states = cache.mailbox_states("test");
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].0, "Inbox");
        assert_eq!(states[0].1.uidvalidity, 7);
        assert!(!states[0].1.complete);
        assert_eq!(states[1].0, "Sent");
        assert!(states[1].1.complete);
    }

    #[test]
    fn a_sanitized_account_name_is_a_file_name() {
        assert_eq!(sanitize("work/2026"), "work_2026");
        assert_eq!(sanitize("softspeed"), "softspeed");
    }
}
