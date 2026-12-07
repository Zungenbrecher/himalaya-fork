//! # Events
//!
//! The one thing a consumer is told: a new message arrived in a folder someone
//! asked to be watched.
//!
//! The log lives in its own file rather than in the account's cache, so that
//! `cache rebuild` — which drops every row of the cache and pulls it again —
//! cannot take the event history with it. A subscriber that was not listening
//! when the mail came is served from here anyway, which is the whole point of
//! persisting it.
//!
//! `kind` is always `mail.new`. A failure, a job's progress and a sync's
//! trouble are not events: a job is read off the `jobs` table through `status`,
//! and a broken sync reaches the command that met it — the sweep's own failures
//! are counted and backed off, never written. A log that carries everything is
//! a log nobody reads for any one thing.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use pimalaya_cli::printer::Printer;
use rusqlite::{Connection, params};

/// The only kind this log carries.
///
/// Kept as a constant rather than an enum with one variant: a consumer switches
/// on a string it reads off the wire, and a second kind would be a decision
/// about the contract rather than a refactor.
pub const MAIL_NEW: &str = "mail.new";

/// How long a writer waits for the other writer before giving up.
///
/// The login process appends while a command reads, and SQLite allows one
/// writer: without a timeout the second one gets `SQLITE_BUSY` as an error
/// rather than a wait.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// One record of a new message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    /// Grows by one per event and is never reused: the handle a consumer holds.
    pub id: i64,
    /// Always `mail.new`. Kept as a string because a consumer reads it off the
    /// wire rather than off this struct.
    pub kind: String,
    pub account: String,
    /// The folder's canonical spelling, as the cache files it. `*` when the
    /// event speaks for the account rather than one folder.
    pub mailbox: String,
    pub uid: u32,
    /// When the event was written, RFC 3339 in the local zone.
    pub at: String,
    /// Reserved for what an arrival cannot say in the other columns. Always
    /// `{}` now that a failed sync is no longer an event; the column stays so
    /// the wire format and the table keep reading logs written before that
    /// change.
    pub payload: String,
}

impl Event {
    /// The line a consumer reads: one JSON object, compact, one per line.
    ///
    /// The payload's members are lifted to the top level rather than nested, so
    /// a consumer reads `mechanism` beside `mailbox` instead of reaching through
    /// a second object it did not have before.
    pub fn to_json_line(&self) -> String {
        let mut out = format!(
            "{{\"id\":{},\"kind\":\"{}\",\"account\":{},\"mailbox\":{},\"uid\":{},\"at\":{}",
            self.id,
            self.kind,
            json_string(&self.account),
            json_string(&self.mailbox),
            self.uid,
            json_string(&self.at),
        );

        let members = self
            .payload
            .trim()
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .unwrap_or("")
            .trim();

        if !members.is_empty() {
            out.push(',');
            out.push_str(members);
        }

        out.push('}');
        out
    }
}

impl crate::config::SinkConfig {
    /// Delivers one event to this consumer.
    ///
    /// Answers the failure rather than raising it: a sink that cannot be reached
    /// is that sink's problem, and a login that stopped delivering to the others
    /// because one script was missing would be a login nobody configures twice.
    pub fn deliver(&self, event: &Event) -> Result<()> {
        use std::io::Write;

        match self {
            Self::Command { exec } => {
                let (program, args) = exec.split_first().ok_or_else(|| {
                    anyhow!("a `command` sink names no program: `exec` takes the program first")
                })?;

                let mut child = std::process::Command::new(program)
                    .args(args)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .with_context(|| format!("cannot run the sink command `{program}`"))?;

                if let Some(stdin) = child.stdin.as_mut() {
                    let line = event.to_json_line();
                    stdin
                        .write_all(line.as_bytes())
                        .and_then(|()| stdin.write_all(b"\n"))
                        .with_context(|| format!("cannot write the event to `{program}`"))?;
                }

                // NOTE: the pipe is dropped before the wait, or a command that
                // reads to the end of its input waits for a close that never
                // comes.
                drop(child.stdin.take());

                let status = child
                    .wait()
                    .with_context(|| format!("`{program}` could not be waited on"))?;

                if !status.success() {
                    anyhow::bail!("`{program}` exited with {status}");
                }
            }
            Self::File { path } => {
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .with_context(|| format!("cannot open the sink file `{path}`"))?;

                writeln!(file, "{}", event.to_json_line())
                    .with_context(|| format!("cannot append to the sink file `{path}`"))?;
            }
        }

        Ok(())
    }
}


/// Quotes a string as a JSON value.
///
/// Hand-rolled rather than pulled from `serde_json`, which this crate does not
/// depend on: the values here are an account name, a mailbox name and an
/// RFC 3339 instant, and every one of them may hold a quote or a backslash —
/// a mailbox name is whatever the server calls it.
fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The event log of every account, one file for the machine.
pub struct EventStore {
    conn: Connection,
    path: PathBuf,
}

impl EventStore {
    /// The file every account's events are written to.
    ///
    /// Beside `service.json`, under the cache root this product already owns.
    pub fn path() -> PathBuf {
        dirs::cache_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("himalaya")
            .join("events.sqlite3")
    }

    /// Opens the log, creating it when absent.
    pub fn open() -> Result<Self> {
        Self::open_at(&Self::path())
    }

    /// Opens the log at a given path, which tests use and nothing else should.
    pub fn open_at(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .with_context(|| format!("cannot create the event log directory {}", dir.display()))?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("cannot open the event log at {}", path.display()))?;

        conn.busy_timeout(BUSY_TIMEOUT)
            .context("cannot set the event log's busy timeout")?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;

            CREATE TABLE IF NOT EXISTS events (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                kind    TEXT    NOT NULL,
                account TEXT    NOT NULL,
                mailbox TEXT    NOT NULL,
                uid     INTEGER NOT NULL,
                at      TEXT    NOT NULL,
                payload TEXT    NOT NULL DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS events_kind ON events(kind, id);
            ",
        )
        .context("cannot create the event log's schema")?;

        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    /// The file this log is kept in.
    pub fn path_of(&self) -> &Path {
        &self.path
    }

    /// Records a new message and answers the id it was given.
    ///
    /// Written before any sink reads it, and in one statement, so an id a
    /// consumer has seen is an id it can come back for.
    pub fn append(&self, account: &str, mailbox: &str, uid: u32, at: &str) -> Result<i64> {
        self.conn
            .execute(
                "INSERT INTO events (kind, account, mailbox, uid, at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![MAIL_NEW, account, mailbox, uid, at],
            )
            .with_context(|| {
                format!("cannot record the arrival of `{mailbox}` uid {uid} in the event log")
            })?;

        Ok(self.conn.last_insert_rowid())
    }

    /// Drops the arrival record of a message that is now read.
    ///
    /// The log carries what someone asked to be told about, not everything that
    /// ever happened: once a message is read it is no longer news, so the record
    /// goes rather than staying for a consumer to be told about it again.
    ///
    /// Matched on the mailbox and the uid, which is what names a message inside
    /// one account; the account column is not part of the key because a uid is
    /// unique inside its mailbox already.
    pub fn forget(&self, mailbox: &str, uid: u32) -> Result<usize> {
        let dropped = self
            .conn
            .execute(
                "DELETE FROM events WHERE mailbox = ?1 COLLATE NOCASE AND uid = ?2",
                params![mailbox, uid],
            )
            .with_context(|| format!("cannot drop the event of `{mailbox}` uid {uid}"))?;

        Ok(dropped)
    }

    /// Every event after the id named, oldest first.
    ///
    /// A consumer names the last id it handled, so a consumer that was not
    /// listening when the change happened is served everything since.
    pub fn since(&self, after: i64, limit: u32) -> Result<Vec<Event>> {
        self.since_kind(after, MAIL_NEW, limit)
    }

    /// Every event of one kind after the id named, oldest first.
    pub fn since_kind(&self, after: i64, kind: &str, limit: u32) -> Result<Vec<Event>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, account, mailbox, uid, at, payload
               FROM events
              WHERE id > ?1 AND kind = ?2
              ORDER BY id ASC
              LIMIT ?3",
        )?;

        let rows = stmt
            .query_map(params![after, kind, limit], |row| {
                Ok(Event {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    account: row.get(2)?,
                    mailbox: row.get(3)?,
                    uid: row.get::<_, i64>(4)? as u32,
                    at: row.get(5)?,
                    payload: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(rows)
    }

    /// Every event of every kind after the id named, oldest first.
    pub fn since_any(&self, after: i64, limit: u32) -> Result<Vec<Event>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, account, mailbox, uid, at, payload
               FROM events
              WHERE id > ?1
              ORDER BY id ASC
              LIMIT ?2",
        )?;

        let rows = stmt
            .query_map(params![after, limit], |row| {
                Ok(Event {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    account: row.get(2)?,
                    mailbox: row.get(3)?,
                    uid: row.get::<_, i64>(4)? as u32,
                    at: row.get(5)?,
                    payload: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(rows)
    }

    /// The newest id the log holds, zero when it is empty.
    pub fn last_id(&self) -> Result<i64> {
        let id = self
            .conn
            .query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |row| {
                row.get(0)
            })
            .context("cannot read the event log's newest id")?;

        Ok(id)
    }
}

/// Read the log of new messages.
#[derive(Debug, Parser)]
pub struct EventsCommand {
    #[command(subcommand)]
    pub cmd: EventsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum EventsSubcommand {
    /// Print the log as it grows, one JSON object per line.
    Follow(EventsFollowCommand),
}

/// Print the log of new messages, one JSON object per line.
///
/// This is the reference consumer: the format it prints is the format a sink
/// carries, so a field it does not need is a field that is not in the event.
#[derive(Debug, Parser)]
pub struct EventsFollowCommand {
    /// The last id handled; everything after it is printed.
    ///
    /// A consumer that died resumes from where it stopped rather than from the
    /// beginning, which is what persisting the log is for.
    #[arg(long, value_name = "ID", default_value_t = 0)]
    pub since: i64,

    /// Stop once the log is exhausted, instead of waiting for more.
    #[arg(long)]
    pub once: bool,

    /// Print every kind, not only new messages.
    ///
    /// `mail.new` stays the default because that is what a consumer of arrivals
    /// asked for. Nothing else is written any more, so this only matters for a
    /// log that still holds rows from before failures stopped being events.
    #[arg(long)]
    pub all: bool,
}

impl EventsCommand {
    pub fn execute(self, printer: &mut impl Printer) -> Result<()> {
        match self.cmd {
            EventsSubcommand::Follow(cmd) => cmd.execute(printer),
        }
    }
}

impl EventsFollowCommand {
    pub fn execute(self, printer: &mut impl Printer) -> Result<()> {
        let store = EventStore::open()?;
        let mut last = self.since;

        loop {
            let events = if self.all {
                store.since_any(last, 100)?
            } else {
                store.since(last, 100)?
            };

            if events.is_empty() {
                if self.once {
                    return Ok(());
                }

                std::thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }

            for event in events {
                printer.out(pimalaya_cli::printer::Message::new(event.to_json_line()))?;
                last = event.id;
            }

            if self.once {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (EventStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "himalaya-events-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("events.sqlite3");
        (EventStore::open_at(&path).unwrap(), dir)
    }

    #[test]
    fn an_appended_event_reads_back_from_the_id_before_it() {
        let (store, dir) = store();

        let first = store.append("yanfeng", "INBOX", 909301, "2026-11-09T08:31:00+08:00").unwrap();
        let second = store.append("yanfeng", "INBOX", 909302, "2026-11-09T08:32:00+08:00").unwrap();
        assert_eq!(second, first + 1);

        let all = store.since(0, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].uid, 909301);
        assert_eq!(all[1].kind, MAIL_NEW);

        let after_first = store.since(first, 10).unwrap();
        assert_eq!(after_first.len(), 1);
        assert_eq!(after_first[0].uid, 909302);

        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_event_is_one_json_object_on_one_line() {
        let event = Event {
            id: 7,
            kind: MAIL_NEW.to_owned(),
            account: "yanfeng".to_owned(),
            mailbox: "Batch \"alerts\"".to_owned(),
            uid: 42,
            at: "2026-11-09T08:31:00+08:00".to_owned(),
            payload: "{}".to_owned(),
        };

        let line = event.to_json_line();
        assert!(!line.contains('\n'));
        assert!(line.contains("\"id\":7"));
        assert!(line.contains("Batch \\\"alerts\\\""), "{line}");
    }
}
