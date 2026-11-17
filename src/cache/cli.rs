//! # Download
//!
//! The cache's build half: the envelopes, the bodies, and the index over
//! what those bodies say. `download` is the command that runs it.
//!
//! Pulling a folder into the local cache is what makes a text search
//! possible at all on a provider whose `SEARCH` answers one with an empty
//! set: with the envelopes held locally, `envelope search` evaluates the
//! shared matcher over them instead of asking.
//!
//! It is deliberately its own command rather than something a search does
//! on the way. Copying a folder to disk is not a decision a listing should
//! make on the user's behalf, and a search that silently took minutes the
//! first time would be worse than one that says what it needs.
//!
//! The terms are one half of what a body is kept for, and need no endpoint:
//! the bodies are read for the names they say — identifiers, the people a
//! message addresses, the files it carries and the words the folder itself
//! holds rarely — and those are kept beside the cache, which is what lets a
//! search put the message naming `hwadm` ahead of the messages merely
//! containing its letters. A body is indexed by the run that fetched it, not
//! by a flag of its own.
//!
//! The threads are the other half, and read neither a body nor a server: the
//! chain a message answers by is already cached, so the conversations an
//! account's messages form are drawn from what is held, which is what lets a
//! search name a result's thread and gather a conversation's results
//! together.
//!
//! `--forget-idle` is the other end of the cache's life: it drops the bodies
//! nothing has referenced for a span, now rather than at the next read, and
//! the account's alone — a body is forgotten by the age of the reference to
//! it, not by the age of the mail.

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::Printer;

use crate::{account::context::Account, imap::client::ImapClient};

/// Pull a mailbox into the local cache.
///
/// Headers only: no body is fetched, a body being pulled when a search
/// actually has to match one. Re-running is cheap — the cache resumes from
/// where it stopped — so this is safe to repeat, or to put on a schedule.
///
/// Requires an `[accounts.<name>.imap.cache]` block with `enabled = true`,
/// without which there is nothing to cache into.
#[derive(Debug, Parser)]
pub struct ImapCacheCommand {
    /// The folders to cache instead of every one the account holds.
    ///
    /// Omitted, the whole account is cached: a cache covering one folder is
    /// not a cache a search can trust, so all of them is the default and
    /// this flag is the override. Repeat it for several.
    #[arg(short = 'f', long = "folders", value_name = "NAME")]
    pub folders: Vec<String>,

    /// Override the pull span for this run.
    ///
    /// The pull reaches back to this date (`yyyy-mm-dd`) instead of
    /// `imap.cache.pull`, and says so in its report.
    #[arg(long, value_name = "DATE")]
    pub since: Option<String>,

    /// Override the pull's upper bound for this run.
    ///
    /// The pull reaches forward to this date (`yyyy-mm-dd`) and stops. A pull
    /// names a range only when it is asked for one: without this it reaches to
    /// the newest message there is.
    #[arg(long, value_name = "DATE")]
    pub until: Option<String>,

    /// Stop after pulling this many envelopes.
    ///
    /// Useful for a first look at a large mailbox; re-running continues
    /// from there rather than starting over.
    #[arg(short, long)]
    pub limit: Option<u32>,

    /// Drop the cached bodies nothing has referenced for this long.
    ///
    /// A span as `imap.cache.retention` takes it — `<n>d`, `<n>w`, `<n>mo`,
    /// `<n>y`, a bare number of days — and `forever`, which drops nothing.
    /// What the span is applied to is the last reference to a message: a
    /// body downloaded or read, a search that matched it. Only the body
    /// goes — the envelope, the terms, the vectors and the threads are left
    /// standing — and the same prune the account's own
    /// `imap.cache.retention` asks for is done here now rather than once a
    /// day.
    #[arg(long, value_name = "SPAN")]
    pub forget_idle: Option<String>,
}

impl ImapCacheCommand {
    /// Pulls the folders' envelopes, and does with them whatever was asked
    /// for.
    ///
    /// This is the cache's own maintenance half: `--forget-idle` answers and
    /// returns, and the build it is not is left to the caller — `download`
    /// being the one that runs it.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        if let Some(span) = self.forget_idle.as_deref() {
            // Dropping bodies rewrites what the cache claims about them, so it
            // is a writer like any other: refused while another run owns the
            // cache, and its claim is recounted here rather than left to the
            // next full run that may never come.
            if let Some(job) = client.cache().and_then(|cache| cache.live_job(client.cache_account()))
                && job.state == "running"
            {
                anyhow::bail!(
                    "another run is already writing this cache (pid {})",
                    job.pid
                );
            }

            let report = client.forget_idle_bodies(span)?;
            printer.out(report)?;

            if let Some(cache) = client.cache() {
                cache.correct_claims_all(
                    crate::imap::backend::CACHE_ACCOUNT,
                    crate::imap::cache::STRUCTURE_BODIES,
                );
                cache.recalc_claim_months_all(
                    crate::imap::backend::CACHE_ACCOUNT,
                    crate::imap::cache::STRUCTURE_BODIES,
                );
            }

            return Ok(());
        }

        let since = match self.since.as_deref() {
            Some(value) => Some(
                chrono::NaiveDate::parse_from_str(value.trim(), "%Y-%m-%d").map_err(|_| {
                    anyhow::anyhow!("`--since` names no date: `{value}`; write `yyyy-mm-dd`")
                })?,
            ),
            None => None,
        };

        // NOTE: the folders are resolved before any pass runs, because every
        // pass below takes its scope from them rather than from a mailbox of
        // its own.
        let folders = self.resolve_folders(account, client)?;

        let until = match self.until.as_deref() {
            Some(value) => Some(
                chrono::NaiveDate::parse_from_str(value.trim(), "%Y-%m-%d").map_err(|_| {
                    anyhow::anyhow!("`--until` names no date: `{value}`; write `yyyy-mm-dd`")
                })?,
            ),
            None => None,
        };

        for folder in folders {
            let report = client.cache_mailbox(&folder, self.limit, since, until)?;
            printer.out(report)?;
        }
        Ok(())
    }

    /// The folders this run acts on: the ones named, or every folder the
    /// account holds.
    ///
    /// One definition, so that `download` fills the bodies of exactly the
    /// folders this pass cached instead of guessing at them separately.
    pub fn resolve_folders(
        &self,
        account: &Account,
        client: &mut ImapClient,
    ) -> Result<Vec<String>> {
        if self.folders.is_empty() {
            let folders = client
                .list_mailboxes(false)?
                .into_iter()
                .map(|mailbox| mailbox.id)
                .collect();
            return Ok(folders);
        }

        Ok(self
            .folders
            .iter()
            .map(|name| account.resolve_mailbox(name).to_string())
            .collect())
    }
}
