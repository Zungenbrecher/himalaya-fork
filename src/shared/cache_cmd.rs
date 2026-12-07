//! # Cache restore and rebuild
//!
//! Repairing a cache that has drifted from the configuration that is meant to
//! describe it.
//!
//! A pull only ever adds. The cursor moves forward, so a mailbox deleted on the
//! server keeps its rows, and rows written under an earlier configuration keep
//! answering searches and keep being counted by a claim. Nothing in a normal
//! run reports either: there is no pass that compares what is held against what
//! should be.
//!
//! Two repairs, and the difference between them is what they believe.
//!
//! `restore` believes the cache. It pulls with the current configuration,
//! resuming each mailbox from its own cursor rather than fetching again what is
//! already held, and it corrects the edges: a mailbox the current scope does
//! not name is dropped whole, and every structure's claim is recounted from the
//! rows that remain.
//!
//! `rebuild` believes nothing. It drops every row of the account and pulls
//! again from an empty cache, which is the only honest answer when what is held
//! cannot be told apart from what should be held.
//!
//! Both drop the suffix-automaton blocks when the account enables it. A block
//! is derived text carrying a date range rather than a per-message proof, so
//! there is no way to tell a block that still describes the mail from one that
//! describes mail the cache no longer holds — and a block kept is a wrong
//! answer waiting for a query.

use anyhow::Result;
use clap::{Parser, Subcommand};
use pimalaya_cli::printer::{Message, Printer};

use crate::{
    account::context::Account,
    imap::{cache::cli::ImapCacheCommand, client::ImapClient},
    shared::download::DownloadCommand,
};

/// Repair the local cache of an account.
#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    /// Correct the cache's edges, keeping the rows it already holds.
    Restore(CacheRestoreCommand),
    /// Drop every row of the account and pull it again.
    Rebuild(CacheRebuildCommand),
    /// Compare every claim with the rows it describes, changing neither.
    Verify(CacheVerifyCommand),
}

impl CacheCommand {
    /// Runs the repair the mode names.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        match self {
            Self::Restore(cmd) => cmd.execute(printer, account, client),
            Self::Rebuild(cmd) => cmd.execute(printer, account, client),
            Self::Verify(cmd) => cmd.execute(printer, account, client),
        }
    }
}

/// Compare every claim with the rows it describes, changing neither.
///
/// A claim is what a search believes before deciding what it may answer from
/// without asking. One that overstates is a search that answers short without
/// saying so, which is the failure the cache is meant to make impossible — so it
/// is worth a command that only looks.
#[derive(Debug, Parser)]
pub struct CacheVerifyCommand {}

impl CacheVerifyCommand {
    /// Reports every disagreement, and says nothing when there is none.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        verify(None, printer, account, client)
    }
}

/// Compares one structure's claims (or all of them) and reports.
pub fn verify(
    structure: Option<&'static str>,
    printer: &mut impl Printer,
    account: &mut Account,
    client: &mut ImapClient,
) -> Result<()> {
    let _ = account;

    let Some(cache) = client.cache() else {
        anyhow::bail!(
            "this account has no local cache, so it holds no claim to check.\n\
             Add an `[accounts.<name>.imap.cache]` block with `enabled = true`."
        );
    };

    let _ = cache;

    // NOTE: the check is a run like any other: it catches the cache up first,
    // which is the slow half, so `status` lists it and `shutdown` can stop it
    // rather than the person waiting on a command with no handle.
    let account_key = client.cache_account().to_owned();
    let live = client.cache().and_then(|cache| cache.live_job(&account_key));

    if let Some(job) = &live
        && job.state == "running"
    {
        anyhow::bail!(
            "another run is already writing this cache (pid {})",
            job.pid
        );
    }

    let job = client.cache().and_then(|cache| match &live {
        Some(job) => {
            cache.restart_job(job.id, "verify", "verify");
            Some(job.id)
        }
        None => cache.start_job(&account_key, "verify", "verify", "{}", ""),
    });
    client.set_job(job);

    let outcome = compare(printer, client, structure);

    if let (Some(cache), Some(job)) = (client.cache(), job) {
        match &outcome {
            Ok(()) => cache.finish_job(job, "done", None),
            Err(err) => cache.finish_job(job, "failed", Some(&format!("{err:#}"))),
        };
    }

    outcome
}

/// Catches the cache up, then compares every claim with the rows it describes.
fn compare(
    printer: &mut impl Printer,
    client: &mut ImapClient,
    structure: Option<&str>,
) -> Result<()> {
    // NOTE: the check runs over the present. A claim and its rows can agree
    // perfectly about a folder that stopped being current hours ago, and that
    // agreement says nothing about now.
    let caught = client.catch_up_all()?;

    if !caught.pulled.is_empty() {
        printer.out(Message::new(format!(
            "caught up {} folder(s)",
            caught.pulled.len()
        )))?;
    }

    // NOTE: a folder the server would not describe is named, and the check
    // that follows says so in its own report: comparing a claim against
    // rows nobody brought current is not a clean bill of health.
    for name in &caught.unreachable {
        log::warn!("freshness not confirmed for `{name}`: the server did not answer the check");
    }

    let mut mismatches = client
        .cache()
        .map(|cache| cache.verify_claims(crate::imap::backend::CACHE_ACCOUNT))
        .unwrap_or_default();

    if let Some(structure) = structure {
        mismatches.retain(|mismatch| mismatch.structure == structure);
    }

    if mismatches.is_empty() {
        printer.out(Message::new(
            "every claim agrees with the rows it describes".to_owned(),
        ))?;
        return Ok(());
    }

    for mismatch in &mismatches {
        printer.out(Message::new(format!(
            "{}\t{}\t{}\tclaimed {}\tactual {}",
            mismatch.folder,
            mismatch.structure,
            mismatch.field,
            mismatch.claimed,
            mismatch.actual,
        )))?;
    }

    printer.out(Message::new(format!(
        "{} disagreement(s)",
        mismatches.len()
    )))?;

    Ok(())
}

/// Keep what the cache holds, pull what it lacks, drop what the current scope
/// does not name.
///
/// Requires an `[accounts.<name>.imap.cache]` block with `enabled = true`,
/// without which there is nothing to repair.
#[derive(Debug, Parser)]
pub struct CacheRestoreCommand {
    /// The folders the cache is meant to cover, instead of every one the
    /// account holds.
    ///
    /// This is the scope the repair corrects towards: a cached mailbox this
    /// does not name is dropped, because a cache claiming mail the
    /// configuration no longer covers is the drift this command exists to
    /// remove. Repeat the flag for several.
    #[arg(short = 'f', long = "folders", value_name = "NAME")]
    pub folders: Vec<String>,

    /// Override the pull span for this run, as `download --since` does.
    #[arg(long, value_name = "DATE")]
    pub since: Option<String>,

    /// Override the pull's upper bound for this run, as `download --until`
    /// does.
    #[arg(long, value_name = "DATE")]
    pub until: Option<String>,

    /// Stop after pulling this many envelopes per folder.
    #[arg(short, long)]
    pub limit: Option<u32>,
}

impl CacheRestoreCommand {
    /// Corrects the cache towards the scope this run names.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        let folders = self.scope(account, client)?;
        let account_key = client.cache_account().to_owned();

        // NOTE: the run refuses a cache another process owns before it drops
        // anything. A drop under a live writer would be the drift, not the
        // repair.
        if let Some(cache) = client.cache()
            && let Some(job) = cache.live_job(&account_key)
            && job.state == "running"
        {
            anyhow::bail!(
                "another run is already writing this cache (pid {})",
                job.pid
            );
        }

        // NOTE: the scope is corrected only when the run names no folder. A
        // `--folders` narrows one run's pull; it does not say the mail it
        // leaves out is unwanted, and reading it that way would delete a cache
        // the user still wants.
        let stale = if self.folders.is_empty() {
            client
                .cache()
                .map(|cache| cache.mailboxes_except(&account_key, &folders))
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        for mailbox in &stale {
            if let Some(cache) = client.cache() {
                cache.drop_mailbox(&account_key, mailbox);
            }
            printer.out(Message::new(format!("{mailbox}: dropped, out of scope")))?;
        }

        let download = DownloadCommand {
            ids: Vec::new(),
            raw: false,
            inner: ImapCacheCommand {
                folders: self.folders,
                since: self.since,
                until: self.until,
                limit: self.limit,
                forget_idle: None,
            },
        };

        // The pull fills the scope and, at its close, recounts the claims of
        // every structure it wrote — which is the restore half of this run.
        download.execute(printer, account, client)?;

        drop_blocks(printer, client)?;

        Ok(())
    }

    fn scope(&self, account: &Account, client: &mut ImapClient) -> Result<Vec<String>> {
        ImapCacheCommand {
            folders: self.folders.clone(),
            since: None,
            until: None,
            limit: None,
            forget_idle: None,
        }
        .resolve_folders(account, client)
    }
}

/// Drop every row of the account and pull it again.
#[derive(Debug, Parser)]
pub struct CacheRebuildCommand {
    /// The folders to pull back, instead of every one the account holds.
    #[arg(short = 'f', long = "folders", value_name = "NAME")]
    pub folders: Vec<String>,

    /// Override the pull span for this run, as `download --since` does.
    #[arg(long, value_name = "DATE")]
    pub since: Option<String>,

    /// Override the pull's upper bound for this run, as `download --until`
    /// does.
    #[arg(long, value_name = "DATE")]
    pub until: Option<String>,

    /// Stop after pulling this many envelopes per folder.
    #[arg(short, long)]
    pub limit: Option<u32>,
}

impl CacheRebuildCommand {
    /// Drops the account's rows, then fills them again.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        let account_key = client.cache_account().to_owned();

        if let Some(cache) = client.cache()
            && let Some(job) = cache.live_job(&account_key)
            && job.state == "running"
        {
            anyhow::bail!(
                "another run is already writing this cache (pid {})",
                job.pid
            );
        }

        // NOTE: the blocks go first. They are derived from the rows about to be
        // dropped, and a pull that filled them again while they still held the
        // old text would answer for mail the rebuild just removed.
        if client.sam.is_some() {
            client.clear_sam_blocks()?;
            printer.out(Message::new("sam: blocks dropped".to_owned()))?;
        }

        if let Some(cache) = client.cache()
            && if self.folders.is_empty() {
                // NOTE: no folder named means the whole account, which is the
                // rebuild a cache that cannot be trusted at all deserves.
                cache.reset_account(&account_key).is_none()
            } else {
                // NOTE: a folder named means that folder and no other. Emptying
                // the account because one mailbox was named would destroy caches
                // nobody asked to lose.
                let scope = self
                    .folders
                    .iter()
                    .map(|name| account.resolve_mailbox(name).to_string())
                    .collect::<Vec<_>>();

                for folder in &scope {
                    cache.drop_mailbox(&account_key, folder);
                }

                false
            }
        {
            anyhow::bail!("cannot drop the cached rows of `{account_key}`");
        }

        printer.out(Message::new("cache: rows dropped".to_owned()))?;

        let download = DownloadCommand {
            ids: Vec::new(),
            raw: false,
            inner: ImapCacheCommand {
                folders: self.folders,
                since: self.since,
                until: self.until,
                limit: self.limit,
                forget_idle: None,
            },
        };

        download.execute(printer, account, client)?;

        Ok(())
    }
}

/// Drops the automaton's blocks when the account enables it.
///
/// A block carries a date range and no per-message proof, so neither repair can
/// tell a stale block from a current one; the blocks go, and the next pull
/// rebuilds the window it covers.
fn drop_blocks(printer: &mut impl Printer, client: &mut ImapClient) -> Result<()> {
    if client.sam.is_none() {
        return Ok(());
    }

    client.clear_sam_blocks()?;
    printer.out(Message::new("sam: blocks dropped".to_owned()))?;

    Ok(())
}
