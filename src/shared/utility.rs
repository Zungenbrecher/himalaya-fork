//! # Utility
//!
//! Maintaining the local copy is one command tree, read as `<verb> <subject>`:
//! what to do (`rebuild` / `fix` / `verify`) and what to do it to (`raw` /
//! `index` / `sam`).
//!
//! - `rebuild` drops the subject's data and builds it again.
//! - `fix` keeps what is there and fills the gaps.
//! - `verify` compares and reports, changing nothing.
//!
//! The three subjects are three different budgets, not three views of one:
//! `raw` is the messages' bytes (attachments included), `index` is the terms
//! and the full-text rows the search reads, and `sam` is the automaton's blocks
//! over the newest text.

use anyhow::{Result, bail};
use clap::ValueEnum;
use pimalaya_cli::printer::{Message, Printer};

use crate::{
    account::context::Account,
    cache::{STRUCTURE_BODIES, STRUCTURE_INDEX, STRUCTURE_SAM},
    imap::{cache::cli::ImapCacheCommand, client::ImapClient},
};

/// What to do to the subject.
#[cfg(feature = "imap")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Action {
    /// Drop the subject's data, then build it again.
    Rebuild,
    /// Keep what is there, fill the gaps.
    Fix,
    /// Compare and report, change nothing.
    Verify,
}

/// What the action is done to.
#[cfg(feature = "imap")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Subject {
    /// Every message's bytes, attachments included.
    Raw,
    /// The terms and full-text rows a search reads.
    Index,
    /// The blocks the automaton holds over the newest text.
    Sam,
}

#[cfg(feature = "imap")]
pub fn run(
    action: Action,
    subject: Subject,
    inner: ImapCacheCommand,
    printer: &mut impl Printer,
    account: &mut Account,
    client: &mut ImapClient,
) -> Result<()> {
    match (action, subject) {
        (Action::Fix, Subject::Raw) => crate::shared::download::DownloadCommand {
            ids: Vec::new(),
            raw: true,
            inner,
        }
        .execute(printer, account, client),

        (Action::Fix, Subject::Index) => fix_index(&inner.folders, printer, account, client),

        (Action::Fix, Subject::Sam) => fix_sam(&inner.folders, printer, account, client),

        (Action::Rebuild, Subject::Raw) => rebuild_raw(inner, printer, account, client),

        (Action::Rebuild, Subject::Index) => {
            rebuild_index(inner.folders, printer, account, client)
        }

        (Action::Rebuild, Subject::Sam) => crate::shared::sam_cmd::SamRebuildCommand {
            since: inner.since,
        }
        .execute(printer, account, client),

        (Action::Verify, Subject::Raw) => {
            crate::shared::cache_cmd::verify(Some(STRUCTURE_BODIES), printer, account, client)
        }

        (Action::Verify, Subject::Index) => {
            crate::shared::cache_cmd::verify(Some(STRUCTURE_INDEX), printer, account, client)
        }

        (Action::Verify, Subject::Sam) => verify_sam(printer, client),
    }
}

/// Indexes only the messages whose body the cache holds and whose index row is
/// missing.
#[cfg(feature = "imap")]
fn fix_index(
    folders: &[String],
    printer: &mut impl Printer,
    account: &mut Account,
    client: &mut ImapClient,
) -> Result<()> {
    let folders = resolve(folders, account, client)?;
    let account_key = crate::imap::backend::CACHE_ACCOUNT;
    let mut total = 0u32;

    for folder in &folders {
        let Some(uid_validity) = client
            .cache()
            .and_then(|cache| cache.mailbox_state(&account_key, folder))
            .map(|state| state.uidvalidity)
        else {
            continue;
        };

        let uids = client
            .cache()
            .map(|cache| cache.uids_without_fts(&account_key, folder, uid_validity))
            .unwrap_or_default();

        if uids.is_empty() {
            continue;
        }

        let indexed = client.index_uids(folder, uid_validity, &uids)?;

        if indexed > 0 {
            printer.out(Message::new(format!(
                "{folder}: {indexed} of {} message(s) indexed",
                uids.len()
            )))?;
        }

        total += indexed;
    }

    printer.out(Message::new(format!(
        "{total} message(s) indexed, over {} folder(s)",
        folders.len()
    )))?;

    Ok(())
}

/// Feeds every cached folder's messages the automaton does not hold yet.
#[cfg(feature = "imap")]
fn fix_sam(
    folders: &[String],
    printer: &mut impl Printer,
    account: &mut Account,
    client: &mut ImapClient,
) -> Result<()> {
    let folders = resolve(folders, account, client)?;
    let mut fed = 0u32;

    for folder in &folders {
        let count = client.fill_sam(folder)?;

        if count > 0 {
            printer.out(Message::new(format!("{folder}: {count} message(s) fed")))?;
        }

        fed += count;
    }

    printer.out(Message::new(format!(
        "{fed} message(s) fed, over {} folder(s)",
        folders.len()
    )))?;

    Ok(())
}

/// Drops the rows (and the blocks that described them), then pulls every body
/// back.
#[cfg(feature = "imap")]
fn rebuild_raw(
    inner: ImapCacheCommand,
    printer: &mut impl Printer,
    account: &mut Account,
    client: &mut ImapClient,
) -> Result<()> {
    let account_key = crate::imap::backend::CACHE_ACCOUNT;
    let named = !inner.folders.is_empty();
    let folders = resolve(&inner.folders, account, client)?;

    // NOTE: the blocks go with the rows. What is on disk was filled by whatever
    // order an earlier run walked in, and a pull that appended to it would mix
    // that order into the window it states.
    client.clear_sam_blocks()?;

    if let Some(cache) = client.cache() {
        if !named {
            if cache.reset_account(&account_key).is_none() {
                bail!("cannot drop the cached rows of `{account_key}`");
            }
        } else {
            for folder in &folders {
                cache.drop_mailbox(&account_key, folder);
            }
        }
    }

    printer.out(Message::new("cache: rows dropped".to_owned()))?;

    crate::shared::download::DownloadCommand {
        ids: Vec::new(),
        raw: true,
        inner,
    }
    .execute(printer, account, client)
}

/// Clears the index rows of the folders named, then rebuilds them from the
/// bodies the cache holds.
#[cfg(feature = "imap")]
fn rebuild_index(
    folders: Vec<String>,
    printer: &mut impl Printer,
    account: &mut Account,
    client: &mut ImapClient,
) -> Result<()> {
    let account_key = crate::imap::backend::CACHE_ACCOUNT;
    let folders = resolve(&folders, account, client)?;

    if let Some(cache) = client.cache() {
        for folder in &folders {
            if cache.clear_index(&account_key, folder).is_none() {
                bail!("cannot clear the index of `{folder}`");
            }
        }
    }

    let report = client.rebuild_index(&folders)?;
    printer.out(report)?;

    Ok(())
}

/// Compares the automaton's claim with what its blocks hold.
#[cfg(feature = "imap")]
fn verify_sam(printer: &mut impl Printer, client: &mut ImapClient) -> Result<()> {
    let Some(cache) = client.cache() else {
        bail!(
            "this account has no local cache, so it holds no claim to check.\n\
             Add an `[accounts.<name>.imap.cache]` block with `enabled = true`."
        );
    };

    let account = crate::imap::backend::CACHE_ACCOUNT;
    let claimed = cache.claim_of(&account, STRUCTURE_SAM);

    // NOTE: opening the store reads every block, which is the cost of a check
    // that must look at the files as they are.
    let held = client.sam_store().map(|store| {
        let blocks = store.blocks();

        (
            blocks.len(),
            blocks.iter().map(|block| block.docs.len() as u32).sum::<u32>(),
            blocks.iter().map(|block| block.bytes()).sum::<u64>(),
            blocks
                .iter()
                .map(|block| block.from_date.clone())
                .min()
                .unwrap_or_default(),
            blocks
                .iter()
                .map(|block| block.to_date.clone())
                .max()
                .unwrap_or_default(),
        )
    });

    let Some((block_count, documents, bytes, from, to)) = held else {
        match claimed {
            Some(claim) if claim.covered > 0 => {
                printer.out(Message::new(format!(
                    "sam\tcovered\tclaimed {}\tactual 0",
                    claim.covered
                )))?;
            }
            _ => printer.out(Message::new("no blocks, no claim".to_owned()))?,
        }

        return Ok(());
    };

    let mut mismatches = 0;

    match &claimed {
        Some(claim) => {
            if claim.covered != documents {
                printer.out(Message::new(format!(
                    "sam\tcovered\tclaimed {}\tactual {documents}",
                    claim.covered
                )))?;
                mismatches += 1;
            }

            if claim.bytes != bytes {
                printer.out(Message::new(format!(
                    "sam\tbytes\tclaimed {}\tactual {bytes}",
                    claim.bytes
                )))?;
                mismatches += 1;
            }

            let date_from = claim.date_from.clone().unwrap_or_default();
            if date_from != from {
                printer.out(Message::new(format!(
                    "sam\tdate_from\tclaimed {date_from}\tactual {from}"
                )))?;
                mismatches += 1;
            }

            let date_to = claim.date_to.clone().unwrap_or_default();
            if date_to != to {
                printer.out(Message::new(format!(
                    "sam\tdate_to\tclaimed {date_to}\tactual {to}"
                )))?;
                mismatches += 1;
            }
        }
        None => {
            printer.out(Message::new(format!(
                "sam\tclaim\tclaimed none\tactual {documents} document(s) in {block_count} block(s)"
            )))?;
            mismatches += 1;
        }
    }

    if mismatches == 0 {
        printer.out(Message::new(
            "the sam claim agrees with the blocks it describes".to_owned(),
        ))?;
    } else {
        printer.out(Message::new(format!("{mismatches} disagreement(s)")))?;
    }

    Ok(())
}

/// The folders a run names, or every one the cache holds.
#[cfg(feature = "imap")]
fn resolve(
    folders: &[String],
    account: &mut Account,
    client: &ImapClient,
) -> Result<Vec<String>> {
    if folders.is_empty() {
        return client.cached_folders();
    }

    Ok(folders
        .iter()
        .map(|name| account.resolve_mailbox(name).to_string())
        .collect())
}
