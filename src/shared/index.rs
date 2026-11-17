//! # Index
//!
//! The `index` command: rebuilds the search index over the bodies the cache
//! already holds, fetching nothing.
//!
//! `download` builds a cache — the envelopes, the bodies, then the index over
//! them. This is the other end of that life: a cache built before the index
//! existed holds the bodies and no index, and pulling them again to get one
//! would be a download for something already on disk. So the index is rebuilt
//! from what is there.
//!
//! A folder the cache never pulled is refused rather than fetched. That is the
//! whole difference between this and `download`: what is missing is reported,
//! not filled in, because filling it in is a decision about bandwidth that a
//! run asked to index should not be making.

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::Printer;

use crate::{
    account::context::Account,
    imap::client::ImapClient,
    shared::progress::ProgressServer,
};

/// Rebuild the search index over the bodies already cached.
///
/// Requires an `[accounts.<name>.imap.cache]` block with `enabled = true`, and
/// a folder `download` has pulled: there is nothing to index otherwise. Safe to
/// re-run — a message already indexed is indexed again in place, not appended.
#[derive(Debug, Parser)]
pub struct IndexCommand {
    /// The folders to index instead of every one the cache holds.
    ///
    /// Omitted, every folder the cache holds is indexed. Naming a folder the
    /// cache has never pulled is an error rather than a pull: `index` reads
    /// what is on disk, so a folder missing from it has nothing to read.
    #[arg(short = 'f', long = "folders", value_name = "NAME")]
    pub folders: Vec<String>,
}

impl IndexCommand {
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        // The port this run answers `status` on, closed when it ends.
        //
        // NOTE: not while a login is published: `service.json` is one file, and
        // overwriting it would take the login's port with it, which is the port
        // every borrowed command reaches. With a login up, the job row is what
        // makes this run visible.
        let _progress = if crate::shared::progress::read_state().is_none() {
            ProgressServer::start("index", client.cache_account())
        } else {
            None
        };

        let folders: Vec<String> = if self.folders.is_empty() {
            // The cache's own folders, not the server's: a pass that will not
            // pull has no reason to ask which folders exist.
            client.cached_folders()?
        } else {
            self.folders
                .iter()
                .map(|name| account.resolve_mailbox(name).to_string())
                .collect()
        };

        let account_key = client.cache_account().to_owned();
        let params = serde_json::json!({ "folders": &folders }).to_string();
        let pending = serde_json::json!(&folders).to_string();
        // Same rule as `download`: one record per piece of work, taken over when
        // its owner is gone, refused when it is not. What actually resumes the
        // index is `indexed_at` on the rows, which no job drives.
        let existing = client.cache().and_then(|cache| cache.live_job(&account_key));

        if let Some(job) = &existing
            && job.state == "running"
        {
            anyhow::bail!(
                "another run is already writing this cache (pid {})",
                job.pid
            );
        }

        let job = client.cache().and_then(|cache| match &existing {
            Some(job) => {
                cache.restart_job(job.id, "index", "index");
                Some(job.id)
            }
            None => cache.start_job(&account_key, "index", "index", &params, &pending),
        });
        client.set_job(job);

        let report = client.rebuild_index(&folders)?;
        printer.out(report)?;

        if let Some(job) = job
            && let Some(cache) = client.cache()
        {
            cache.correct_claims_all(crate::imap::backend::CACHE_ACCOUNT, crate::imap::cache::STRUCTURE_INDEX);
            cache.recalc_claim_months_all(crate::imap::backend::CACHE_ACCOUNT, crate::imap::cache::STRUCTURE_INDEX);
            cache.finish_job(job, "done", None);
        }

        Ok(())
    }
}
