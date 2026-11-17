//! # Download
//!
//! The `download` command: building the local cache of an account, in the
//! order the cache is read in — the envelopes, then the bodies, then the
//! index over them. (See `imap::cache` for what the index is: every
//! structure a search reads ahead of the mail.)
//!
//! The three are one command rather than three because a cache holding only
//! one of them answers a search by a half-measure: envelopes alone cannot
//! match a body, and bodies nothing has indexed cannot name a thread or rank
//! a hit. So the index is not a flag to remember, it is the last step.
//!
//! What it is for: a body costs more to fetch than anything else this tool
//! does — megabytes against milliseconds — so how far back a run reaches is
//! a decision made before it starts: the pull span, or `--since` for one
//! run. A run does not carry a byte budget; what bounds it is the window it
//! names, which is a thing a caller can reason about without measuring.

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::{Message, Printer};

use crate::{
    account::context::Account,
    imap::{cache::cli::ImapCacheCommand, client::ImapClient},
    shared::progress::ProgressServer,
};

/// Fetch message bodies into the local cache.
#[derive(Debug, Parser)]
pub struct DownloadCommand {
    /// The messages to fetch.
    ///
    /// Omitted, every message of the mailbox whose body the cache does not
    /// hold yet is fetched, in the order the mailbox lists them.
    pub ids: Vec<String>,

    /// Fetch every body into the cache.
    ///
    /// Without it a run fills the envelopes and indexes what bodies the cache
    /// already holds; the bodies themselves are fetched one at a time when a
    /// read or a `body` clause actually needs one, which is two seconds each
    /// against gigabytes up front.
    #[arg(long)]
    pub raw: bool,

    /// The folders, the window and the cache's maintenance: `--folders`,
    /// `--since`, `--limit`, `--forget-idle`. One definition, one set of
    /// branches.
    #[command(flatten)]
    pub inner: ImapCacheCommand,
}

impl DownloadCommand {
    /// Fills the cache — envelopes, bodies, then the index over them —
    /// reporting what each step fetched.
    pub fn execute(self, printer: &mut impl Printer, account: &mut Account, client: &mut ImapClient) -> Result<()> {
        if !self.ids.is_empty() {
            bail_unsupported_ids()?;
        }

        // NOTE: `--forget-idle` is the cache's maintenance rather than its
        // build: it answers on its own, and nothing is downloaded after it.
        if self.inner.forget_idle.is_some() {
            return self.inner.execute(printer, account, client);
        }

        // The port this run answers `status` on, closed when it ends. A run
        // that cannot publish is still a run, so the failure is silence.
        //
        // NOTE: not while a login is published. `service.json` names one process
        // and there is only one file: a run that overwrote the login's entry
        // would take every command's connection with it, and `shutdown` would
        // stop this run instead of the client. With a login up, the job row is
        // what makes the run visible — `status` reads it.
        let _progress = if crate::shared::progress::read_state().is_none() {
            ProgressServer::start("download", client.cache_account())
        } else {
            None
        };

        // NOTE: the folders are resolved before `inner` is consumed, so the
        // two passes below cover exactly what it cached. `inner` owns the
        // order: it pulls the envelopes first, which is what gives
        // `uidvalidity` to the body pass.
        let folders = self.inner.resolve_folders(account, client)?;
        let limit = self.inner.limit;

        // The run publishes itself before it writes anything. A job left open by
        // a killed process is what the next run resumes from; one still live is
        // what stops a second run from writing the same cache at the same time.
        let account_key = client.cache_account().to_owned();
        let params = serde_json::json!({
            "since": self.inner.since,
            "folders": self.inner.folders,
            "limit": self.inner.limit,
        })
        .to_string();
        let pending = serde_json::json!(folders).to_string();
        // An unfinished run is taken over rather than duplicated. The work
        // itself resumes from the cache's own cursors — `max_pulled_uid` for the
        // envelopes, `indexed_at` for the index — so what this buys is one
        // record per piece of work, and a refusal when the owner of that record
        // is still alive.
        let existing = client.cache().and_then(|cache| cache.live_job(&account_key));

        if let Some(job) = &existing
            && job.state == "running"
        {
            anyhow::bail!(
                "another `download` is already writing this cache (pid {})",
                job.pid
            );
        }

        let job = client.cache().and_then(|cache| match &existing {
            Some(job) => {
                cache.restart_job(job.id, "download", "envelopes");
                Some(job.id)
            }
            None => cache.start_job(&account_key, "download", "envelopes", &params, &pending),
        });
        client.set_job(job);

        self.inner.execute(printer, account, client)?;

        // NOTE: bodies are fetched only when asked for. Filling them by default
        // is gigabytes of attachments for mail nobody has read, and the same
        // body costs two seconds to fetch the moment a read or a `body` clause
        // needs it. What a default run does build is the index over whatever
        // bodies the cache already holds, so a search is never left with an
        // unindexed body it could have answered from.
        if self.raw {
            for folder in &folders {
                let (fetched, bytes) = client.download_bodies(folder, None)?;

                printer.out(Message::new(format!(
                    "{folder}: fetched {fetched} body(ies), {}",
                    human_bytes(bytes),
                )))?;
            }
        }

        // NOTE: the index is built either way, and from a different place. With
        // `--raw` the bodies are on disk first and the index reads them there;
        // without it each body is fetched, read for its terms, and dropped, so
        // the index still covers the pull window while the cache keeps none.
        let report = if self.raw {
            client.build_index(&folders, limit)?
        } else {
            client.stream_index(&folders)?
        };

        printer.out(report)?;

        // Closed only once every folder has been through every phase: a job
        // left `running` is a job the next run thinks it should finish.
        if let Some(job) = job
            && let Some(cache) = client.cache()
        {
            // One recount per structure at the close of the run, which is where
            // an incrementally-kept count is made exact again.
            //
            // NOTE: only the structures this run wrote. A default run fills the
            // envelopes and the index and touches no body, so recounting the
            // bodies would be claiming work it did not do — and would hide a
            // body dropped by a retention pass behind a number that looks fresh.
            let written: &[&str] = if self.raw {
                &[
                    crate::imap::cache::STRUCTURE_ENVELOPES,
                    crate::imap::cache::STRUCTURE_BODIES,
                    crate::imap::cache::STRUCTURE_INDEX,
                ]
            } else {
                &[
                    crate::imap::cache::STRUCTURE_ENVELOPES,
                    crate::imap::cache::STRUCTURE_INDEX,
                ]
            };

            for structure in written {
                cache.correct_claims_all(crate::imap::backend::CACHE_ACCOUNT, structure);
                cache.recalc_claim_months_all(crate::imap::backend::CACHE_ACCOUNT, structure);
            }

            cache.finish_job(job, "done", None);
        }

        Ok(())
    }
}

/// `--ids` is not wired yet: the bulk path answers the whole mailbox.
fn bail_unsupported_ids() -> Result<()> {
    anyhow::bail!(
        "`download` fills a mailbox's cache; naming messages is not supported yet, \
         run `message read <id>` for one body"
    )
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
