//! # SAM
//!
//! Rebuilding the suffix automaton over the newest mail.
//!
//! The blocks are derived state: they hold the text of the newest messages, in
//! the order their dates put them, and they answer a substring query in time
//! proportional to the pattern. Nothing else holds that text, and nothing else
//! can rebuild it — which is why the command exists rather than a config flag.
//!
//! The window is fixed by the account's budget (`block-bytes` × `blocks`), not
//! by how far back a run reads: a longer `--since` fills the blocks and then
//! evicts the oldest, so the window slides forward instead of growing. The
//! command says so before it starts, because a reader asking for a year and
//! getting a month should hear it from the tool.

use anyhow::Result;
use chrono::NaiveDate;
use clap::{Parser, Subcommand};
use pimalaya_cli::printer::Printer;

use crate::{account::context::Account, imap::client::ImapClient};

/// Maintain the suffix automaton over the newest mail.
#[derive(Debug, Subcommand)]
pub enum SamCommand {
    /// Fill the blocks again from the server, newest first.
    Rebuild(SamRebuildCommand),
}

impl SamCommand {
    /// Runs the maintenance the mode names.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        match self {
            Self::Rebuild(cmd) => cmd.execute(printer, account, client),
        }
    }
}

/// Fill the blocks again from the server, newest first.
///
/// The bodies are read from the account and not kept: the automaton holds the
/// text it indexed, and the cache is a different budget with a different
/// purpose. What the blocks end up covering is the account's budget, not the
/// span this run asks for.
#[derive(Debug, Parser)]
pub struct SamRebuildCommand {
    /// How far back to read, `yyyy-mm-dd`. Thirty days when absent.
    ///
    /// A date earlier than the budget can hold is not refused: the run fills
    /// the blocks newest first and evicts the oldest, so a longer span costs the
    /// time it takes to read and changes nothing about what the blocks hold.
    #[arg(long, value_name = "DATE")]
    pub since: Option<String>,
}

impl SamRebuildCommand {
    /// Warns about the budget, then rebuilds.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        let since = match self.since.as_deref() {
            Some(value) => NaiveDate::parse_from_str(value.trim(), "%Y-%m-%d").map_err(|_| {
                anyhow::anyhow!("`--since` names no date: `{value}`; write `yyyy-mm-dd`")
            })?,
            None => chrono::Utc::now().date_naive() - chrono::Duration::days(30),
        };

        let Some(config) = client.sam_config() else {
            anyhow::bail!(
                "the account declares no `sam` block, so there is no automaton to rebuild.\n\
                 Add one with a block count above 0:\n\n\
                 [accounts.<name>.sam]\n\
                 block-bytes = \"80MB\"\n\
                 blocks = 5"
            );
        };

        eprintln!(
            "SAM holds a fixed budget: {} × {} block(s). A longer `--since` does not raise \
             it — when the budget is full the oldest block is dropped, so the window slides \
             forward rather than growing.",
            config.block_bytes(),
            config.blocks(),
        );

        let _ = account;

        // NOTE: the run is recorded like every other long one, so `status` lists
        // it while it fills the blocks and `shutdown` can stop it: filling the
        // automaton reads a month of bodies, which is minutes.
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
                cache.restart_job(job.id, "sam", "sam");
                Some(job.id)
            }
            None => cache.start_job(&account_key, "sam", "sam", "{}", ""),
        });
        client.set_job(job);

        let outcome = client.rebuild_sam(since);

        if let (Some(cache), Some(job)) = (client.cache(), job) {
            match &outcome {
                Ok(_) => cache.finish_job(job, "done", None),
                Err(err) => cache.finish_job(job, "failed", Some(&format!("{err:#}"))),
            };
        }

        printer.out(outcome?)?;

        Ok(())
    }
}
