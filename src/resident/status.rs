//! # Status
//!
//! What the cache claims to cover, and what the run in flight is doing.
//!
//! Two things are reported because they answer different questions. With a run
//! going, `status` says which phase, folder and cursor it reached; with none, it
//! says how much of the account each stored structure covers, month by month,
//! so a gap that is not a range is visible rather than inferred.
//!
//! Nothing here reaches a server: the claims and the job are the cache's own
//! rows, read through a cache opened for reading only. A status that had to
//! connect could not be asked when the thing being asked about is a connection.

use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::Printer;

use crate::{
    cli::resolve_account,
    imap::{
        cache::{
            Claim, ImapCache, STRUCTURE_BODIES, STRUCTURE_ENVELOPES, STRUCTURE_INDEX, STRUCTURE_SAM,
        },
        client::{cache_account, cache_dir},
    },
    shared::progress::{read_state, request},
};

/// The key a cache files its rows under.
///
/// One file serves one account, so the account is named by the file rather than
/// repeated on every row: `CACHE_ACCOUNT` in the imap backend is the empty
/// string and the reads here match it.
const ROW_ACCOUNT: &str = "";

/// Report what the cache covers and what the running task is doing.
///
/// Reads the cache only, so it answers without a server. One row per structure
/// by default; `--folders` breaks each down by folder.
#[derive(Debug, Parser)]
pub struct StatusCommand {
    /// Show one line per folder instead of the account's total.
    #[arg(short, long)]
    pub folders: bool,
}

impl StatusCommand {
    pub fn execute(
        self,
        printer: &mut impl Printer,
        config_paths: &[PathBuf],
        account_name: Option<&str>,
    ) -> Result<()> {
        let (_, name, account_config) = resolve_account(printer, config_paths, account_name)?;

        let Some(imap) = account_config.imap.as_ref() else {
            anyhow::bail!("account `{name}` declares no `[imap]` block, so it has no cache");
        };

        let key = cache_account(imap);
        let Some(dir) = cache_dir(imap) else {
            anyhow::bail!("cannot resolve the cache directory of account `{name}`");
        };
        let Some(cache) = ImapCache::open(&dir, &key) else {
            anyhow::bail!("cannot open the cache of account `{name}` at {}", dir.display());
        };

        let claims = cache.claims(ROW_ACCOUNT);

        if claims.is_empty() {
            printer.out(format!(
                "{name}\n\n  no coverage recorded yet — run `download` or `index` once to fill it in"
            ))?;
            return Ok(());
        }

        let mut out = String::new();
        out.push_str(&format!("{name}\n"));

        if let Some(job) = read_state() {
            out.push_str(&format!(
                "\n  {} running (pid {}) since {}\n",
                job.task,
                job.pid,
                ago(Some(job.started as i64))
            ));
        }

        // NOTE: a job is the cache's own record of a long run, and the run that
        // wrote it may be a different process from any published one — a login
        // sweeping, or a maintenance command someone started in another shell.
        // Read here rather than pushed by the run, which is what keeps `status`
        // answering with no process at all.
        if let Some(job) = cache.live_job(&key) {
            out.push_str(&format!(
                "\n  job {} ({}) pid {} {}, last moved {}{}\n",
                job.kind,
                job.phase,
                job.pid,
                job.state,
                ago(Some(job.updated_at)),
                match &job.current_folder {
                    Some(folder) => format!(", in `{folder}`"),
                    None => String::new(),
                },
            ));
        }

        out.push_str("\n  coverage              covered / total\n");

        for structure in [
            STRUCTURE_ENVELOPES,
            STRUCTURE_BODIES,
            STRUCTURE_INDEX,
        ] {
            let of = |c: &&Claim| c.structure == structure;

            if self.folders {
                for claim in claims.iter().filter(of) {
                    out.push_str(&format!(
                        "    {:<18} {:>7} / {:<7} {:>4}%\n",
                        shorten(&claim.folder, 18),
                        claim.covered,
                        claim.total,
                        percent(claim.covered, claim.total),
                    ));
                }
                continue;
            }

            let covered: u32 = claims.iter().filter(of).map(|c| c.covered).sum();
            let total: u32 = claims.iter().filter(of).map(|c| c.total).sum();
            let unparsable: u32 = claims.iter().filter(of).map(|c| c.unparsable).sum();
            let verified = claims.iter().filter(of).filter_map(|c| c.verified_at).max();

            let note = if unparsable > 0 {
                format!("   ({unparsable} unparsable)")
            } else {
                String::new()
            };

            out.push_str(&format!(
                "    {:<18} {:>7} / {:<7} {:>4}%   {}{}\n",
                structure,
                covered,
                total,
                percent(covered, total),
                ago(verified),
                note,
            ));
        }

        // The automaton is not per folder and has no denominator: it holds the
        // newest mail in a fixed budget and drops the oldest, so what it covers
        // is a window rather than a fraction.
        if let Some(sam) = claims
            .iter()
            .find(|claim| claim.structure == STRUCTURE_SAM)
        {
            out.push_str(&format!(
                "\n  automaton             {:>6} docs, {:>7}   {} .. {}\n",
                sam.covered,
                human(sam.bytes),
                sam.date_from.as_deref().unwrap_or("—"),
                sam.date_to.as_deref().unwrap_or("—"),
            ));
        }

        if !self.folders {
            out.push_str(&months_table(&cache, ROW_ACCOUNT, &claims));
        }

        printer.out(out)?;

        Ok(())
    }
}

/// The month-by-month shape of every claim, which is what answers which dates
/// are covered when the answer is not a range.
fn months_table(cache: &ImapCache, account: &str, claims: &[Claim]) -> String {
    let mut months: Vec<String> = claims
        .iter()
        .flat_map(|claim| {
            cache
                .claim_months(account, &claim.folder, &claim.structure)
                .into_iter()
                .map(|month| month.month)
        })
        .collect();

    months.sort();
    months.dedup();

    if months.is_empty() {
        return String::new();
    }

    // The last twelve columns, which is a window rather than a wall of numbers.
    let start = months.len().saturating_sub(12);
    let months = &months[start..];

    let mut out = String::from("\n  ");
    for month in months {
        out.push_str(&format!("{:>10}", month));
    }
    out.push_str("\n  ");
    for _ in months {
        out.push_str("──────────");
    }
    out.push('\n');

    for structure in [
        STRUCTURE_ENVELOPES,
        STRUCTURE_BODIES,
        STRUCTURE_INDEX,
    ] {
        out.push_str("  ");
        for month in months {
            let covered: u32 = claims
                .iter()
                .filter(|claim| claim.structure == structure)
                .map(|claim| {
                    cache
                        .claim_months(account, &claim.folder, structure)
                        .into_iter()
                        .filter(|m| &m.month == month)
                        .map(|m| m.covered)
                        .sum::<u32>()
                })
                .sum();

            out.push_str(&format!("{covered:>10}"));
        }
        out.push_str(&format!("  {structure}\n"));
    }

    out
}

fn percent(covered: u32, total: u32) -> u32 {
    if total == 0 {
        return 0;
    }

    ((covered as u64 * 100) / total as u64) as u32
}

fn human(bytes: u64) -> String {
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

fn shorten(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }

    text.chars().take(width.saturating_sub(1)).collect::<String>() + "…"
}

/// How long ago something was, written so `m` cannot be read as months.
fn ago(then: Option<i64>) -> String {
    let Some(then) = then else {
        return "never counted".to_owned();
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let elapsed = (now - then).max(0);

    match elapsed {
        0..=59 => format!("{elapsed}s ago"),
        60..=3599 => format!("{}min ago", elapsed / 60),
        3600..=86399 => format!("{}h ago", elapsed / 3600),
        _ => format!("{}d ago", elapsed / 86400),
    }
}

/// Stop the running task.
///
/// The run ends at its last commit rather than at a half-written row: every
/// write it makes is inside a transaction, so it stops where a crash would and
/// the next run resumes from there. With nothing running, this says so.
#[derive(Debug, Parser)]
pub struct ShutdownCommand;

impl ShutdownCommand {
    pub fn execute(self, printer: &mut impl Printer) -> Result<()> {
        let Some(state) = read_state() else {
            printer.out("nothing is running")?;
            return Ok(());
        };

        if request(&state, "/shutdown").is_none() {
            anyhow::bail!(
                "the `{}` run (pid {}) is not answering on port {}: it may have just finished",
                state.task,
                state.pid,
                state.port
            );
        }

        printer.out(format!("stopped {}", state.task))?;

        Ok(())
    }
}
