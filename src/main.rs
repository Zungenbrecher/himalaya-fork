//! # Himalaya
//!
//! A CLI to manage emails, and the crate architecture (header-001): the
//! behavioural contract lives in cairn/spec/, the manual provider test
//! reports in cairn/spec/testing/, the history in cairn/log/, the shared
//! conventions in the [Pimalaya ARCHITECTURE][pimalaya].
//!
//! [pimalaya]: https://github.com/pimalaya/.github/blob/master/ARCHITECTURE.md
//!
//! ## Place in the stack
//!
//! An application, the top of the Pimalaya stack: it writes no protocol
//! and no storage logic of its own and ships no library target, only this
//! binary. A thin shell driving the sans-I/O io-* libraries below it,
//! consuming their blocking `*Std` clients and rendering the results.
//!
//! ## Backends and plumbing
//!
//! The network backends are io-imap, io-jmap, io-gmail, io-msgraph,
//! io-smtp and io-managesieve, plus the native Feishu user mail API; the
//! local ones are io-maildir, io-m2dir, io-mbox and io-pimdir.
//! Account discovery comes from io-pim-discovery: Mozilla autoconfig,
//! PACC, RFC 6186 SRV, RFC 8620 JMAP resolve.
//!
//! The CLI plumbing, TOML loading and blocking stream runtime come from
//! pimalaya-cli, pimalaya-config and pimalaya-stream. Every backend sits
//! behind its own cargo feature, so a build ships only the protocols it
//! needs.
//!
//! ## Command families
//!
//! The command tree ([`cli`], `Command`) splits in three. The shared API
//! (mailbox, envelope, flag, message, attachment) is the cross-protocol
//! least-common-denominator surface, behaving the same whatever backend
//! serves the active account.
//!
//! The protocol-specific APIs (imap, jmap, gmail, msgraph, maildir,
//! m2dir, mbox, pimdir, smtp, sieve) each expose the full surface of one backend,
//! including operations the shared API cannot model. The meta commands
//! cover account configuration, completions, man pages and JSON Schemas.
//!
//! ## Shared commands and backend selection
//!
//! The shared commands run over a [`shared::client`] `EmailClient` owning
//! one `BackendClient` variant per compiled-in backend. Native APIs take
//! precedence, an API-derived cache follows, and IMAP/SMTP is the configured
//! fallback. Explicit `--backend` pins one backend instead.
//!
//! Each shared method matches the active backend and calls its
//! per-protocol adapter, which converts io-* results into the CLI's own
//! [`email`] shared types. The active [`account`] context is threaded as
//! a sibling argument through every `execute` chain.
//!
//! ## Protocol-specific commands
//!
//! Each protocol module builds its client via a `build_<proto>_client`
//! helper and a `<Proto>Client` wrapper that derefs onto the io-* `*Std`
//! client, ignoring `--backend`. Subcommands are clap-derived structs
//! with an `execute` method the module's command enum dispatches to.
//!
//! The imap command mirrors IMAP's flat command list, gmail and msgraph
//! track their REST resource domains one-to-one, and the filesystem
//! backends expose only what maps to their on-disk layout, leaving MIME
//! rendering to the shared commands.
//!
//! ## Configuration and output
//!
//! Config is loaded by pimalaya-config from the first existing canonical
//! path, or the `-c` override, later paths deep-merged on top. The schema
//! ([`config`]) is multi-account: a top-level block plus named account
//! blocks carrying optional per-backend sub-blocks.
//!
//! Bare `himalaya` runs the interactive [`wizard`], which discovers an
//! account and offers to save it, or prints it on stdout when redirected;
//! it is also proposed when a command finds no config. A config that
//! exists but lacks the requested account is a hard error.
//!
//! Output follows the Pimalaya rule: data and errors go to stdout through
//! the printer, `--json` switching every command to JSON, and stderr
//! carries logs only. Each command's doc comment is its `--help`, so
//! `himalaya <command> --help` is the canonical usage reference.
//!
//! ## Diagnostics
//!
//! The shared logger offers one knob, a level for every crate at once, and
//! the two questions a debugged run asks are subjects rather than volumes:
//! what the run spent, and what a search asked and found. The global
//! `--debug <LEVEL>` flag answers those two — `cost` and `search`, or
//! `both` — as two channels of this program's own ([`diag`]), raised above
//! the level `--log-level` names rather than replacing it. They are
//! ordinary log lines, `key=value` within the shared logger's own format,
//! so this program owns no logger and a run without the flag logs exactly
//! what it logged before, whatever level it is given.

mod account;
mod adapter;
mod backend;
mod body;
mod cache;
mod cli;
mod config;
mod diag;
mod email;
mod error;
#[cfg(feature = "feishu")]
mod feishu;
#[cfg(feature = "gmail")]
mod gmail;
#[cfg(feature = "imap")]
mod imap;
#[cfg(feature = "jmap")]
mod jmap;
mod json_schema;
mod link;
#[cfg(feature = "m2dir")]
mod m2dir;
#[cfg(feature = "maildir")]
mod maildir;
#[cfg(feature = "mbox")]
mod mbox;
#[cfg(feature = "msgraph")]
mod msgraph;
#[cfg(feature = "pimdir")]
mod pimdir;
mod provider;
mod resident;
mod shared;
#[cfg(feature = "sieve")]
mod sieve;
#[cfg(feature = "smtp")]
mod smtp;
#[cfg(feature = "wizard")]
mod wizard;

use std::{
    path::PathBuf,
    time::Instant,
};

use anyhow::Result;
use clap::{CommandFactory, Parser};
use pimalaya_cli::{clap::args::LogFlags, log::Logger, printer::StdoutPrinter};
use pimalaya_config::toml::TomlConfig;

use crate::{
    cli::{Cli, Command},
    config::Config,
};

/// Refuses a mail command that names a disabled account.
///
/// The configuration keeps the account, its caches and its credential; the
/// run alone is refused, and the error names the way back. Nothing here
/// reaches a server, a disabled account being out of the run entirely.
fn ensure_enabled(config_paths: &[PathBuf], account: Option<&str>) -> Result<()> {
    let Some(config) = Config::from_paths_or_default(config_paths)? else {
        return Ok(());
    };

    // NOTE: an unknown name is left to the resolution that reports it, so
    // this check never masks "no such account" with "disabled".
    let (name, account) = match account {
        Some(name) => match config.accounts.get(name) {
            Some(account) => (name.to_owned(), account),
            None => return Ok(()),
        },
        None => match config.accounts.iter().find(|(_, account)| account.default) {
            Some((name, account)) => (name.clone(), account),
            None => return Ok(()),
        },
    };

    if account.enabled {
        return Ok(());
    }

    anyhow::bail!("account `{name}` is disabled: run `himalaya account enable {name}` first")
}

fn main() {
    let cli = Cli::parse();
    let mut printer = StdoutPrinter::new(&cli.json);
    let result = execute(cli, &mut printer);
    error::eval(&mut printer, result);
}

fn execute(cli: Cli, printer: &mut StdoutPrinter) -> Result<()> {
    // NOTE: the logger is the shared crate's and is installed once per
    // process, so the environment is the only channel left open to a caller
    // that does not own it. `--debug` renders its channels into a per-target
    // `RUST_LOG` filter, and hands the logger no level of its own: the level
    // asked for, if any, has gone into that string as its leading default
    // directive, which is what lets the two flags compose instead of one
    // discarding the other.
    let filter = diag::render_filter(cli.debug, cli.log.level);
    if !filter.is_empty() {
        // SAFETY: nothing else runs at this point. The process is on its
        // startup path, single-threaded, before any account is resolved, any
        // client is opened and any thread a runtime or a backend may spawn;
        // the only reader of the variable is the logger initialised on the
        // next line, by this same thread, and it reads it once.
        unsafe { std::env::set_var("RUST_LOG", filter) };
    }

    // What the channels may emit at all, which is not the same question as
    // what the logger lets through: without `--debug` the process logs exactly
    // what it logged before, whatever level it was given.
    diag::install(cli.debug);

    Logger::try_init(&LogFlags {
        level: None,
        file: cli.log.file.clone(),
    })?;

    let started = Instant::now();
    let config = cli.config.paths();
    let account = cli.account.name.as_deref();
    let backend = cli.backend;

    let result = match cli.cmd {
        // NOTE: the `account` subcommands are how a disabled account is
        // brought back, so they run against it; every other command is a
        // mail operation and is refused while it is disabled.
        Some(cmd) if matches!(cmd, Command::Account(_)) => {
            cmd.execute(printer, config, account, backend)
        }
        Some(cmd) => ensure_enabled(config, account)
            .and_then(|()| cmd.execute(printer, config, account, backend)),
        None => meet_bare_invocation(printer, config, account.is_some()),
    };

    // The one line closing the command, whatever it did: what the run took,
    // and how much of it went to the network, to local evaluation and to
    // writes.
    diag::cost_summary(started.elapsed().as_millis() as u64);

    result
}

/// Meets a bare `himalaya`, which is where a newcomer lands.
///
/// A bare `himalaya` meets the help, which names `account add`.
fn meet_bare_invocation(
    _printer: &mut StdoutPrinter,
    _config_paths: &[PathBuf],
    _named_account: bool,
) -> Result<()> {
    Cli::command().print_help()?;

    Ok(())
}
