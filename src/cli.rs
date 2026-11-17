//! # Parser
//!
//! Top-level clap parser and subcommand dispatcher, resolving the account
//! a command runs against before handing it a ready client.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use pimalaya_cli::{
    clap::{
        args::{AccountFlag, JsonFlag, LogFlags},
        parsers::path_parser,
    },
    footer, long_version,
    printer::Printer,
};
use pimalaya_config::toml::TomlConfig;

#[cfg(feature = "imap")]
use crate::imap::client::build_imap_client;
#[cfg(feature = "m2dir")]
use crate::m2dir::{cli::M2dirCommand, client::build_m2dir_client};
#[cfg(feature = "pimdir")]
use crate::pimdir::{cli::PimdirCommand, client::build_pimdir_client};
// NOTE: `EmailClient` and the `message` command host the send path, so
// they exist for any backend rather than for storage ones alone.
#[cfg(any(backend, feature = "smtp"))]
use crate::shared::{client::EmailClient, cache_cmd::CacheCommand, compose::ComposeCommand, download::DownloadCommand, events::EventsFollowCommand, index::IndexCommand, login::LoginCommand, send::SendCommand, status::{ShutdownCommand, StatusCommand}, unread::{MarkReadCommand, UnreadCommand}};
use crate::shared::{
    envelope::search::EnvelopeSearchCommand,
    mailbox::list::MailboxListCommand,
    message::read::MessageReadCommand,
};
#[cfg(backend)]
use crate::shared::message::{forward::MessageForwardCommand, reply::MessageReplyCommand};
use crate::{
    account::cli::AccountCommand,
    backend::Backend,
    config::{AccountConfig, Config, NO_CONFIG_HINT},
    diag::DebugLevel,
};

/// Top-level command-line interface parser.
#[derive(Parser, Debug)]
#[command(name = env!("CARGO_PKG_NAME"))]
#[command(author, version, about)]
#[command(long_about = concat!(
    "CLI to manage emails.\n\n",
    "First time here? Run `himalaya` with no command: it offers to generate an ",
    "account discovered from your email address, which `himalaya configure` does ",
    "again later. Everything discovery does not cover is written by hand.",
))]
#[command(long_version = long_version!())]
#[command(after_help = footer!())]
#[command(propagate_version = true, infer_subcommands = true)]
pub struct Cli {
    /// The subcommand to run.
    ///
    /// Omitted, a bare `himalaya` offers to generate a configuration when
    /// it finds none, and shows this help otherwise.
    #[command(subcommand)]
    pub cmd: Option<Command>,
    #[command(flatten)]
    pub config: ConfigPathsArg,
    #[command(flatten)]
    pub account: AccountFlag,
    /// Force a specific backend for cross-protocol commands.
    ///
    /// Only the shared commands read it, the protocol-specific ones always
    /// using their own backend. `auto`, the default, picks the first
    /// configured backend the command supports; an explicit value bails when
    /// the account has no such block, or the command no such implementation.
    #[arg(long, global = true, hide = true, default_value_t)]
    pub backend: Backend,
    #[command(flatten)]
    pub json: JsonFlag,
    /// Turn on this program's own diagnostics.
    ///
    /// `cost` reports what the run spent: every IMAP round trip, every cache
    /// action, every embedding request and every local evaluation pass, each
    /// with when it started, how long it took and how many rows and bytes it
    /// moved, closing with one summary line per command. `search` reports what
    /// a search asked and what came back: the query and the clauses it parsed
    /// into, which surface answered and why, the candidates seen and the hits
    /// kept, and every result returned. `both` turns on both, `none` — the
    /// default — neither.
    ///
    /// The level holds for the whole process, so it covers every account the
    /// invocation touches; it is not an account setting. It composes with
    /// `--log-level`, which becomes the default for every crate while these
    /// channels are raised above it, and leaves `--log-file` alone.
    #[arg(long = "debug", global = true, value_enum, default_value_t)]
    #[arg(name = "debug", value_name = "LEVEL")]
    pub debug: DebugLevel,
    #[command(flatten)]
    pub log: LogFlags,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    // ---- 用户面：只读写 ----
    /// 列出未读邮件。
    #[cfg(feature = "imap")]
    #[command(name = "search-unread")]
    SearchUnread(UnreadCommand),
    /// 把邮件标为已读。
    #[cfg(feature = "imap")]
    #[command(name = "mark-read")]
    MarkRead(MarkReadCommand),
    /// 在全部邮件里搜索。
    #[cfg(backend)]
    Search(EnvelopeSearchCommand),
    /// 读一封或多封邮件的正文。
    #[cfg(backend)]
    Read(MessageReadCommand),
    /// 列出目录结构。
    #[cfg(backend)]
    Folders(MailboxListCommand),
    /// 维护本地副本：补、重建、校验。
    #[cfg(feature = "imap")]
    #[command(subcommand)]
    Utility(UtilityCommand),
    /// Report what the running task is doing.
    Status(StatusCommand),
    /// Stop the running task.
    Shutdown(ShutdownCommand),
    /// Start the resident client, or report the one already running.
    #[cfg(feature = "imap")]
    Login(LoginCommand),
    /// Read the log of new messages.
    #[cfg(feature = "imap")]
    Events(EventsFollowCommand),
    Compose(ComposeCommand),
    /// Build a reply to a message, writing it to stdout; sending is `send`.
    #[cfg(backend)]
    #[command(visible_alias = "re")]
    Reply(MessageReplyCommand),
    /// Build a forward of a message, writing it to stdout; sending is `send`.
    #[cfg(backend)]
    #[command(visible_alias = "fwd")]
    Forward(MessageForwardCommand),
    Send(SendCommand),
    #[command(subcommand)]
    Account(AccountCommand),
}

/// Path to the TOML configuration file.
///
/// Declared here rather than taken from pimalaya-cli, so the environment
/// variable carries this product's name.
#[derive(Debug, Default, Parser)]
pub struct ConfigPathsArg {
    /// Override the default configuration file path.
    ///
    /// The path is shell-expanded then canonicalized. It is given once:
    /// repeating the flag is refused rather than merged, and no overlay is
    /// ever laid over the file that names the accounts.
    ///
    /// No delimiter splits a value: on Windows a `:` belongs to the drive
    /// letter, so `C:\…` would otherwise be read as two paths.
    #[arg(long = "config", short = 'c', global = true, env = "HIMALAYA_CONFIG")]
    #[arg(name = "config_path", value_name = "PATH", value_parser = path_parser)]
    pub path: Option<PathBuf>,
}

impl ConfigPathsArg {
    /// The path the flag or the environment variable named, as a slice of
    /// at most one.
    ///
    /// The command tree below takes `&[PathBuf]`, so handing it a slice
    /// keeps the change in the argument rather than spreading through every
    /// command that loads a configuration.
    pub fn paths(&self) -> &[PathBuf] {
        self.path.as_slice()
    }
}

/// Resolves the account a command runs against, returning the leftover
/// global config, the account name and its config.
///
/// A missing configuration is reported, pointing at `account add` rather
/// than at a wizard whose job that command now does.
pub(crate) fn resolve_account(
    _printer: &mut impl Printer,
    config_paths: &[PathBuf],
    account_name: Option<&str>,
) -> Result<(Config, String, AccountConfig)> {
    let mut config = match Config::from_paths_or_default(config_paths)? {
        Some(config) => config,
        None => {
            // NOTE: the target path is where `-c` pointed, so a mistyped
            // path shows up as itself rather than as a generic first run.
            let path = Config::target_path(config_paths)?;

            bail!(
                "No configuration found at {}, {NO_CONFIG_HINT}",
                path.display(),
            )
        }
    };

    // NOTE: an empty name and `default` both mean the default account,
    // which is the next block's business.
    let named = account_name.filter(|name| !name.is_empty() && *name != "default");

    if let Some(name) = named.filter(|name| !config.accounts.contains_key(*name)) {
        let mut names: Vec<&str> = config.accounts.keys().map(String::as_str).collect();
        names.sort_unstable();

        bail!(
            "Account `{name}` not found, the configuration holds: {}",
            names.join(", "),
        );
    }

    let Some((name, account_config)) = config.take_account(account_name)? else {
        bail!(
            "No default account found, name one with `-a <NAME>` or mark one with `default = true`"
        );
    };

    Ok((config, name, account_config))
}

impl Command {
    /// Opens the client the subcommand needs, then runs it against the
    /// account `-a` names, or the default one.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        config_paths: &[PathBuf],
        account_name: Option<&str>,
        backend: Backend,
    ) -> Result<()> {
        // NOTE: `login` is the one process that holds the accounts, and the rule
        // is that no command opens a connection of its own behind its back.
        // `status` reads the cache, `login` starts the process, `shutdown` stops
        // it, and `account` edits the file the process would read, so those four
        // answer with none published; everything else refuses until `login` runs.
        if needs_login(&self) && crate::shared::progress::read_state().is_none() {
            bail!(
                "no `login` is running — start it with `himalaya login` first. \
                 `status` is the only command that answers without one."
            );
        }

        match self {
            // ---- 用户面：只读写 ----
            #[cfg(feature = "imap")]
            Self::SearchUnread(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;

                if let Some(state) = crate::shared::progress::read_state()
                    && state.task == crate::shared::login::TASK
                    && let Some(answer) = crate::shared::rpc::forward_unread(
                        &state,
                        &name,
                        cmd.folder.as_deref(),
                        cmd.count,
                        cmd.max,
                        printer.is_json(),
                    )
                {
                    if let Some(err) = answer.error.clone() {
                        log::warn!("the login process could not answer `search-unread`: {err}");
                    }

                    if answer.ok {
                        return answer.print();
                    }
                }

                let (mut account, mut client) = build_imap_client(config, name, account_config)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(feature = "imap")]
            Self::MarkRead(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;

                if let Some(state) = crate::shared::progress::read_state()
                    && state.task == crate::shared::login::TASK
                    && let Some(answer) = crate::shared::rpc::forward_mark(
                        &state,
                        &name,
                        &cmd.message_ids.inner,
                        false,
                        printer.is_json(),
                    )
                {
                    if let Some(err) = answer.error.clone() {
                        log::warn!("the login process could not answer `mark-read`: {err}");
                    }

                    if answer.ok {
                        return answer.print();
                    }
                }

                let (mut account, mut client) = build_imap_client(config, name, account_config)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(backend)]
            Self::Search(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;

                // NOTE: 搜索先问常驻进程，理由和 `search-unread` 一样，只是这次
                // 贵在自动机而不是握手：自动机块有几百兆，一个独立进程每次都要
                // 从磁盘读一遍才答得出一句 `body`，那几秒全花在这上面；常驻进程
                // 打开一次就一直持有。`--backend` 钉到别的协议时不问，那账号不是
                // 这座进程能答的。
                #[cfg(feature = "imap")]
                if backend.allows_imap()
                    && let Some(state) = crate::shared::progress::read_state()
                    && state.task == crate::shared::login::TASK
                    && let Some(answer) = crate::shared::rpc::forward_envelope_search(
                        &state,
                        &name,
                        &cmd.mailbox.names,
                        cmd.max,
                        cmd.recipient,
                        cmd.has_attachment,
                        cmd.thread,
                        cmd.query.as_deref().unwrap_or_default(),
                        printer.is_json(),
                    )
                {
                    if let Some(err) = answer.error.clone() {
                        log::warn!("the login process could not answer `search`: {err}");
                    }

                    if answer.ok {
                        return answer.print();
                    }
                }

                let (mut account, mut client) =
                    EmailClient::new(config, &name, account_config, backend)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(backend)]
            Self::Read(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;

                if let Some(state) = crate::shared::progress::read_state()
                    && state.task == crate::shared::login::TASK
                    && let Some(answer) = crate::shared::rpc::forward_read(
                        &state,
                        &name,
                        &cmd.message_ids.inner,
                        &cmd.folder.iter().cloned().collect::<Vec<String>>(),
                        cmd.online,
                        cmd.raw,
                        cmd.no_seen,
                        printer.is_json(),
                    )
                {
                    if let Some(err) = answer.error.clone() {
                        log::warn!("the login process could not answer `read`: {err}");
                    }

                    if answer.ok {
                        return answer.print();
                    }
                }

                let (mut account, mut client) =
                    EmailClient::new(config, &name, account_config, backend)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(backend)]
            Self::Folders(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;

                if let Some(state) = crate::shared::progress::read_state()
                    && state.task == crate::shared::login::TASK
                    && let Some(answer) =
                        crate::shared::rpc::forward_folders(&state, &name, printer.is_json())
                {
                    if let Some(err) = answer.error.clone() {
                        log::warn!("the login process could not answer `folders`: {err}");
                    }

                    if answer.ok {
                        return answer.print();
                    }
                }

                let (mut account, mut client) =
                    EmailClient::new(config, &name, account_config, backend)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(feature = "imap")]
            Self::Utility(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;
                let (mut account, mut client) = build_imap_client(config, name, account_config)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(all(feature = "imap", backend))]
            Self::Compose(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;
                let (mut account, mut client) =
                    EmailClient::new(config, &name, account_config, backend)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(all(feature = "imap", backend))]
            Self::Reply(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;
                let (mut account, mut client) =
                    EmailClient::new(config, &name, account_config, backend)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            #[cfg(all(feature = "imap", backend))]
            Self::Forward(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;
                let (mut account, mut client) =
                    EmailClient::new(config, &name, account_config, backend)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            Self::Send(cmd) => {
                let (config, name, account_config) =
                    resolve_account(printer, config_paths, account_name)?;
                let (mut account, mut client) =
                    EmailClient::new(config, &name, account_config, backend)?;
                cmd.execute(printer, &mut account, &mut client)
            }
            Self::Status(cmd) => cmd.execute(printer, config_paths, account_name),
            Self::Shutdown(cmd) => cmd.execute(printer),
            #[cfg(feature = "imap")]
            Self::Login(cmd) => cmd.execute(printer, config_paths, account_name),
            #[cfg(feature = "imap")]
            Self::Events(cmd) => cmd.execute(printer),
            Self::Account(cmd) => cmd.execute(printer, config_paths, account_name, backend),
        }
    }
}

/// Whether a command has to be answered by a logged-in process.
///
/// `status` reads the cache, `login` starts the process, `shutdown` stops it and
/// `account` edits the configuration file the process would read, so those four
/// answer with none published. Every other command acts on mail, and a login is
/// the only thing allowed to do that.
fn needs_login(cmd: &Command) -> bool {
    match cmd {
        Command::Status(_) | Command::Shutdown(_) | Command::Account(_) => false,
        #[cfg(feature = "imap")]
        Command::Login(_) => false,
        _ => true,
    }
}

/// 维护本地副本的动作。
#[cfg(feature = "imap")]
#[derive(Debug, Subcommand)]
pub enum UtilityCommand {
    /// 补信封与正文的缺口。
    Download(DownloadCommand),
    /// 重建搜索索引。
    Index(IndexCommand),
    /// 修缓存的边、整体重建，或只校验。
    #[command(subcommand)]
    Cache(CacheCommand),
    /// 重建后缀自动机。
    Sam(crate::shared::sam_cmd::SamRebuildCommand),
}

#[cfg(feature = "imap")]
impl UtilityCommand {
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut crate::account::context::Account,
        client: &mut crate::imap::client::ImapClient,
    ) -> Result<()> {
        match self {
            Self::Download(cmd) => cmd.execute(printer, account, client),
            Self::Index(cmd) => cmd.execute(printer, account, client),
            Self::Cache(cmd) => cmd.execute(printer, account, client),
            Self::Sam(cmd) => crate::shared::sam_cmd::SamCommand::Rebuild(cmd)
                .execute(printer, account, client),
        }
    }
}
