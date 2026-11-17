//! # Account command
//!
//! The `account` command, dispatching onto its subcommands.

use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use pimalaya_cli::printer::Printer;

use crate::{
    account::{
        check::AccountCheckCommand,
        list::AccountListCommand,
        write::{
            AccountAddCommand, AccountCacheCommand, AccountConfigCommand,
            AccountDefaultCommand, AccountDeleteCommand, AccountDisableCommand,
            AccountEmbeddingCommand, AccountEnableCommand, AccountPasswordCommand,
            AccountProviderCommand, AccountSignatureCommand,
        },
    },
    backend::Backend,
};

/// Manage accounts defined in the TOML configuration file.
///
/// An account is a named group of backend settings. These subcommands create
/// them, inspect them, validate their connection, write their settings back
/// and take them out of the run again.
#[derive(Debug, Subcommand)]
pub enum AccountCommand {
    #[command(visible_alias = "ls")]
    List(AccountListCommand),
    Check(AccountCheckCommand),
    Add(AccountAddCommand),
    Config(AccountConfigCommand),
    Password(AccountPasswordCommand),
    Enable(AccountEnableCommand),
    Disable(AccountDisableCommand),
    Delete(AccountDeleteCommand),
    Default(AccountDefaultCommand),
    Signature(AccountSignatureCommand),
    Embedding(AccountEmbeddingCommand),
    Provider(AccountProviderCommand),
    Cache(AccountCacheCommand),
}

impl AccountCommand {
    /// Runs the subcommand against the configuration `-c` names.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        config_paths: &[PathBuf],
        account_name: Option<&str>,
        backend: Backend,
    ) -> Result<()> {
        match self {
            Self::List(cmd) => cmd.execute(printer, config_paths),
            Self::Check(cmd) => cmd.execute(printer, config_paths, account_name, backend),
            Self::Add(cmd) => cmd.execute(printer, config_paths),
            Self::Config(cmd) => cmd.execute(printer, config_paths),
            Self::Password(cmd) => cmd.execute(printer, config_paths),
            Self::Enable(cmd) => cmd.execute(printer, config_paths),
            Self::Disable(cmd) => cmd.execute(printer, config_paths),
            Self::Delete(cmd) => cmd.execute(printer, config_paths),
            Self::Default(cmd) => cmd.execute(printer, config_paths),
            Self::Signature(cmd) => cmd.execute(printer, config_paths),
            Self::Embedding(cmd) => cmd.execute(printer, config_paths),
            Self::Provider(cmd) => cmd.execute(printer, config_paths),
            Self::Cache(cmd) => cmd.execute(printer, config_paths),
        }
    }
}
