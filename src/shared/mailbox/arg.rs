//! # Folder argument
//!
//! The `-f/--folder` flag every shared command targeting a folder takes, and
//! the alias resolution behind it.
//!
//! A folder is what IMAP calls a mailbox and what an account holds several
//! of; the account itself is named by `-a/--account`, never by this flag.

use anyhow::{Result, bail};
use clap::Parser;

use crate::{account::context::Account, email::mailbox::MailboxRole};

/// The `-f/--folder` flag of a command targeting folders.
#[derive(Clone, Debug, Default, Parser)]
pub struct MailboxArg {
    /// Folder name, alias, role or backend-native id.
    ///
    /// The value is looked up against `mailbox.alias` case-insensitively,
    /// then against the mailbox roles the backend knows (inbox, sent,
    /// drafts, trash...), and passed through verbatim when nothing matches.
    /// Omitted, a command that reads or writes one folder reads or writes
    /// the inbox, and `envelope search`, which is answered for the account,
    /// is left as wide as the account. Repeat it for a command that answers
    /// for several folders; one that acts on a single folder refuses a
    /// second.
    #[arg(short = 'f', long = "folder", value_name = "NAME", alias = "mailbox", hide = true)]
    pub names: Vec<String>,
}

impl MailboxArg {
    /// Resolves the one folder this command acts on, through the aliases.
    ///
    /// Omitted, the folder is the inbox, as the `inbox` alias or role names
    /// it. A command acting on one folder answers a second name by refusing
    /// it rather than by silently picking one.
    pub fn resolve(&self, account: &Account) -> Result<String> {
        match self.names.as_slice() {
            [] => Ok(resolve_mailbox_or_default(account, None)),
            [one] => Ok(resolve_mailbox(account, one)),
            many => bail!(
                "`-f/--folder` names {} folders, and this command acts on one: \
                 give one name, or a command that answers for several",
                many.len()
            ),
        }
    }

    /// Every folder named, resolved, in the order given.
    ///
    /// Empty when none was named: a caller answering for the account reads
    /// that as "as wide as the account".
    pub fn all(&self, account: &Account) -> Vec<String> {
        self.names
            .iter()
            .map(|name| resolve_mailbox(account, name))
            .collect()
    }
}

/// Resolves an optional folder name through the aliases, falling back to
/// the inbox.
///
/// An omitted folder is the `inbox` alias when set, and the `inbox` role
/// otherwise, which the client maps onto the backend's own inbox.
pub fn resolve_mailbox_or_default(account: &Account, name: Option<&str>) -> String {
    resolve_mailbox(account, name.unwrap_or(MailboxRole::Inbox.as_str()))
}

/// Resolves one folder name through the account's aliases, a name carrying
/// no alias standing as it is spelled.
fn resolve_mailbox(account: &Account, name: &str) -> String {
    account.resolve_mailbox(name).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, MailboxConfig};

    #[test]
    fn omitted_folder_is_the_inbox_alias_else_the_inbox_role() {
        let bare = Account::from(Config::default());
        assert_eq!(resolve_mailbox_or_default(&bare, None), "inbox");

        let aliased = Account::from(Config {
            mailbox: MailboxConfig {
                aliases: [("inbox".to_string(), "raw-id".to_string())].into(),
                ..MailboxConfig::default()
            },
            ..Config::default()
        });
        assert_eq!(resolve_mailbox_or_default(&aliased, None), "raw-id");
        assert_eq!(resolve_mailbox_or_default(&aliased, Some("Sent")), "Sent");
    }

    #[test]
    fn one_folder_narrows_a_search_and_an_omitted_one_does_not() {
        let aliased = Account::from(Config {
            mailbox: MailboxConfig {
                aliases: [("inbox".to_string(), "raw-id".to_string())].into(),
                ..MailboxConfig::default()
            },
            ..Config::default()
        });

        let named = MailboxArg {
            names: vec!["Inbox".into()],
        };
        assert_eq!(named.all(&aliased), ["raw-id"]);

        assert!(
            MailboxArg::default().all(&aliased).is_empty(),
            "an omitted folder leaves a search as wide as the account",
        );
    }

    #[test]
    fn several_folders_are_refused_where_one_is_acted_on() {
        let bare = Account::from(Config::default());
        let many = MailboxArg {
            names: vec!["INBOX".into(), "Sent".into()],
        };

        assert!(many.resolve(&bare).is_err());
        assert_eq!(many.all(&bare), ["INBOX", "Sent"]);
    }
}
