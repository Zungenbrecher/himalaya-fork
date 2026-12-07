//! # Unread
//!
//! Reading and writing the local read state.
//!
//! A provider's `\Seen` flag is not evidence. Feishu reports it on every
//! message regardless of what its own client shows, so a client that believes
//! the flag answers "nothing is unread" over a mailbox holding fifteen unread
//! messages — and cannot tell that answer from a true one.
//!
//! So the read state is the cache's own. A message is unseen when the pull that
//! first brought it in found it above the cursor, and seen when someone said so.
//! Nothing a server reports changes it. `flag` refuses `seen` outright and
//! points here, which is what keeps one meaning attached to one word.
//!
//! A mark is written to both ends. The server is told as a matter of course —
//! a mailbox shared with another client would otherwise never learn what this
//! one did — and its answer is not read: a provider that lies about the flag it
//! stores cannot be allowed to decide whether the mark happened.

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::{Message, Printer};

use crate::{
    account::context::Account,
    email::flag::{Flag, FlagOp, IanaFlag},
    imap::{backend::Probe, client::ImapClient},
    shared::{flag::arg::MessageIdsArg, mailbox::arg::resolve_mailbox_or_default},
};

/// List the messages held as unseen.
///
/// Local state only: no server is asked, which is what makes the answer the
/// same whatever the provider claims about `\Seen`.
#[derive(Debug, Parser)]
pub struct UnreadCommand {
    /// The folder to list, instead of every folder the account holds.
    #[arg(short = 'f', long = "folder", value_name = "NAME")]
    pub folder: Option<String>,

    /// Print the count instead of the messages.
    ///
    /// No short form: `-c` belongs to `--config`, and a command spelling it
    /// twice is refused when clap checks its own arguments.
    #[arg(long)]
    pub count: bool,

    /// The maximum number of messages to list.
    #[arg(short = 'n', long = "max", value_name = "N", default_value_t = 50)]
    pub max: u32,
}

impl UnreadCommand {
    /// Answers from the cache, and says so when there is no cache to answer
    /// from.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        if client.cache().is_none() {
            anyhow::bail!(
                "this account has no local cache, so it cannot hold a read state.\n\
                 Add an `[accounts.<name>.imap.cache]` block with `enabled = true`."
            );
        }

        let key = crate::imap::backend::CACHE_ACCOUNT.to_owned();
        let folder = self
            .folder
            .as_deref()
            .map(|name| account.resolve_mailbox(name).to_string());

        // NOTE: the cache answers only as far as the last pull reached, so the
        // pull runs first. A sync that cannot happen is an error: an answer
        // about mail that stopped arriving when the last run ended is a quiet
        // lie, and this is the command that must not tell one.
        // NOTE: probing first is what keeps this from costing a search per
        // folder: a folder whose `UIDNEXT` has not moved past its cursor is
        // skipped outright.
        match &folder {
            Some(name) => match client.probe(name)? {
                Probe::Behind(_) => {
                    client
                        .catch_up(name)
                        .map_err(|err| anyhow::anyhow!("syncing `{name}` failed: {err}"))?;
                }
                Probe::Current => {}
                // NOTE: a folder the server would not describe is said out loud
                // rather than counted as one holding nothing new, which is what
                // answering zero would have meant.
                Probe::Unreachable(mechanism) => {
                    log::warn!(
                        "freshness not confirmed for `{name}`: mechanism={} retryable={}",
                        mechanism.as_str(),
                        mechanism.retryable(),
                    );
                }
            },
            None => {
                let caught = client.catch_up_all()?;
                for name in &caught.unreachable {
                    log::warn!(
                        "freshness not confirmed for `{name}`: the server did not answer the check"
                    );
                }
            }
        }

        let Some(cache) = client.cache() else {
            return Ok(());
        };
        let folder = folder.as_deref();

        if self.count {
            let count = cache.count_unseen(&key, folder);
            printer.out(Message::new(count.to_string()))?;
            return Ok(());
        }

        let rows = cache.unread_envelopes(&key, folder, self.max);

        if rows.is_empty() {
            printer.out(Message::new("no unseen message".to_owned()))?;
            return Ok(());
        }

        for (mailbox, envelope) in rows {
            printer.out(Message::new(format!(
                "{mailbox}\t{}\t{}\t{}",
                envelope.id,
                envelope
                    .date
                    .map(|date| date.with_timezone(&chrono::Local).to_rfc3339())
                    .unwrap_or_default(),
                envelope.subject,
            )))?;
        }

        Ok(())
    }
}

/// Mark messages read.
#[derive(Debug, Parser)]
pub struct MarkReadCommand {
    #[command(flatten)]
    pub message_ids: MessageIdsArg,
}

impl MarkReadCommand {
    /// Writes the local mark, then tells the server.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        mark(self.message_ids, printer, account, client, false)
    }
}

/// Mark messages unseen.
#[derive(Debug, Parser)]
pub struct MarkUnreadCommand {
    #[command(flatten)]
    pub message_ids: MessageIdsArg,
}

impl MarkUnreadCommand {
    /// Writes the local mark, then tells the server.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut ImapClient,
    ) -> Result<()> {
        mark(self.message_ids, printer, account, client, true)
    }
}

/// Writes one read state locally, then pushes it.
///
/// An id names its message together with the folder holding it, written
/// `<FOLDER>/<ID>` — the two columns `search-unread` prints. A uid alone is not
/// an id: every folder numbers its own mail, so `909806` is an inbox message
/// and a batch-alert message both, and only the folder says which one is meant.
/// The split is on the last slash, so a folder carrying one in its own name
/// (`同步问题/冲突`) still parses.
fn mark(
    message_ids: MessageIdsArg,
    printer: &mut impl Printer,
    account: &mut Account,
    client: &mut ImapClient,
    unseen: bool,
) -> Result<()> {
    let mut targets: Vec<(String, Vec<u32>)> = Vec::new();

    for raw in &message_ids.inner {
        let Some((mailbox, id)) = raw.rsplit_once('/') else {
            anyhow::bail!(
                "`{raw}` names no folder: an id is `<FOLDER>/<ID>`, the two columns `search-unread` prints"
            );
        };

        let Ok(uid) = id.trim().parse::<u32>() else {
            anyhow::bail!("`{id}` in `{raw}` is not a message id");
        };

        let mailbox = resolve_mailbox_or_default(account, Some(mailbox.trim()));

        match targets.iter_mut().find(|(name, _)| name == &mailbox) {
            Some((_, uids)) => uids.push(uid),
            None => targets.push((mailbox, vec![uid])),
        }
    }

    if targets.is_empty() {
        anyhow::bail!("no message id given");
    }

    let key = crate::imap::backend::CACHE_ACCOUNT.to_owned();
    let mut changed = 0u32;

    for (mailbox, uids) in &targets {
        let local = {
            let Some(cache) = client.cache() else {
                anyhow::bail!(
                    "this account has no local cache, so it cannot hold a read state.\n\
                     Add an `[accounts.<name>.imap.cache]` block with `enabled = true`."
                );
            };

            let Some(state) = cache.mailbox_state(&key, mailbox) else {
                anyhow::bail!("`{mailbox}` holds no cached message, so there is nothing to mark");
            };

            cache
                .set_unseen(&key, mailbox, state.uidvalidity, uids, unseen)
                .unwrap_or(0)
        };

        changed += local;

        // NOTE: the mark is written to both ends, and the server's answer is not
        // read. The cache already holds the state; a provider that refuses the
        // flag, or reports one it does not mean, cannot make the mark un-happen.
        // Neither can a message the server has since dropped: its row stays
        // here, and this is what clears it.
        let id_texts: Vec<String> = uids.iter().map(u32::to_string).collect();
        let ids: Vec<&str> = id_texts.iter().map(String::as_str).collect();
        let flag = Flag::from_iana(IanaFlag::Seen);
        let op = if unseen { FlagOp::Remove } else { FlagOp::Add };
        let _ = client.store_flags(mailbox, &ids, &[flag], op);

        // NOTE: 已读即不再是“新邮件”。事件随读删掉，消费者就不会被一封它已经
        // 看过的邮件再叫一次。反过来标未读不补事件：那封信不是新到的。
        if !unseen
            && let Ok(store) = crate::shared::events::EventStore::open()
        {
            for uid in uids {
                let _ = store.forget(mailbox, *uid);
            }
        }
    }

    printer.out(Message::new(format!(
        "{changed} message(s) marked {}",
        if unseen { "unseen" } else { "read" }
    )))?;

    Ok(())
}
