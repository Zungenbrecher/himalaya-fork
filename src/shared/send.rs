//! # Send
//!
//! The top-level `send` command: delivering a message, or a local draft.
//! `message send` remains the delivery of a message that is already formed;
//! this adds the draft as a source.

use anyhow::{Context, Result};
use clap::Parser;
use pimalaya_cli::printer::{Message, Printer};

use crate::{
    account::context::Account,
    shared::{client::EmailClient, draft, message::send::MessageSendCommand},
};

/// Deliver a message, or a local draft.
#[derive(Debug, Parser)]
pub struct SendCommand {
    /// Everything `message send` takes.
    #[command(flatten)]
    pub inner: MessageSendCommand,

    /// Deliver a local draft instead of a message given on the command line,
    /// and delete it afterwards unless `--keep` is passed.
    #[arg(long, value_name = "ID")]
    pub draft: Option<String>,

    /// Keep the draft on disk after sending it, instead of deleting it.
    #[arg(long)]
    pub keep: bool,
}

impl SendCommand {
    /// Delivers, cleaning the draft up unless `--keep` was asked for.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut EmailClient,
    ) -> Result<()> {
        let Some(id) = self.draft.as_deref() else {
            return self.inner.execute(printer, account, client);
        };

        // NOTE: a draft is only a draft once it can be sent. Check the two
        // headers no delivery can do without before anything is asked of a
        // server, so a half-written draft fails here rather than there.
        let raw = draft::read(id)?;

        // NOTE: the check is a header scan, not a full parse: `From:` and
        // `To:` are the two a delivery cannot do without, and a draft that
        // has them is good enough to send even if a parser would complain
        // about some later part.
        let text = String::from_utf8_lossy(&raw);
        let has_from = text
            .lines()
            .take_while(|line| !line.trim().is_empty())
            .any(|line| line.starts_with("From:"));
        let has_to = text
            .lines()
            .take_while(|line| !line.trim().is_empty())
            .any(|line| line.starts_with("To:"));

        if !has_from {
            anyhow::bail!("draft `{id}` has no `From:` address: set it with compose --from");
        }
        if !has_to {
            anyhow::bail!("draft `{id}` has no `To:` address: set it with compose --to");
        }

        let mut inner = self.inner;
        inner.message.raw = vec![String::from_utf8(raw).context("draft is not valid UTF-8")?];

        inner.execute(printer, account, client)?;

        if !self.keep {
            draft::delete(id)?;
        }

        printer.out(Message::new(format!(
            "sent draft `{id}`{}",
            if self.keep { " (kept)" } else { "" }
        )))
    }
}
