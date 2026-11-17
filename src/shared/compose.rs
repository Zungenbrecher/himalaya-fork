//! # Compose
//!
//! The top-level `compose` command: building a message, and optionally keeping
//! it as a local draft. `message compose` remains the one-shot builder; this is
//! the same build, plus a place to put it.

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::{Message, Printer};

use crate::{
    account::context::Account,
    shared::{client::EmailClient, draft, message::compose::MessageComposeCommand},
};

/// Build a message, or keep it as a local draft.
#[derive(Debug, Parser)]
pub struct ComposeCommand {
    /// Everything `message compose` takes.
    #[command(flatten)]
    pub inner: MessageComposeCommand,

    /// Save the built message as a local draft under this id, replacing any
    /// draft of that id already on disk.
    ///
    /// Writing the same id again is how a draft is edited: each compose
    /// replaces what was there, so the id stays stable while the message
    /// moves.
    #[arg(long, value_name = "ID")]
    pub save: Option<String>,

    /// List the local draft ids.
    #[arg(long)]
    pub list: bool,
}

impl ComposeCommand {
    /// Builds, saves if asked, otherwise prints as `message compose` does.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut EmailClient,
    ) -> Result<()> {
        if self.list {
            for id in draft::list()? {
                println!("{id}");
            }

            return Ok(());
        }

        if let Some(id) = &self.save {
            let raw = self.inner.raw(account, printer.is_json())?;
            let path = draft::save(id, &raw)?;

            printer.out(Message::new(format!("draft saved to {}", path.display())))?;

            return Ok(());
        }

        self.inner.execute(printer, account, client)
    }
}
