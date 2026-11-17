//! # Mailbox list
//!
//! The `mailbox list` command, tabling the mailboxes of the active
//! account.

use std::fmt;

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::Printer;
use pimalaya_cli::table::{Cell, Color, ContentArrangement, Row, Table};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    account::context::Account,
    email::mailbox::{Mailbox, MailboxRole},
    shared::{client::EmailClient, table::style_from_preset},
};

/// List the mailboxes of the active account.
#[derive(Debug, Parser)]
pub struct MailboxListCommand {
    /// Maximum width of the rendered table, in terminal columns.
    ///
    /// Overrides the auto-detected width, columns shrinking with an
    /// ellipsis as needed, which is what piping through `less -S` wants.
    #[arg(long = "max-width", short = 'w')]
    #[arg(value_name = "COLUMNS")]
    pub max_width: Option<u16>,
}

impl MailboxListCommand {
    /// Lists the mailboxes and prints them as a table.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut EmailClient,
    ) -> Result<()> {
        let mut mailboxes = client.list_mailboxes(false)?;
        account.apply_role_aliases(&mut mailboxes);

        let mailboxes = Mailboxes {
            preset: account.table_preset().to_string(),
            arrangement: account.table_arrangement(),
            max_width: self.max_width,
            colors: MailboxColors {
                id: account.mailboxes_list_table_id_color(),
                name: account.mailboxes_list_table_name_color(),
                role: account.mailboxes_list_table_role_color(),
            },
            mailboxes,
        };

        printer.out(mailboxes)
    }
}

/// Per-column colors of the mailboxes table.
#[derive(Clone, Copy, Debug)]
struct MailboxColors {
    id: Color,
    name: Color,
    role: Color,
}

/// The `mailbox list` output, a table of mailboxes.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Mailboxes {
    /// The `comfy_table` preset string the table renders with.
    #[serde(skip)]
    pub preset: String,
    /// The column arrangement the table renders with.
    #[serde(skip)]
    pub arrangement: ContentArrangement,
    /// The width the table is capped at, when one was asked for.
    #[serde(skip)]
    pub max_width: Option<u16>,
    #[serde(skip)]
    colors: MailboxColors,
    /// The mailboxes, in the order the backend returned them.
    pub mailboxes: Vec<Mailbox>,
}

impl fmt::Display for Mailboxes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut table = Table::new();

        let header = vec![Cell::new("ID"), Cell::new("NAME"), Cell::new("ROLE")];

        table
            .load_style(style_from_preset(&self.preset))
            .set_content_arrangement(self.arrangement.clone())
            .set_header(Row::from(header))
            .add_rows(self.mailboxes.iter().map(|m| {
                let mut row = Row::new();
                row.max_height(1);
                row.add_cell(Cell::new(&m.id).fg(self.colors.id));
                row.add_cell(Cell::new(&m.name).fg(self.colors.name));
                row.add_cell(role_cell(m.role.as_ref()).fg(self.colors.role));
                row
            }));

        if let Some(width) = self.max_width {
            table.set_width(width);
        }

        writeln!(f)?;
        writeln!(f, "{table}")
    }
}

/// Renders a role, or an empty cell when the mailbox has none.
fn role_cell(role: Option<&MailboxRole>) -> Cell {
    match role {
        Some(role) => Cell::new(role),
        None => Cell::new(""),
    }
}
