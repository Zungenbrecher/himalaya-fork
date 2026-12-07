//! # Envelope list
//!
//! The `envelope list` command, tabling one page of a mailbox.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use anyhow::Result;
use chrono::{DateTime, FixedOffset, Local, NaiveDate};
use clap::Parser;
use humansize::{BINARY, format_size};
use pimalaya_cli::printer::Printer;
use pimalaya_cli::table::{
    Cell, CellAlignment, Color, ColumnConstraint, ContentArrangement, Row, Table, sanitize,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    account::context::Account,
    email::{
        address::Address,
        envelope::Envelope,
        flag::Flag,
        search::provenance::{SearchProvenance, StaleCache, StaleReason},
    },
    shared::{client::EmailClient, mailbox::arg::MailboxArg, table::style_from_preset},
};

/// List the envelopes of a mailbox, most recent first.
///
/// `envelope search` is the same listing with a filter and a sort.
#[derive(Debug, Parser)]
pub struct EnvelopeListCommand {
    /// Read the account itself rather than the local cache.
    ///
    /// The cache answers first by default; this asks the account instead,
    /// trading the cache's speed for the account's freshness.
    #[arg(long = "on-line")]
    pub online: bool,
    #[command(flatten)]
    pub mailbox: MailboxArg,
    /// Maximum number of envelopes to list, the newest first.
    #[arg(long, short = 'n')]
    #[arg(value_name = "N", default_value = "25")]
    pub max: u32,
    /// Render recipients instead of senders, which is what a sent
    /// mailbox wants.
    #[arg(long, short)]
    pub recipient: bool,
    /// Fill the ATT column, which on some backends costs one extra
    /// lookup per envelope.
    #[arg(long = "has-attachment")]
    pub has_attachment: bool,
}

impl EnvelopeListCommand {
    /// Lists the newest envelopes of a mailbox and prints them as a table.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut EmailClient,
    ) -> Result<()> {
        let max = self.max.max(1);
        let page = Some(1u32);
        let page_size = Some(max);
        let mailbox = self.mailbox.resolve(account)?;

        // NOTE: the listing runs over the present, so the pull comes first. A
        // sync that fails is reported: a page that silently stops at the last
        // run is a page that hides what arrived after it.
        let freshness = client.catch_up_mailbox(&mailbox)?;

        // NOTE: the cache answers first, being the preferred source for a
        // listing; `--on-line` asks the account instead. A cached page is a
        // snapshot, so it carries the instant it knew.
        let cached = if self.online {
            None
        } else {
            client.list_envelopes_cached(&mailbox, page, page_size)
        };

        let (envelopes, cached_as_of) = match cached {
            Some((envelopes, as_of)) => (envelopes, Some(as_of)),
            None => (
                client.list_envelopes(&mailbox, page, page_size, self.has_attachment)?,
                None,
            ),
        };

        let envelopes = Envelopes {
            preset: account.table_preset().to_string(),
            arrangement: account.table_arrangement(),
            max_width: None,
            datetime_fmt: account.datetime_fmt().to_string(),
            datetime_local_tz: account.datetime_local_tz(),
            datetime_relative: account.datetime_relative(),
            recipient: self.recipient,
            with_attachment: self.has_attachment,
            chars: FlagChars {
                unseen: account.envelopes_list_table_unseen_char(),
                replied: account.envelopes_list_table_replied_char(),
                flagged: account.envelopes_list_table_flagged_char(),
                attachment: account.envelopes_list_table_attachment_char(),
            },
            colors: EnvelopeColors {
                id: account.envelopes_list_table_id_color(),
                flags: account.envelopes_list_table_flags_color(),
                att: account.envelopes_list_table_att_color(),
                subject: account.envelopes_list_table_subject_color(),
                terms: account.envelopes_list_table_terms_color(),
                thread: account.envelopes_list_table_thread_color(),
                from: account.envelopes_list_table_from_color(),
                to: account.envelopes_list_table_to_color(),
                date: account.envelopes_list_table_date_color(),
                size: account.envelopes_list_table_size_color(),
            },
            // NOTE: a listing is what it lists, so it shows no terms: the
            // column belongs to a search, which ranks by them.
            with_threads: envelopes.iter().any(|envelope| envelope.thread.is_some()),
            terms: BTreeMap::new(),
            search: cached_as_of.map(|as_of| {
                let mut provenance = SearchProvenance::local_snapshot(as_of);
                // NOTE: a folder the server would not describe is not a folder
                // with nothing new, so the page says its freshness was not
                // confirmed rather than passing itself off as the present.
                if let crate::imap::backend::Probe::Unreachable(mechanism) = freshness {
                    provenance.stale = Some(StaleCache {
                        missing: 0,
                        reason: match mechanism {
                            crate::imap::link::Mechanism::Timeout => StaleReason::Timeout,
                            _ => StaleReason::Unreachable,
                        },
                        hint: None,
                    });
                }
                provenance
            }),
            envelopes,
        };

        printer.out(envelopes)
    }
}

/// Glyphs the FLAGS and ATT columns are drawn with, from the merged
/// account configuration.
#[derive(Clone, Copy, Debug)]
pub struct FlagChars {
    /// Glyph of a message lacking `\Seen`.
    pub unseen: char,
    /// Glyph of a message carrying `\Answered`.
    pub replied: char,
    /// Glyph of a message carrying `\Flagged`.
    pub flagged: char,
    /// Glyph of a message carrying an attachment.
    pub attachment: char,
}

/// Per-column colors of the envelopes table, `Color::Reset` leaving the
/// terminal default in place.
#[derive(Clone, Copy, Debug)]
pub(super) struct EnvelopeColors {
    pub id: Color,
    pub flags: Color,
    pub att: Color,
    pub subject: Color,
    pub terms: Color,
    pub thread: Color,
    pub from: Color,
    pub to: Color,
    pub date: Color,
    pub size: Color,
}

/// The `envelope list` output, a table of envelopes.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Envelopes {
    /// The `comfy_table` preset string the table renders with.
    #[serde(skip)]
    pub preset: String,
    /// The column arrangement the table renders with.
    #[serde(skip)]
    pub arrangement: ContentArrangement,
    /// The width the table is capped at, when one was asked for.
    #[serde(skip)]
    pub max_width: Option<u16>,
    /// The chrono `strftime` format of the DATE column.
    #[serde(skip)]
    pub datetime_fmt: String,
    /// Whether a date is converted to the local timezone first.
    #[serde(skip)]
    pub datetime_local_tz: bool,
    /// Whether a recent date renders relative to today.
    #[serde(skip)]
    pub datetime_relative: bool,
    /// Whether recipients are drawn instead of senders.
    #[serde(skip)]
    pub recipient: bool,
    /// Whether the ATT column is drawn.
    #[serde(skip)]
    pub with_attachment: bool,
    #[serde(skip)]
    pub(super) chars: FlagChars,
    #[serde(skip)]
    pub(super) colors: EnvelopeColors,
    /// Whether the THREAD column is drawn.
    ///
    /// Told by the results rather than asked for: a search whose results
    /// carry no conversation — a backend keeping no tree, an account whose
    /// tree was never derived, `envelope list` — shows no such column.
    #[serde(skip)]
    pub with_threads: bool,
    /// The terms the results display, keyed by the envelope id carrying
    /// them.
    ///
    /// The narrow set the change shows: the identifiers a message's own text
    /// says and the words its mailbox holds rarely. Empty for a command that
    /// asked for none — `envelope list` shows no such column — and for a
    /// backend whose account keeps no terms.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub terms: BTreeMap<String, Vec<String>>,
    /// What answered the search — the surface, what it covered, and what
    /// was left unasked — `None` for a listing, which asked nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<SearchProvenance>,
    /// The envelopes of this page.
    pub envelopes: Vec<Envelope>,
}

impl fmt::Display for Envelopes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let today = Local::now().date_naive();
        let mut table = Table::new();

        let mut header = vec![Cell::new("ID"), Cell::new("FLAGS")];
        if self.with_attachment {
            header.push(Cell::new("ATT"));
        }
        header.push(Cell::new("SUBJECT"));
        if self.with_threads {
            header.push(Cell::new("THREAD"));
        }
        if self.with_terms() {
            header.push(Cell::new("TERMS"));
        }
        header.push(Cell::new(if self.recipient { "TO" } else { "FROM" }));
        header.push(Cell::new("DATE"));
        header.push(Cell::new("SIZE").set_alignment(CellAlignment::Right));
        let mut header = Row::from(header);
        header.max_height(1);

        table
            .load_style(style_from_preset(&self.preset))
            .set_content_arrangement(self.arrangement.clone())
            .set_header(header)
            .add_rows(self.envelopes.iter().map(|env| {
                let mut row = Row::new();
                row.max_height(1);
                row.add_cell(Cell::new(sanitize(&env.id)).fg(self.colors.id));
                row.add_cell(
                    Cell::new(format_flags(&env.flags, &self.chars)).fg(self.colors.flags),
                );
                if self.with_attachment {
                    row.add_cell(
                        Cell::new(format_attachment(env.has_attachment, self.chars.attachment))
                            .fg(self.colors.att),
                    );
                }
                row.add_cell(Cell::new(sanitize(&env.subject)).fg(self.colors.subject));
                if self.with_threads {
                    let thread = env
                        .thread
                        .as_ref()
                        .map(|thread| thread.id.as_str())
                        .unwrap_or_default();
                    row.add_cell(Cell::new(sanitize(thread)).fg(self.colors.thread));
                }
                if self.with_terms() {
                    let terms = self.terms.get(&env.id).map(Vec::as_slice).unwrap_or(&[]);
                    row.add_cell(Cell::new(sanitize(&terms.join(", "))).fg(self.colors.terms));
                }

                let addresses = if self.recipient { &env.to } else { &env.from };
                let from_or_to_color = if self.recipient {
                    self.colors.to
                } else {
                    self.colors.from
                };
                row.add_cell(
                    Cell::new(sanitize(&format_addresses(addresses))).fg(from_or_to_color),
                );

                row.add_cell(Cell::new(self.format_date(env.date, today)).fg(self.colors.date));
                row.add_cell(
                    Cell::new(format_size(env.size, BINARY))
                        .fg(self.colors.size)
                        .set_alignment(CellAlignment::Right),
                );
                row
            }));

        // NOTE: an id is what a follow-up command takes, so squeezing
        // the table into `--max-width` truncates any column but this one.
        if let Some(column) = table.column_mut(0) {
            column.set_constraint(ColumnConstraint::ContentWidth);
        }

        if let Some(width) = self.max_width {
            table.set_width(width);
        }

        writeln!(f)?;

        // NOTE: the qualification comes before the results, not under them: a
        // reader who has already formed a conclusion from the table will not
        // scroll back for a footnote saying the table was not the whole answer.
        if let Some(search) = &self.search
            && let Some(qualification) = search.qualification()
        {
            writeln!(f, "{qualification}")?;
            writeln!(f)?;
        }

        writeln!(f, "{table}")?;
        // The rest of a search's account — coverage, windows, a pending fetch —
        // stays under the page it drew, being detail rather than a caveat.
        if let Some(search) = &self.search {
            writeln!(f, "{search}")?;
        }
        Ok(())
    }
}

/// Renders the three-slot FLAGS widget: unseen, replied, flagged.
///
/// A slot is a space when its flag is absent and the configured glyph
/// when it is set.
pub fn format_flags(flags: &BTreeSet<Flag>, chars: &FlagChars) -> String {
    let mut out = String::with_capacity(3);
    out.push(if flags.iter().any(Flag::is_seen) {
        ' '
    } else {
        chars.unseen
    });
    out.push(if flags.iter().any(Flag::is_answered) {
        chars.replied
    } else {
        ' '
    });
    out.push(if flags.iter().any(Flag::is_flagged) {
        chars.flagged
    } else {
        ' '
    });
    out
}

/// Renders the ATT cell: the glyph, nothing, or `?` when the backend
/// could not tell.
pub(super) fn format_attachment(has: Option<bool>, glyph: char) -> String {
    match has {
        Some(true) => glyph.to_string(),
        Some(false) => String::new(),
        None => "?".to_string(),
    }
}

/// Renders addresses as a comma-separated list of display names, falling
/// back to the address itself.
pub fn format_addresses(addrs: &[Address]) -> String {
    addrs
        .iter()
        .map(|a| match &a.name {
            Some(name) if !name.is_empty() => name.clone(),
            _ => a.email.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

impl Envelopes {
    /// Whether the TERMS column is drawn.
    ///
    /// Only where a listing has terms to draw: `envelope list` asks for
    /// none, and an account whose terms were never indexed has none, so the
    /// column is absent rather than empty.
    fn with_terms(&self) -> bool {
        !self.terms.is_empty()
    }

    /// Renders a date with the configured format, in the local timezone
    /// when asked for, or relative to `today` when recent and asked for.
    fn format_date(&self, date: Option<DateTime<FixedOffset>>, today: NaiveDate) -> String {
        let Some(date) = date else {
            return String::new();
        };

        if self.datetime_relative {
            let date = date.with_timezone(&Local);

            return match (today - date.date_naive()).num_days() {
                0 => date.format("%R").to_string(),
                1 => String::from("yesterday"),
                2..7 => date.format("%A").to_string(),
                _ => date.format(&self.datetime_fmt).to_string(),
            };
        }

        if self.datetime_local_tz {
            date.with_timezone(&Local)
                .format(&self.datetime_fmt)
                .to_string()
        } else {
            date.format(&self.datetime_fmt).to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, FixedOffset, Local, NaiveDate, TimeZone};
    use pimalaya_cli::table::{Color, ContentArrangement};

    use super::{Address, BTreeMap, Envelope, EnvelopeColors, Envelopes, FlagChars};
    use crate::email::thread::Thread;

    fn envelopes(relative: bool) -> Envelopes {
        Envelopes {
            preset: String::new(),
            arrangement: ContentArrangement::Disabled,
            max_width: None,
            datetime_fmt: String::from("%F"),
            datetime_local_tz: false,
            datetime_relative: relative,
            recipient: false,
            with_attachment: false,
            chars: FlagChars {
                unseen: '*',
                replied: 'R',
                flagged: '!',
                attachment: '@',
            },
            colors: EnvelopeColors {
                id: Color::Reset,
                flags: Color::Reset,
                att: Color::Reset,
                subject: Color::Reset,
                terms: Color::Reset,
                thread: Color::Reset,
                from: Color::Reset,
                to: Color::Reset,
                date: Color::Reset,
                size: Color::Reset,
            },
            with_threads: false,
            terms: BTreeMap::new(),
            search: None,
            envelopes: Vec::new(),
        }
    }

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 9, 30).unwrap()
    }

    fn envelope(id: &str, subject: &str) -> Envelope {
        Envelope {
            id: id.into(),
            message_id: None,
            in_reply_to: Vec::new(),
            flags: Default::default(),
            subject: subject.into(),
            from: Vec::new(),
            to: Vec::new(),
            date: None,
            size: 0,
            has_attachment: None,
            thread: None,
        }
    }

    fn local(y: i32, m: u32, d: u32, h: u32, min: u32) -> Option<DateTime<FixedOffset>> {
        let naive = NaiveDate::from_ymd_opt(y, m, d)?.and_hms_opt(h, min, 0)?;
        Some(Local.from_local_datetime(&naive).single()?.fixed_offset())
    }

    #[test]
    fn relative_date_follows_age() {
        let envelopes = envelopes(true);
        let render = |date| envelopes.format_date(date, today());

        assert_eq!(render(local(2026, 9, 30, 11, 35)), "11:35");
        assert_eq!(render(local(2026, 9, 29, 11, 35)), "yesterday");
        assert_eq!(render(local(2026, 9, 26, 11, 35)), "Saturday");
        assert_eq!(render(local(2026, 9, 23, 11, 35)), "2026-09-23");
        assert_eq!(render(None), "");
    }

    #[test]
    fn control_characters_from_the_sender_are_not_printed() {
        let mut envelopes = envelopes(false);
        envelopes.envelopes.push(Envelope {
            id: String::from("1"),
            message_id: None,
            in_reply_to: Vec::new(),
            flags: Default::default(),
            // Writes the clipboard (OSC 52), then clears the screen.
            subject: String::from("Hi\x1b]52;c;ZWNobyBoaQ==\x07\x1b[2J"),
            from: vec![Address {
                name: Some(String::from("Eve\x1b[8m")),
                email: String::from("eve@example.org"),
            }],
            to: Vec::new(),
            date: None,
            size: 0,
            has_attachment: None,
            thread: None,
        });

        let output = envelopes.to_string();

        assert!(!output.contains('\x1b'), "{output:?}");
        assert!(!output.contains('\x07'), "{output:?}");
        assert!(output.contains("Hi"), "{output:?}");
    }

    #[test]
    fn absolute_date_ignores_age() {
        let envelopes = envelopes(false);
        let date = local(2026, 9, 30, 11, 35);
        let expected = date.unwrap().format("%F").to_string();

        assert_eq!(envelopes.format_date(date, today()), expected);
    }

    #[test]
    fn the_conversation_a_result_belongs_to_sits_beside_its_subject() {
        let mut shown = envelopes(false);
        shown.envelopes.push(envelope("1", "the quarterly review"));
        shown.with_threads = true;
        shown.envelopes[0].thread = Some(Thread {
            id: String::from("a@x"),
            parent: None,
            depth: 0,
        });

        let output = shown.to_string();
        assert!(output.contains("THREAD"), "{output}");
        assert!(output.contains("a@x"), "{output}");

        // A listing that asked for none draws no such column, and a result
        // the tree does not place leaves the cell empty rather than naming
        // another message's conversation.
        let unshown = envelopes(false);
        assert!(!unshown.to_string().contains("THREAD"));

        let mut partial = envelopes(false);
        partial
            .envelopes
            .push(envelope("1", "the quarterly review"));
        partial.with_threads = true;

        let output = partial.to_string();
        assert!(output.contains("THREAD"), "{output}");
        assert!(!output.contains("a@x"), "{output}");
    }

    #[test]
    fn the_terms_a_result_shows_sit_beside_its_subject() {
        let mut shown = envelopes(false);
        shown.envelopes.push(envelope("1", "the quarterly review"));
        shown
            .terms
            .insert("1".into(), vec!["inc885304".into(), "hwadm".into()]);

        let output = shown.to_string();
        assert!(output.contains("TERMS"), "{output}");
        assert!(output.contains("inc885304, hwadm"), "{output}");

        // A listing that asked for no terms draws no such column, and one
        // whose message has none leaves the cell empty rather than naming
        // another message's.
        let unshown = envelopes(false);
        assert!(!unshown.to_string().contains("TERMS"));

        let mut partial = envelopes(false);
        partial
            .envelopes
            .push(envelope("1", "the quarterly review"));
        partial.terms.insert("2".into(), vec!["elsewhere".into()]);

        let output = partial.to_string();
        assert!(output.contains("TERMS"), "{output}");
        assert!(!output.contains("elsewhere"), "{output}");
    }
}
