//! # Envelope search
//!
//! The `envelope search` command, listing a mailbox through the shared
//! filter and sort query.

use std::io::{IsTerminal, stdout};

use anyhow::{Result, bail};
use ariadne::{Color, Config, Label, Report, ReportKind, Source};
use clap::Parser;
use pimalaya_cli::printer::Printer;

use crate::{
    account::context::Account,
    diag,
    email::search::{
        error::Error as SearchQueryError,
        query::SearchEmailsQuery,
    },
    shared::{
        client::EmailClient,
        envelope::list::{EnvelopeColors, Envelopes, FlagChars},
        mailbox::arg::MailboxArg,
    },
};

/// Search the envelopes of an account with the shared query language.
///
/// The search is the account's: every folder it holds takes part, and
/// `-f/--folder` narrows it — one name to that folder, several to those
/// folders asked one at a time. A date clause reads
/// the `Date:` header, the sent-at, and a text clause matches a
/// case-insensitive substring.
#[derive(Debug, Parser)]
pub struct EnvelopeSearchCommand {
    #[command(flatten)]
    pub mailbox: MailboxArg,
    /// Maximum number of envelopes to return, the newest first.
    #[arg(long, short = 'n')]
    #[arg(value_name = "N", default_value = "25")]
    pub max: u32,
    /// Render recipients instead of senders.
    #[arg(long, short)]
    pub recipient: bool,
    /// Fill the ATT column.
    #[arg(long = "has-attachment")]
    pub has_attachment: bool,
    /// Order the results by conversation: the messages of one thread
    /// together, the threads by what each of them holds most recently.
    ///
    /// The threads are the account's, derived by `download` over what its
    /// cache holds: a backend keeping no tree — every one but IMAP — answers
    /// in the order it would have anyway.
    #[arg(long)]
    pub thread: bool,
    /// Ask the server before answering instead of reading the local cache
    /// alone.
    ///
    /// Probing each folder the query covers, catching up the ones behind, and
    /// reading a folder the cache does not cover from the server. Without it
    /// a search never touches the network and never writes to the cache.
    #[arg(long)]
    pub refresh: bool,
    /// Filter and sort query.
    ///
    /// Conditions: `date <yyyy-mm-dd>`, `after <yyyy-mm-dd>`,
    /// `from <pattern>`, `to <pattern>`, `subject <pattern>`,
    /// `body <pattern>`, `flag <seen|answered|flagged|draft>`. Combine
    /// with `and`, `or`, `not`, group with parentheses. Sort with
    /// `order by <date|from|to|subject> [asc|desc]…`.
    #[arg(value_name = "QUERY")]
    #[arg(allow_hyphen_values = true, trailing_var_arg = true)]
    pub query: Option<Vec<String>>,
}

impl EnvelopeSearchCommand {
    /// Searches the mailbox and prints the newest hits as a table.
    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut EmailClient,
    ) -> Result<()> {
        let max = self.max.max(1);
        let page = Some(1u32);
        let page_size = Some(max);
        // NOTE: one folder narrows the search to it, several are answered one
        // at a time, and none leaves the search as wide as the account.
        let folders = self.mailbox.all(account);
        let mailbox = match folders.as_slice() {
            [one] => Some(one.clone()),
            _ => None,
        };
        if folders.len() > 1 && self.thread {
            bail!("`--thread` answers one folder or the whole account, not several `-f/--folder` scopes");
        }
        let query = parse_query(self.query.as_deref())?;

        let envelopes = if folders.is_empty() {
            client.search_envelopes(
                mailbox.as_deref(),
                query.as_ref(),
                page,
                page_size,
                self.has_attachment,
                self.thread,
                self.refresh,
            )?
        } else {
            client.search_envelopes_scoped(
                &folders,
                query.as_ref(),
                page,
                page_size,
                self.has_attachment,
                self.thread,
                self.refresh,
            )?
        };
        let provenance = client.search_provenance();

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
            with_threads: envelopes.iter().any(|envelope| envelope.thread.is_some()),
            terms: client.envelope_terms(mailbox.as_deref(), &envelopes),
            search: provenance,
            envelopes,
        };

        printer.out(envelopes)
    }
}

/// Parses the trailing positional into a query, `None` when it is empty
/// so the search keeps its default behaviour.
fn parse_query(words: Option<&[String]>) -> Result<Option<SearchEmailsQuery>> {
    let Some(words) = words else {
        return Ok(None);
    };

    let joined = words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    match trimmed.parse::<SearchEmailsQuery>() {
        Ok(query) => {
            // The one line of the search channel that reports what was *asked*:
            // the query as it came in, and the clauses it parsed into. What
            // answered it, and what came back, is reported where each of those
            // decisions is made.
            diag::search!(
                "op=query query={} clauses={}",
                diag::quoted(trimmed),
                diag::quoted(&diag::query_clauses(&query)),
            );

            Ok(Some(query))
        }
        Err(err) => bail!(render_query_parse_error(&err)),
    }
}

/// Renders a parse error with ariadne, one labelled report per inner
/// error, into the string the caller raises through stdout.
///
/// Color is dropped when stdout is not a terminal.
fn render_query_parse_error(err: &SearchQueryError) -> String {
    let SearchQueryError::ParseError(errs, src) = err;
    let source_name = "query";
    let config = Config::default().with_color(stdout().is_terminal());
    let mut buf = Vec::new();

    for inner in errs {
        let range = inner.span().into_range();
        let _ = Report::build(ReportKind::Error, (source_name, range.clone()))
            .with_config(config)
            .with_message(err.to_string())
            .with_label(
                Label::new((source_name, range))
                    .with_message(inner.reason().to_string())
                    .with_color(Color::Red),
            )
            .finish()
            .write((source_name, Source::from(src.as_str())), &mut buf);
    }

    String::from_utf8_lossy(&buf).into_owned()
}
