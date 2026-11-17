//! # Message compose
//!
//! The `message compose` command, assembling a new message from flags.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use pimalaya_cli::printer::Printer;

use crate::{
    account::context::Account,
    shared::{
        client::EmailClient,
        message::{
            builder::{self, BuilderArgs, SourceArgs, SourceMode},
            handler,
        },
    },
};

/// Compose a new message from flags, and write it to stdout.
///
/// The account's signature is appended in code, so a composed message
/// carries one without `--signature`. With `--json` the decoded fields
/// come out instead, without the signature, so an editor can lay the
/// message out and hand it back.
///
/// Saving and sending are the caller's second step: the bytes pipe into
/// `message add` or `message send`.
///
/// An account configuring an HTML signature composes the message as a
/// `multipart/alternative`, the images its HTML names locally attached
/// beside it. Beyond that, multipart MIME, MML directives and
/// editor-driven workflows belong to a standalone composer such as mml,
/// piped into `message send` or `message add`.
#[derive(Debug, Parser)]
pub struct MessageComposeCommand {
    /// Sender address, defaulting to the account's `email` under its
    /// `display-name`.
    #[arg(long, value_name = "ADDR")]
    pub from: Option<String>,
    /// Recipient addresses, the flag repeating or taking a
    /// comma-separated list.
    #[arg(long, short = 't', value_name = "ADDR")]
    pub to: Vec<String>,
    /// Carbon-copy recipients.
    #[arg(long, value_name = "ADDR")]
    pub cc: Vec<String>,
    /// Blind carbon-copy recipients.
    #[arg(long, value_name = "ADDR")]
    pub bcc: Vec<String>,
    /// Subject line.
    #[arg(long, short = 's', value_name = "TEXT")]
    pub subject: Option<String>,
    /// Inline body, the standard input answering when neither this nor
    /// `--body-file` is given.
    #[arg(long, value_name = "TEXT", conflicts_with = "body_file")]
    pub body: Option<String>,
    /// Read the body from a file, exclusive with `--body` and the
    /// standard input.
    #[arg(long = "body-file", value_name = "PATH")]
    pub body_file: Option<PathBuf>,
    /// HTML body, written as the `text/html` part as it stands, its local
    /// `file://` images inlined as `cid:` parts.
    ///
    /// The text part falls back to this HTML read as text when neither
    /// `--body` nor `--body-file` is passed.
    #[arg(
        long = "html-body",
        value_name = "HTML",
        conflicts_with = "html_body_file"
    )]
    pub html_body: Option<String>,
    /// Read the HTML body from a file, exclusive with `--html-body`.
    #[arg(long = "html-body-file", value_name = "PATH")]
    pub html_body_file: Option<PathBuf>,
    /// Files to attach.
    #[arg(long = "attach", value_name = "PATH")]
    pub attach: Vec<PathBuf>,
    /// Signature appended after the body, defaulting to the account's
    /// `signature`.
    ///
    /// The account's `signature-delim` introduces it, the RFC 3676
    /// section 4.3 `-- ` by default.
    #[arg(long, value_name = "TEXT")]
    pub signature: Option<String>,
    /// Read the signature from a file, exclusive with `--signature`.
    #[arg(
        long = "signature-file",
        value_name = "PATH",
        conflicts_with = "signature"
    )]
    pub signature_file: Option<PathBuf>,
}

impl MessageComposeCommand {
    /// Builds the message and hands it to the handler.
    /// Builds the message without printing or sending it: a draft is saved
    /// from it, and `execute` hands the same value to the output handler.
    pub fn raw(&self, account: &Account, template: bool) -> Result<Vec<u8>> {
        let (from, from_name) = account.resolve_from(self.from.as_deref());
        let signature_file = match template {
            true => None,
            false => account.resolve_signature_file(self.signature_file.as_deref()),
        };
        let signature = match template {
            true => None,
            false => account.resolve_signature(self.signature.as_deref(), signature_file),
        };
        let signature_html_file = account.signature_html_file().filter(|_| !template);
        let signature_html = account.resolve_signature_html().filter(|_| !template);

        builder::build(
            BuilderArgs {
                from,
                from_name,
                to: &self.to,
                cc: &self.cc,
                bcc: &self.bcc,
                subject: self.subject.as_deref(),
                body: self.body.as_deref(),
                body_file: self.body_file.as_deref(),
                html_body: self.html_body.as_deref(),
                html_body_file: self.html_body_file.as_deref(),
                attach: &self.attach,
                signature,
                signature_file,
                signature_html,
                signature_html_file,
                signature_delim: account.signature_delim(),
            },
            None,
        )
    }

    /// Builds a reply or a forward: the same arguments, plus the source the
    /// reply is made against. `subject` and `to` are left to the builder,
    /// which prefixes the subject and derives the recipient only when the
    /// caller did not name them.
    pub fn raw_with(
        &self,
        account: &Account,
        template: bool,
        source: Option<(&[u8], SourceMode)>,
    ) -> Result<Vec<u8>> {
        let (from, from_name) = account.resolve_from(self.from.as_deref());
        let signature_file = match template {
            true => None,
            false => account.resolve_signature_file(self.signature_file.as_deref()),
        };
        let signature = match template {
            true => None,
            false => account.resolve_signature(self.signature.as_deref(), signature_file),
        };
        let signature_html_file = account.signature_html_file().filter(|_| !template);
        let signature_html = account.resolve_signature_html().filter(|_| !template);

        builder::build(
            BuilderArgs {
                from,
                from_name,
                to: &self.to,
                cc: &self.cc,
                bcc: &self.bcc,
                subject: self.subject.as_deref(),
                body: self.body.as_deref(),
                body_file: self.body_file.as_deref(),
                html_body: self.html_body.as_deref(),
                html_body_file: self.html_body_file.as_deref(),
                attach: &self.attach,
                signature,
                signature_file,
                signature_html,
                signature_html_file,
                signature_delim: account.signature_delim(),
            },
            source.map(|(raw, mode)| SourceArgs {
                raw,
                mode,
                quote_headline: None,
            }),
        )
    }

    pub fn execute(
        self,
        printer: &mut impl Printer,
        account: &mut Account,
        client: &mut EmailClient,
    ) -> Result<()> {
        let raw = self.raw(account, printer.is_json())?;
        handler::route(printer, account, client, raw, None, false)
    }
}
