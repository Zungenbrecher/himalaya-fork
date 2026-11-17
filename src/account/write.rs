//! # Account write
//!
//! Writing account settings back into the configuration file: which
//! account a command with no `-a` runs against, the signature a composed
//! message carries, and the endpoint a mailbox is searched by meaning
//! with.
//!
//! Both write the **base** configuration file, the first path `-c` names.
//! Under the common single `-c` that is the file, unambiguously; where
//! paths are merged, the base is where a user's own settings belong and
//! the rest are overlays, which are read but never written.
//!
//! The file is edited as a syntax tree rather than deserialised into
//! [`Config`] and re-emitted: a round trip through the typed
//! configuration would drop every comment and reorder every table. Only
//! the keys in question change, and a write the file already holds does
//! not happen at all.
//!
//! [`Config`]: crate::config::Config

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use pimalaya_cli::printer::Printer;
use pimalaya_config::toml::TomlConfig;
use schemars::JsonSchema;
use serde::Serialize;
use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike, Value};

use crate::{
    config::{Config, NO_CONFIG_HINT, SearchSurfaceConfig},
    provider::{Preset, preset, presets, surfaces_of},
};

/// The key marking the account a command with no `-a/--account` runs
/// against.
const DEFAULT_KEY: &str = "default";

/// The key holding the inline plain-text signature.
const SIGNATURE_KEY: &str = "signature";

/// The key naming the file the plain-text signature is read from.
const SIGNATURE_FILE_KEY: &str = "signature-file";

/// The key holding the inline HTML signature.
const SIGNATURE_HTML_KEY: &str = "signature-html";

/// The key naming the file the HTML signature is read from.
const SIGNATURE_HTML_FILE_KEY: &str = "signature-html-file";

/// Every key a signature lives in, in the order `--clear` removes them.
const SIGNATURE_KEYS: [&str; 4] = [
    SIGNATURE_KEY,
    SIGNATURE_FILE_KEY,
    SIGNATURE_HTML_KEY,
    SIGNATURE_HTML_FILE_KEY,
];

/// The key holding the separator written before the signature.
///
/// A clear leaves it standing: it separates the signature from the body
/// rather than being part of one.
const SIGNATURE_DELIM_KEY: &str = "signature-delim";

/// The word a report uses for what the file does not hold.
const NONE: &str = "none";

/// The key holding the endpoint the mailbox is searched by meaning with.
const URL_KEY: &str = "url";

/// The key holding what the endpoint authenticates the requests with.
const API_KEY_KEY: &str = "api-key";

/// The spelling holding the key itself.
const API_KEY_RAW_KEY: &str = "raw";

/// The spelling holding the command whose output is the key.
const API_KEY_COMMAND_KEY: &str = "command";

/// The key naming the model the endpoint embeds with.
const MODEL_KEY: &str = "model";

/// The key holding the instruction a query is prefixed with.
const INSTRUCT_KEY: &str = "instruct";

/// The tables the search endpoint lives under, below `accounts.<name>`.
const EMBEDDING_PATH: [&str; 3] = ["imap", "cache", "embedding"];

/// Mark an account as the default one, or report the one already marked.
///
/// `default = true` is written on the named account and removed from
/// every other, so `account list` renders exactly one default whatever
/// the file held before. Given no name there is nothing to write: the
/// account carrying the key is reported, and the file is left alone.
#[derive(Debug, Parser)]
pub struct AccountDefaultCommand {
    /// The account to mark as the default; without one the account
    /// already marked is reported.
    pub name: Option<String>,
}

impl AccountDefaultCommand {
    /// Marks the account and reports what the file now holds, or reports
    /// the account already marked.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, mut doc) = load_base(config_paths)?;

        let Some(name) = self.name else {
            let (account, held) = default_held(&doc);

            return printer.out(AccountWriteOutput::Held(AccountHeldReport {
                account,
                path,
                keys: vec![HeldKey {
                    key: DEFAULT_KEY.to_owned(),
                    held,
                }],
            }));
        };

        let before = doc.to_string();
        let outcome = set_default(&mut doc, &name)?;

        printer.out(AccountWriteOutput::Written(AccountWriteReport {
            account: name,
            written: write_if_changed(&path, &before, &doc)?,
            path,
            keys: vec![KeyChange {
                key: DEFAULT_KEY.to_owned(),
                outcome,
            }],
        }))
    }
}

/// Write an account's signature, or report the one it holds.
///
/// The argument writes the inline plain-text signature, `--file` the file
/// it is read from instead, `--html` the inline HTML one and
/// `--html-file` the file that one is read from; `--clear` removes every
/// signature key. One value per run: they are mutually exclusive.
///
/// The plain-text and the HTML signature are two representations of one
/// signature rather than two choices, so writing one leaves the other
/// alone and the two coexist.
///
/// `--html-file` names a file and stops there: the images that signature
/// carries travel with the messages composed from it, the file staying
/// the source of truth, so an edit made to it is picked up by the next
/// message without the setting being touched again.
///
/// Given no value and no `--clear` there is nothing to write: the
/// signature keys the account holds are reported, and the file is left
/// alone.
#[derive(Debug, Parser)]
pub struct AccountSignatureCommand {
    /// The account whose signature to write.
    pub name: String,
    /// The signature, as plain text; without one the signature keys the
    /// account holds are reported.
    #[arg(
        value_name = "TEXT",
        conflicts_with_all = ["file", "html", "html_file", "clear"]
    )]
    pub text: Option<String>,
    /// The file the plain-text signature is read from.
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["text", "html", "html_file", "clear"]
    )]
    pub file: Option<PathBuf>,
    /// The signature, as HTML.
    #[arg(
        long,
        value_name = "TEXT",
        conflicts_with_all = ["text", "file", "html_file", "clear"]
    )]
    pub html: Option<String>,
    /// The file the HTML signature is read from, images and all.
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["text", "file", "html", "clear"]
    )]
    pub html_file: Option<PathBuf>,
    /// Remove every signature key of the account.
    #[arg(long, conflicts_with_all = ["text", "file", "html", "html_file"])]
    pub clear: bool,
}

impl AccountSignatureCommand {
    /// Writes the signature setting and reports what the file now holds,
    /// or reports the signature keys the account holds.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, mut doc) = load_base(config_paths)?;

        let Some(writes) = self.writes() else {
            // NOTE: a report writes nothing, but it still only reports an
            // account the configuration declares.
            ensure_known(&account_names(&doc), &self.name)?;

            let keys = signature_held(&doc, &self.name);

            return printer.out(AccountWriteOutput::Held(AccountHeldReport {
                account: self.name,
                path,
                keys,
            }));
        };

        let before = doc.to_string();
        let mut keys = Vec::with_capacity(writes.len());

        for (key, value) in writes {
            let outcome = set_signature(&mut doc, &self.name, key, value.as_deref())?;

            keys.push(KeyChange {
                key: key.to_owned(),
                outcome,
            });
        }

        printer.out(AccountWriteOutput::Written(AccountWriteReport {
            account: self.name,
            written: write_if_changed(&path, &before, &doc)?,
            path,
            keys,
        }))
    }

    /// The keys this run writes, and the value each takes: one key from
    /// the one value given, or every key cleared.
    ///
    /// `None` when the run gives nothing at all, which writes nothing and
    /// reports instead.
    fn writes(&self) -> Option<Vec<(&'static str, Option<String>)>> {
        if self.clear {
            return Some(SIGNATURE_KEYS.iter().map(|key| (*key, None)).collect());
        }

        if let Some(text) = &self.text {
            return Some(vec![(SIGNATURE_KEY, Some(text.clone()))]);
        }

        if let Some(path) = &self.file {
            return Some(vec![(SIGNATURE_FILE_KEY, Some(path_string(path)))]);
        }

        if let Some(html) = &self.html {
            return Some(vec![(SIGNATURE_HTML_KEY, Some(html.clone()))]);
        }

        if let Some(path) = &self.html_file {
            return Some(vec![(SIGNATURE_HTML_FILE_KEY, Some(path_string(path)))]);
        }

        None
    }
}

/// Configure the endpoint an account's mailboxes are searched by meaning
/// with, or report the one it holds.
///
/// `--url` names the endpoint, `--api-key` the key it authenticates with
/// and `--api-key-command` the command that holds that key instead, the
/// two contradicting each other; `--model` names the model it embeds
/// with, `--instruct` the instruction a query carries where the model
/// wants its two sides embedded differently, and `--clear` removes the
/// whole block. With no flag the account is reported as it stands, and
/// the file is left alone.
///
/// A key the run does not name keeps what the file holds: the four are
/// independent settings, so setting one is no reason to drop the others.
#[derive(Debug, Parser)]
pub struct AccountEmbeddingCommand {
    /// The account whose search endpoint to write.
    pub name: String,
    /// The endpoint URL, which is also the switch: absent or empty, the
    /// account keeps searching by substring.
    #[arg(long, value_name = "URL", conflicts_with = "clear")]
    pub url: Option<String>,
    /// The key the endpoint authenticates the requests with.
    #[arg(
        long,
        value_name = "KEY",
        conflicts_with_all = ["api_key_command", "clear"]
    )]
    pub api_key: Option<String>,
    /// The command whose output is that key, keeping it out of the file.
    #[arg(
        long,
        value_name = "CMD",
        conflicts_with_all = ["api_key", "clear"]
    )]
    pub api_key_command: Option<String>,
    /// The model the endpoint is asked to embed with.
    #[arg(long, value_name = "MODEL", conflicts_with = "clear")]
    pub model: Option<String>,
    /// The instruction a query is prefixed with, where the model wants
    /// its queries and its documents embedded differently.
    #[arg(long, value_name = "TEXT", conflicts_with = "clear")]
    pub instruct: Option<String>,
    /// Remove the search endpoint of the account, whole.
    #[arg(
        long,
        conflicts_with_all = ["url", "api_key", "api_key_command", "model", "instruct"]
    )]
    pub clear: bool,
}

impl AccountEmbeddingCommand {
    /// Answers that this build carries no embedding.
    pub fn execute(self, _printer: &mut impl Printer, _config_paths: &[PathBuf]) -> Result<()> {
        bail!(
            "this build carries no embedding: `account embedding` is not supported. \
             A `body` search is answered by the substring matcher over the cache."
        )
    }
}

/// The `account embedding` output: the search endpoint the account holds
/// once the run is over, whether it reports, sets or clears one.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AccountEmbeddingReport {
    /// The account that was reported or written to.
    pub account: String,
    /// The base configuration file holding the endpoint.
    pub path: PathBuf,
    /// Whether the file was written; a report, and a run whose result the
    /// file already held, leave it alone.
    pub written: bool,
    /// The endpoint, absent when the account searches by substring.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// What the endpoint authenticates with, absent when it is reached
    /// without a key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<ApiKeyHeld>,
    /// The model the endpoint embeds with, absent when it picks one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The instruction a query carries, absent when both sides are
    /// embedded alike.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instruct: Option<String>,
}

impl fmt::Display for AccountEmbeddingReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let api_key = self.api_key.as_ref().map(ApiKeyHeld::to_string);

        write_heading(f, &self.account, &self.path)?;
        writeln!(f, "  {URL_KEY}: {}", reported(self.url.as_deref()))?;
        writeln!(f, "  {API_KEY_KEY}: {}", reported(api_key.as_deref()))?;
        writeln!(f, "  {MODEL_KEY}: {}", reported(self.model.as_deref()))?;
        writeln!(
            f,
            "  {INSTRUCT_KEY}: {}",
            reported(self.instruct.as_deref())
        )?;

        Ok(())
    }
}

/// How an account's endpoint key is held, as reported: which spelling of
/// the key the file carries, never the key itself.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ApiKeyHeld {
    /// The file holds the key itself.
    Raw,
    /// The file names the command whose output is the key.
    Command(String),
}

impl fmt::Display for ApiKeyHeld {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Raw => write!(f, "{API_KEY_RAW_KEY}"),
            Self::Command(command) => write!(f, "{API_KEY_COMMAND_KEY} `{command}`"),
        }
    }
}

/// A reported key: its value, or `none` for a key the file does not hold.
fn reported(value: Option<&str>) -> &str {
    value.unwrap_or(NONE)
}

/// The two lines every report opens with, whatever it goes on to say.
///
/// The three write commands report one shape — the account, the
/// configuration file it was read from, then one line per key.
fn write_heading(f: &mut fmt::Formatter<'_>, account: &str, path: &Path) -> fmt::Result {
    writeln!(f, "Account: {account}")?;
    writeln!(f, "Configuration: {}", path.display())
}

/// The `account default` and `account signature` output: what the run
/// wrote, or, given nothing to write, what the account holds.
#[derive(Debug, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum AccountWriteOutput {
    Written(AccountWriteReport),
    Held(AccountHeldReport),
}

impl fmt::Display for AccountWriteOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Written(report) => report.fmt(f),
            Self::Held(report) => report.fmt(f),
        }
    }
}

/// What a write command given nothing to write reports: the account and
/// the configuration file it was read from, beside the keys it holds.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AccountHeldReport {
    /// The account that was reported, `none` when no account holds what
    /// the run asked for.
    pub account: String,
    /// The base configuration file the account was read from.
    pub path: PathBuf,
    /// One entry per key the report names.
    pub keys: Vec<HeldKey>,
}

impl fmt::Display for AccountHeldReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_heading(f, &self.account, &self.path)?;

        for key in &self.keys {
            writeln!(f, "  {}: {}", key.key, key.held)?;
        }

        Ok(())
    }
}

/// One key a report names, and how the file holds it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct HeldKey {
    /// The key, as the configuration spells it.
    pub key: String,
    /// How the file holds it.
    pub held: HeldValue,
}

/// How one key is held, as a report says it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HeldValue {
    /// The file does not hold the key.
    None,
    /// The file holds the key and the report stops there: what it says is
    /// the user's own words, which a report does not print.
    Held,
    /// The file holds the key as this, printable because it is how the
    /// value is held rather than what it says: the file a signature is
    /// read from, the separator written before it, the flag marking the
    /// account.
    Named(String),
}

impl fmt::Display for HeldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str(NONE),
            Self::Held => f.write_str("held"),
            Self::Named(value) => f.write_str(value),
        }
    }
}

/// The write half of `account default` and `account signature`: what one
/// write did to which key of which account.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AccountWriteReport {
    /// The account that was written to.
    pub account: String,
    /// The base configuration file that was written to.
    pub path: PathBuf,
    /// Whether the file was written; a run whose result it already held
    /// leaves it alone.
    pub written: bool,
    /// One entry per key the command touched.
    pub keys: Vec<KeyChange>,
}

impl fmt::Display for AccountWriteReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_heading(f, &self.account, &self.path)?;

        for change in &self.keys {
            writeln!(f, "  {}: {}", change.key, change.outcome)?;
        }

        Ok(())
    }
}

/// One key a write went through, and what became of it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct KeyChange {
    /// The key, as the configuration spells it.
    pub key: String,
    /// What the write did to it.
    pub outcome: KeyOutcome,
}

/// What a write did to one key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum KeyOutcome {
    /// The key now holds the value, whether it was absent or replaced.
    Set,
    /// The key was there and is now gone.
    Removed,
    /// The key already held what the command asked for.
    Unchanged,
}

impl fmt::Display for KeyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set => write!(f, "set"),
            Self::Removed => write!(f, "removed"),
            Self::Unchanged => write!(f, "unchanged"),
        }
    }
}

/// Loads the base configuration as an editable syntax tree.
///
/// A missing file is the "no configuration" error a read command meets;
/// one that does not parse is reported as itself, editing a broken
/// document only burying the real problem deeper.
fn load_base(config_paths: &[PathBuf]) -> Result<(PathBuf, DocumentMut)> {
    let path = Config::target_path(config_paths)?;

    let content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => bail!(
            "No configuration found at {}, {NO_CONFIG_HINT}",
            path.display(),
        ),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Read the configuration at {} error", path.display()));
        }
    };

    let doc = content
        .parse::<DocumentMut>()
        .with_context(|| format!("Parse the configuration at {} error", path.display()))?;

    Ok((path, doc))
}

/// Writes the edited document back, unless the edits changed nothing.
///
/// A command whose result the file already holds writes no file at all,
/// leaving the bytes and the timestamp alone.
fn write_if_changed(path: &Path, before: &str, doc: &DocumentMut) -> Result<bool> {
    let after = doc.to_string();

    if after == before {
        return Ok(false);
    }

    fs::write(path, after)
        .with_context(|| format!("Write the configuration at {} error", path.display()))?;

    Ok(true)
}

/// Sets `name` as the default account, removing the key from every other.
///
/// `default` is a single-account boolean, so one being `true` while
/// another is too would leave the account a command picks up to map
/// ordering; the key is therefore never duplicated.
fn set_default(doc: &mut DocumentMut, name: &str) -> Result<KeyOutcome> {
    let names = account_names(doc);
    ensure_known(&names, name)?;

    let accounts = accounts_mut(doc)?;
    let mut changed = false;

    for other in &names {
        let Some(item) = accounts.get_mut(other) else {
            continue;
        };

        if other == name {
            // NOTE: the named account has to be a table to take the key;
            // the others only have to not be one to carry none.
            let table = item
                .as_table_like_mut()
                .with_context(|| format!("Account `{name}` is not a table"))?;

            changed |= write_bool(table, DEFAULT_KEY, true);
        } else if let Some(table) = item.as_table_like_mut() {
            changed |= table.remove(DEFAULT_KEY).is_some();
        }
    }

    Ok(if changed {
        KeyOutcome::Set
    } else {
        KeyOutcome::Unchanged
    })
}

/// The account carrying `default = true`, and how the file holds the key.
///
/// The write keeps the key singular, so one account carries it; a file
/// edited by hand into carrying several is read at the first its account
/// table declares. No account carrying it is no default, and no key
/// either.
fn default_held(doc: &DocumentMut) -> (String, HeldValue) {
    let Some(accounts) = doc.get("accounts").and_then(Item::as_table_like) else {
        return (NONE.to_owned(), HeldValue::None);
    };

    for (name, account) in accounts.iter() {
        if account.get(DEFAULT_KEY).and_then(Item::as_bool) == Some(true) {
            return (name.to_owned(), HeldValue::Named(true.to_string()));
        }
    }

    (NONE.to_owned(), HeldValue::None)
}

/// Writes one signature key of the account, removing it when `value` is
/// `None`.
///
/// The key is the caller's business: `signature` and `signature-html` are
/// the two representations of one signature, `signature-file` and
/// `signature-html-file` the files they are read from instead, and
/// `signature-delim` separates the signature from the body rather than
/// being part of it.
fn set_signature(
    doc: &mut DocumentMut,
    name: &str,
    key: &str,
    value: Option<&str>,
) -> Result<KeyOutcome> {
    let names = account_names(doc);
    ensure_known(&names, name)?;

    let table = account_mut(accounts_mut(doc)?, name)?;

    let Some(value) = value else {
        return Ok(match table.remove(key) {
            Some(_) => KeyOutcome::Removed,
            None => KeyOutcome::Unchanged,
        });
    };

    if table.get(key).and_then(Item::as_str) == Some(value) {
        return Ok(KeyOutcome::Unchanged);
    }

    write_value(table, key, value);

    Ok(KeyOutcome::Set)
}

/// The signature keys the account holds, in the order `--clear` removes
/// them, the separator it writes named last.
fn signature_held(doc: &DocumentMut, name: &str) -> Vec<HeldKey> {
    let account = account_ref(doc, name);

    SIGNATURE_KEYS
        .into_iter()
        .chain([SIGNATURE_DELIM_KEY])
        .map(|key| HeldKey {
            key: key.to_owned(),
            held: signature_key_held(account, key),
        })
        .collect()
}

/// How the account holds one signature key.
///
/// Every key is read out as the value it holds — the two naming files by
/// their path, the text ones by their own words, the separator escaped as
/// a Rust literal being a value meant to carry its own newline. None of
/// them is a secret: the key a report refuses to print is the endpoint's
/// `api-key`, and it is not reached here.
fn signature_key_held(account: Option<&dyn TableLike>, key: &str) -> HeldValue {
    let Some(value) = account
        .and_then(|account| account.get(key))
        .and_then(Item::as_str)
    else {
        return HeldValue::None;
    };

    match key {
        SIGNATURE_FILE_KEY | SIGNATURE_HTML_FILE_KEY => HeldValue::Named(value.to_owned()),
        _ => HeldValue::Named(value.escape_debug().to_string()),
    }
}

/// One run's edit to an account's search endpoint.
///
/// Every field is a setting the run names, the ones left `None` keeping
/// what the file holds.
#[derive(Clone, Debug, Default)]
struct EmbeddingWrite<'a> {
    /// The endpoint URL.
    url: Option<&'a str>,
    /// The key itself.
    api_key: Option<&'a str>,
    /// The command whose output is the key instead.
    api_key_command: Option<&'a str>,
    /// The model the endpoint embeds with.
    model: Option<&'a str>,
    /// The instruction a query carries.
    instruct: Option<&'a str>,
}

impl EmbeddingWrite<'_> {
    /// Whether the run names no setting at all, which only reports.
    fn is_empty(&self) -> bool {
        self.url.is_none()
            && self.api_key.is_none()
            && self.api_key_command.is_none()
            && self.model.is_none()
            && self.instruct.is_none()
    }
}

/// The search endpoint the account holds, as the document spells it.
#[derive(Clone, Debug, Default)]
struct EmbeddingHeld {
    /// The endpoint URL.
    url: Option<String>,
    /// Which spelling of the key the file carries, if any.
    api_key: Option<ApiKeyHeld>,
    /// The model the endpoint embeds with.
    model: Option<String>,
    /// The instruction a query carries.
    instruct: Option<String>,
}

/// Writes the settings the run names under the account's search endpoint,
/// creating the block when the account holds none.
///
/// The block is two tables deep, under `imap.cache`, because that is
/// where the search path reads the cache it embeds for. The keys are
/// written in the order the sample spells them: the endpoint, the key it
/// authenticates with, the model it embeds with, the instruction a query
/// carries.
fn set_embedding(doc: &mut DocumentMut, name: &str, write: &EmbeddingWrite) -> Result<()> {
    let (table, inline) = embedding_mut(doc, name)?;

    if let Some(url) = write.url {
        write_value(table, URL_KEY, url);
    }

    // NOTE: the two spellings name one key, so writing either drops the
    // other: a file holding both would leave which one is read to the
    // deserializer's order.
    match (write.api_key, write.api_key_command) {
        (Some(api_key), None) => {
            set_api_key(table, inline, API_KEY_RAW_KEY, api_key)?;
            remove_api_key(table, API_KEY_COMMAND_KEY);
        }
        (None, Some(command)) => {
            set_api_key(table, inline, API_KEY_COMMAND_KEY, command)?;
            remove_api_key(table, API_KEY_RAW_KEY);
        }
        _ => (),
    }

    if let Some(model) = write.model {
        write_value(table, MODEL_KEY, model);
    }

    if let Some(instruct) = write.instruct {
        write_value(table, INSTRUCT_KEY, instruct);
    }

    Ok(())
}

/// Removes the account's search endpoint block, whole.
///
/// The url is the switch, so clearing an endpoint is removing the block
/// rather than emptying its keys: what the file no longer holds cannot
/// disagree with itself about whether the account is embedded.
fn clear_embedding(doc: &mut DocumentMut, name: &str) -> Result<()> {
    let names = account_names(doc);
    ensure_known(&names, name)?;

    let account = account_mut(accounts_mut(doc)?, name)?;

    let Some(imap) = account
        .get_mut(EMBEDDING_PATH[0])
        .and_then(Item::as_table_like_mut)
    else {
        return Ok(());
    };
    let Some(cache) = imap
        .get_mut(EMBEDDING_PATH[1])
        .and_then(Item::as_table_like_mut)
    else {
        return Ok(());
    };

    // NOTE: the tables the block lived in are left standing: they are the
    // user's own, and one this command created writes no header at all
    // once nothing is left inside it, the file going back to what it was.
    cache.remove(EMBEDDING_PATH[2]);

    Ok(())
}

/// The account's search endpoint, as the document holds it.
fn embedding_held(doc: &DocumentMut, name: &str) -> EmbeddingHeld {
    let Some(table) = embedding_ref(doc, name) else {
        return EmbeddingHeld::default();
    };

    let key = table.get(API_KEY_KEY).and_then(Item::as_table_like);

    EmbeddingHeld {
        // NOTE: an emptied url is no endpoint, exactly as an absent one is:
        // the url is the switch, and the report reads the same either way.
        url: table
            .get(URL_KEY)
            .and_then(Item::as_str)
            .filter(|url| !url.is_empty())
            .map(str::to_owned),
        api_key: key.and_then(|key| {
            if key.contains_key(API_KEY_RAW_KEY) {
                return Some(ApiKeyHeld::Raw);
            }

            key.get(API_KEY_COMMAND_KEY)
                .and_then(Item::as_str)
                .map(|command| ApiKeyHeld::Command(command.to_owned()))
        }),
        model: table
            .get(MODEL_KEY)
            .and_then(Item::as_str)
            .map(str::to_owned),
        instruct: table
            .get(INSTRUCT_KEY)
            .and_then(Item::as_str)
            .map(str::to_owned),
    }
}

/// The account's search endpoint table, `None` when the document holds
/// none of the tables it lives in.
fn embedding_ref<'a>(doc: &'a DocumentMut, name: &str) -> Option<&'a dyn TableLike> {
    let mut table = doc
        .get("accounts")?
        .as_table_like()?
        .get(name)?
        .as_table_like()?;

    for key in EMBEDDING_PATH {
        table = table.get(key)?.as_table_like()?;
    }

    Some(table)
}

/// The account's search endpoint table, created with the tables above it
/// when the document holds none, and whether it came out inline.
///
/// The endpoint is nested under the account's IMAP backend, there being
/// no other one to read the cache it embeds for, and an `imap` table
/// holding no `server` is a configuration that no longer loads: an
/// account that declares none is refused rather than given one.
fn embedding_mut<'a>(
    doc: &'a mut DocumentMut,
    name: &str,
) -> Result<(&'a mut dyn TableLike, bool)> {
    let names = account_names(doc);
    ensure_known(&names, name)?;

    let accounts = accounts_mut(doc)?;
    let account = account_mut(accounts, name)?;
    let inline = is_inline_table(account.get(EMBEDDING_PATH[0]));

    let Some(imap) = account
        .get_mut(EMBEDDING_PATH[0])
        .and_then(Item::as_table_like_mut)
    else {
        bail!(
            "Account `{name}` declares no IMAP backend, the search endpoint lives under its `cache`"
        );
    };

    create_path(imap, &EMBEDDING_PATH[1..], inline)
}

/// Walks `path` under `table`, creating every sub-table the document does
/// not hold, and returns the last of them with whether it is inline.
///
/// Only the last of them is written with a header of its own: the tables
/// above it exist for its sake, and one holding nothing else is not worth
/// a header in a file the user reads.
fn create_path<'a>(
    table: &'a mut dyn TableLike,
    path: &[&str],
    inline: bool,
) -> Result<(&'a mut dyn TableLike, bool)> {
    let Some((key, rest)) = path.split_first() else {
        return Ok((table, inline));
    };

    let shape = if rest.is_empty() {
        SubTable::Header
    } else {
        SubTable::Implicit
    };

    let (table, inline) = sub_table_mut(table, key, inline, shape)?;

    create_path(table, rest, inline)
}

/// The shape a sub-table the document does not hold is created with.
#[derive(Clone, Copy)]
enum SubTable {
    /// A table with a header of its own, `[a.b]`.
    Header,
    /// A table holding nothing but the table nested under it, written
    /// with no header at all, the child's own carrying the whole path.
    Implicit,
    /// A table whose keys are written inline with its parent's,
    /// `api-key.raw = "…"` rather than a header of its own.
    Dotted,
}

/// The sub-table `key` of `table`, created when the table does not hold
/// it.
///
/// Two things shape what is created, neither of which is what is already
/// there: a parent inline table, holding no `[header]` and so taking an
/// inline table whatever the shape; and the [`SubTable`] shape itself.
fn sub_table_mut<'a>(
    table: &'a mut dyn TableLike,
    key: &str,
    inline: bool,
    shape: SubTable,
) -> Result<(&'a mut dyn TableLike, bool)> {
    let item = table
        .entry(key)
        .or_insert_with(|| new_sub_table(inline, shape));

    let inline = is_inline_table(Some(item));

    let table = item
        .as_table_like_mut()
        .with_context(|| format!("`{key}` is not a table"))?;

    Ok((table, inline))
}

/// An empty table to nest under `key`.
fn new_sub_table(inline: bool, shape: SubTable) -> Item {
    if inline {
        return Item::Value(Value::InlineTable(InlineTable::new()));
    }

    let mut table = Table::new();

    match shape {
        SubTable::Header => (),
        SubTable::Implicit => table.set_implicit(true),
        SubTable::Dotted => table.set_dotted(true),
    }

    Item::Table(table)
}

/// Whether an item is an inline table, which is what a sub-table nested
/// in one has to be.
fn is_inline_table(item: Option<&Item>) -> bool {
    matches!(item, Some(Item::Value(Value::InlineTable(_))))
}

/// Writes one spelling of the endpoint key, creating the `api-key` table
/// it lives in when the account holds none.
fn set_api_key(table: &mut dyn TableLike, inline: bool, spelling: &str, value: &str) -> Result<()> {
    if table
        .get(API_KEY_KEY)
        .and_then(Item::as_table_like)
        .and_then(|key| key.get(spelling))
        .and_then(Item::as_str)
        == Some(value)
    {
        return Ok(());
    }

    // NOTE: the two spellings are two keys of one small table rather than
    // two sections, so it is dotted: `api-key.raw = "…"` reads as the one
    // setting it is.
    let (key, _) = sub_table_mut(table, API_KEY_KEY, inline, SubTable::Dotted)?;

    write_value(key, spelling, value);

    Ok(())
}

/// Removes one spelling of the endpoint key, and the `api-key` table with
/// it when that was the last key it held.
fn remove_api_key(table: &mut dyn TableLike, spelling: &str) {
    let Some(key) = table.get_mut(API_KEY_KEY).and_then(Item::as_table_like_mut) else {
        return;
    };

    key.remove(spelling);

    if key.is_empty() {
        table.remove(API_KEY_KEY);
    }
}

/// The accounts the document declares, in the order it declares them.
fn account_names(doc: &DocumentMut) -> Vec<String> {
    doc.get("accounts")
        .and_then(Item::as_table_like)
        .map(|accounts| accounts.iter().map(|(name, _)| name.to_owned()).collect())
        .unwrap_or_default()
}

/// Refuses a name the configuration does not declare, naming the
/// accounts it does.
fn ensure_known(names: &[String], name: &str) -> Result<()> {
    if names.iter().any(|known| known == name) {
        return Ok(());
    }

    if names.is_empty() {
        bail!("Account `{name}` not found, the configuration declares no account");
    }

    bail!(
        "Account `{name}` not found, the configuration holds: {}",
        names.join(", "),
    )
}

/// The `accounts` table of the document, which every account block and
/// account key lives in.
fn accounts_mut(doc: &mut DocumentMut) -> Result<&mut dyn TableLike> {
    doc.get_mut("accounts")
        .and_then(Item::as_table_like_mut)
        .context("The configuration declares no account")
}

/// The table-like item of one account, refusing a name the document holds
/// as something that is not a table.
fn account_mut<'a>(accounts: &'a mut dyn TableLike, name: &str) -> Result<&'a mut dyn TableLike> {
    accounts
        .get_mut(name)
        .and_then(Item::as_table_like_mut)
        .with_context(|| format!("Account `{name}` is not a table"))
}

/// The table-like item of one account, `None` when the document declares
/// no such account or declares it as something that is not a table.
fn account_ref<'a>(doc: &'a DocumentMut, name: &str) -> Option<&'a dyn TableLike> {
    doc.get("accounts")?
        .as_table_like()?
        .get(name)?
        .as_table_like()
}

/// Writes a boolean key, reporting whether it had to.
fn write_bool(table: &mut dyn TableLike, key: &str, value: bool) -> bool {
    if table.get(key).and_then(Item::as_bool) == Some(value) {
        return false;
    }

    write_value(table, key, value);

    true
}

/// Writes a value under a key, keeping what surrounds the previous one:
/// the key itself, and a comment trailing the value.
fn write_value(table: &mut dyn TableLike, key: &str, value: impl Into<Value>) {
    let value = value.into();

    match table.get_mut(key).and_then(Item::as_value_mut) {
        Some(old) => {
            let decor = old.decor().clone();
            *old = value;
            *old.decor_mut() = decor;
        }
        None => {
            table.insert(key, Item::Value(value));
        }
    }
}

/// The path a flag carries, as the configuration spells it.
///
/// Written as the user typed it, a relative path staying relative: the
/// value is read where a message is composed, not here.
fn path_string(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use std::{fmt, fs, path::PathBuf};

    use anyhow::Result;
    use clap::Parser;
    use pimalaya_cli::printer::Printer;
    use pimalaya_config::secret::Secret;
    use serde::Serialize;
    use tempfile::TempDir;
    use toml_edit::DocumentMut;

    use super::{
        API_KEY_COMMAND_KEY, API_KEY_KEY, API_KEY_RAW_KEY, AccountDefaultCommand,
        AccountEmbeddingCommand, AccountSignatureCommand, EmbeddingWrite, INSTRUCT_KEY, KeyOutcome,
        MODEL_KEY, SIGNATURE_FILE_KEY, SIGNATURE_HTML_FILE_KEY, SIGNATURE_HTML_KEY, SIGNATURE_KEY,
        SIGNATURE_KEYS, URL_KEY, clear_embedding, set_default, set_embedding, set_signature,
        write_if_changed,
    };
    use crate::config::Config;

    /// One value per signature key, the four spellings a user reaches with
    /// the argument, `--file`, `--html` and `--html-file`.
    const SIGNATURE_WRITES: [(&str, &str); 4] = [
        (SIGNATURE_KEY, "plain text"),
        (SIGNATURE_FILE_KEY, "~/signature.txt"),
        (SIGNATURE_HTML_KEY, "<p>html</p>"),
        (SIGNATURE_HTML_FILE_KEY, "~/signature.html"),
    ];

    /// An account with an IMAP backend and nothing else, the shape every
    /// search endpoint write is measured against.
    const IMAP_ACCOUNT: &str = "[accounts.work]\n\
                                email = \"work@example.com\"\n\
                                \n\
                                [accounts.work.imap]\n\
                                server = \"imap.example.com\"\n";

    /// The endpoint an account is given in the tests.
    const ENDPOINT_URL: &str = "https://api.siliconflow.cn/v1";

    /// The key an account is given in the tests.
    const ENDPOINT_KEY: &str = "sk-secret";

    /// The model an account is given in the tests.
    const ENDPOINT_MODEL: &str = "Qwen/Qwen3-Embedding-8B";

    /// The instruction an account is given in the tests.
    const ENDPOINT_INSTRUCT: &str =
        "Given a web search query, retrieve relevant passages that answer the query";

    /// A printer keeping what a command rendered, for the file-level
    /// tests.
    #[derive(Default)]
    struct TestPrinter(String);

    impl Printer for TestPrinter {
        fn out<T: fmt::Display + Serialize>(&mut self, data: T) -> Result<()> {
            self.0 = data.to_string();
            Ok(())
        }
    }

    /// A document parsed from `content`.
    fn doc(content: &str) -> DocumentMut {
        content.parse().expect("parse the document")
    }

    /// The document as a `toml` value, for assertions the syntax tree
    /// makes awkward.
    ///
    /// `toml::from_str` rather than `Value::from_str`, which parses a
    /// value and not a document.
    fn parsed(doc: &DocumentMut) -> toml::Value {
        toml::from_str(&doc.to_string()).expect("parse the rendered document")
    }

    /// A configuration file holding `content`, and the directory it lives
    /// in, kept alive by the caller.
    fn config(content: &str) -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("create a temporary directory");
        let path = dir.path().join("config.toml");
        fs::write(&path, content).expect("write the configuration");

        (dir, path)
    }

    /// One `himalaya account signature` command line, as clap parses it.
    fn parse(args: &[&str]) -> Result<AccountSignatureCommand, clap::Error> {
        let args = std::iter::once("signature").chain(args.iter().copied());

        AccountSignatureCommand::try_parse_from(args)
    }

    /// One `himalaya account embedding` command line, as clap parses it.
    fn parse_embedding(args: &[&str]) -> Result<AccountEmbeddingCommand, clap::Error> {
        let args = std::iter::once("embedding").chain(args.iter().copied());

        AccountEmbeddingCommand::try_parse_from(args)
    }

    /// An `account embedding` command over `name` carrying no flag, the
    /// ones the test adds being the ones it runs with.
    fn embedding(name: &str) -> AccountEmbeddingCommand {
        AccountEmbeddingCommand {
            name: name.to_owned(),
            url: None,
            api_key: None,
            api_key_command: None,
            model: None,
            instruct: None,
            clear: false,
        }
    }

    /// An endpoint write naming all four settings at once.
    fn endpoint_write() -> EmbeddingWrite<'static> {
        EmbeddingWrite {
            url: Some(ENDPOINT_URL),
            api_key: Some(ENDPOINT_KEY),
            api_key_command: None,
            model: Some(ENDPOINT_MODEL),
            instruct: Some(ENDPOINT_INSTRUCT),
        }
    }

    /// The block `endpoint_write` writes, as the configuration spells it.
    const WRITTEN_ENDPOINT: &str = "[accounts.work.imap.cache.embedding]\n\
                                    url = \"https://api.siliconflow.cn/v1\"\n\
                                    api-key.raw = \"sk-secret\"\n\
                                    model = \"Qwen/Qwen3-Embedding-8B\"\n\
                                    instruct = \"Given a web search query, retrieve relevant passages that answer the query\"\n";

    #[test]
    fn a_default_write_marks_one_account_and_unmarks_the_rest() {
        let mut doc = doc("[accounts.work]\n\
             default = true\n\
             email = \"work@example.com\"\n\
             \n\
             [accounts.home]\n\
             email = \"home@example.com\"\n");

        assert_eq!(set_default(&mut doc, "home").unwrap(), KeyOutcome::Set);

        let parsed = parsed(&doc);
        let accounts = parsed["accounts"].as_table().expect("the accounts table");

        assert_eq!(accounts["home"]["default"].as_bool(), Some(true));
        assert!(accounts["work"].get("default").is_none());
        assert_eq!(accounts.len(), 2, "{}", doc.to_string());
    }

    #[test]
    fn a_default_write_the_file_already_holds_is_a_no_op() {
        let source = "[accounts.work]\n\
                      default = true\n\
                      \n\
                      [accounts.home]\n\
                      email = \"home@example.com\"\n";

        let mut doc = doc(source);

        assert_eq!(
            set_default(&mut doc, "work").unwrap(),
            KeyOutcome::Unchanged
        );
        assert_eq!(doc.to_string(), source);
    }

    #[test]
    fn a_default_write_repeated_twice_removes_the_other_marker() {
        let mut doc = doc("[accounts.work]\n\
             default = true\n\
             \n\
             [accounts.home]\n\
             default = false\n\
             email = \"home@example.com\"\n");

        assert_eq!(set_default(&mut doc, "home").unwrap(), KeyOutcome::Set);

        let parsed = parsed(&doc);
        let accounts = parsed["accounts"].as_table().expect("the accounts table");

        assert_eq!(accounts["home"]["default"].as_bool(), Some(true));
        assert!(accounts["work"].get("default").is_none());
    }

    #[test]
    fn a_signature_write_inserts_replaces_and_removes() {
        let mut doc = doc("[accounts.work]\nemail = \"work@example.com\"\n");

        assert_eq!(
            set_signature(&mut doc, "work", SIGNATURE_KEY, Some("first")).unwrap(),
            KeyOutcome::Set,
        );
        assert!(doc.to_string().contains("signature = \"first\""));

        assert_eq!(
            set_signature(&mut doc, "work", SIGNATURE_KEY, Some("second")).unwrap(),
            KeyOutcome::Set,
        );

        let rendered = doc.to_string();
        assert!(rendered.contains("signature = \"second\""), "{rendered}");
        assert!(!rendered.contains("first"), "{rendered}");

        assert_eq!(
            set_signature(&mut doc, "work", SIGNATURE_KEY, Some("second")).unwrap(),
            KeyOutcome::Unchanged,
        );
        assert_eq!(doc.to_string(), rendered);

        assert_eq!(
            set_signature(&mut doc, "work", SIGNATURE_KEY, None).unwrap(),
            KeyOutcome::Removed,
        );
        assert!(
            !doc.to_string().contains("signature"),
            "{}",
            doc.to_string()
        );

        assert_eq!(
            set_signature(&mut doc, "work", SIGNATURE_KEY, None).unwrap(),
            KeyOutcome::Unchanged,
        );
    }

    #[test]
    fn the_four_signature_keys_write_side_by_side() {
        let mut doc = doc("[accounts.work]\nemail = \"work@example.com\"\n");

        for (key, value) in SIGNATURE_WRITES {
            assert_eq!(
                set_signature(&mut doc, "work", key, Some(value)).unwrap(),
                KeyOutcome::Set,
            );
        }

        let parsed = parsed(&doc);
        let account = parsed["accounts"]["work"]
            .as_table()
            .expect("the account table");

        for (key, value) in SIGNATURE_WRITES {
            assert_eq!(account[key].as_str(), Some(value), "{key}");
        }

        assert_eq!(
            account.len(),
            SIGNATURE_WRITES.len() + 1,
            "{}",
            doc.to_string(),
        );
    }

    #[test]
    fn clearing_one_signature_key_leaves_the_others_alone() {
        let mut doc = doc("[accounts.work]\nemail = \"work@example.com\"\n");

        for (key, value) in SIGNATURE_WRITES {
            set_signature(&mut doc, "work", key, Some(value)).unwrap();
        }

        assert_eq!(
            set_signature(&mut doc, "work", SIGNATURE_HTML_KEY, None).unwrap(),
            KeyOutcome::Removed,
        );

        let parsed = parsed(&doc);
        let account = parsed["accounts"]["work"]
            .as_table()
            .expect("the account table");

        assert!(account.get(SIGNATURE_HTML_KEY).is_none());
        assert_eq!(account[SIGNATURE_KEY].as_str(), Some("plain text"));
        assert_eq!(
            account[SIGNATURE_FILE_KEY].as_str(),
            Some("~/signature.txt"),
        );
        assert_eq!(
            account[SIGNATURE_HTML_FILE_KEY].as_str(),
            Some("~/signature.html"),
        );
    }

    #[test]
    fn a_clear_write_removes_every_signature_key() {
        let mut doc = doc("[accounts.work]\n\
             signature = \"plain\"\n\
             signature-file = \"~/signature.txt\"\n\
             signature-html = \"<p>html</p>\"\n\
             signature-html-file = \"~/signature.html\"\n\
             signature-delim = \"-- \"\n");

        for key in SIGNATURE_KEYS {
            assert_eq!(
                set_signature(&mut doc, "work", key, None).unwrap(),
                KeyOutcome::Removed,
                "{key}",
            );
        }

        let parsed = parsed(&doc);
        let account = parsed["accounts"]["work"]
            .as_table()
            .expect("the account table");

        // NOTE: `signature-delim` separates the signature from the body,
        // so it is not one of the keys a clear removes.
        assert_eq!(account.len(), 1, "{}", doc.to_string());
        assert_eq!(account["signature-delim"].as_str(), Some("-- "));
    }

    #[test]
    fn a_write_keeps_the_comments_and_the_key_order() {
        let mut doc = doc("# the account I read at work\n\
             [accounts.work]\n\
             email = \"work@example.com\" # where it sends from\n\
             display-name = \"Work\"\n\
             \n\
             # the server it reads from\n\
             [accounts.work.imap]\n\
             server = \"imap.example.com\"\n");

        set_signature(
            &mut doc,
            "work",
            SIGNATURE_HTML_FILE_KEY,
            Some("~/signature.html"),
        )
        .unwrap();

        let rendered = doc.to_string();

        assert!(
            rendered.contains("# the account I read at work"),
            "{rendered}"
        );
        assert!(rendered.contains("# where it sends from"), "{rendered}");
        assert!(
            rendered.contains("# the server it reads from"),
            "{rendered}"
        );
        assert!(
            rendered.contains("email = \"work@example.com\""),
            "{rendered}",
        );
        assert!(rendered.contains("display-name = \"Work\""), "{rendered}");

        // NOTE: the key lands among the account's own values, before its
        // sub-tables: after `[accounts.work.imap]` it would have parsed as
        // `imap.signature-html-file`.
        let written = rendered
            .find("signature-html-file")
            .expect("the key was written");
        let sub_table = rendered
            .find("[accounts.work.imap]")
            .expect("the sub-table survived");

        assert!(written < sub_table, "{rendered}");

        // NOTE: key order is what a re-parse cannot see, so it is asserted
        // on the text.
        let email = rendered.find("email =").expect("email stayed");
        let name = rendered
            .find("display-name =")
            .expect("display-name stayed");

        assert!(email < name, "{rendered}");
    }

    #[test]
    fn an_unknown_account_is_refused_and_the_document_left_alone() {
        let source = "[accounts.work]\nemail = \"work@example.com\"\n";
        let mut doc = doc(source);

        let err = set_signature(&mut doc, "nope", SIGNATURE_KEY, Some("hi")).unwrap_err();
        assert!(
            err.to_string().contains("Account `nope` not found"),
            "{err}"
        );
        assert!(err.to_string().contains("work"), "{err}");
        assert_eq!(doc.to_string(), source);

        let err = set_default(&mut doc, "nope").unwrap_err();
        assert!(
            err.to_string().contains("Account `nope` not found"),
            "{err}"
        );
        assert_eq!(doc.to_string(), source);
    }

    #[test]
    fn a_configuration_declaring_no_account_names_none() {
        let mut doc = doc("email = \"me@example.com\"\n");

        let err = set_default(&mut doc, "work").unwrap_err();

        assert!(err.to_string().contains("declares no account"), "{err}");
    }

    #[test]
    fn a_write_changing_nothing_writes_nothing() {
        let dir = tempfile::tempdir().expect("create a temporary directory");
        let path = dir.path().join("absent.toml");
        let doc = doc("signature = \"plain\"\n");

        // NOTE: the path is absent and its directory is not one, so a write
        // would fail rather than go unnoticed.
        assert!(!write_if_changed(&path, &doc.to_string(), &doc).unwrap());
        assert!(!path.exists());
    }

    #[test]
    fn a_write_targets_the_first_configuration_path() {
        let (_base_dir, base) = config("[accounts.work]\nemail = \"work@example.com\"\n");
        let (_overlay_dir, overlay) = config("[accounts.home]\nemail = \"home@example.com\"\n");
        let mut printer = TestPrinter::default();

        AccountDefaultCommand {
            name: Some("work".to_owned()),
        }
        .execute(&mut printer, &[base.clone(), overlay.clone()])
        .unwrap();

        assert!(printer.0.contains("default: set"), "{}", printer.0);
        assert!(
            fs::read_to_string(&base)
                .unwrap()
                .contains("default = true"),
            "the base was written",
        );
        assert_eq!(
            fs::read_to_string(&overlay).unwrap(),
            "[accounts.home]\nemail = \"home@example.com\"\n",
            "the overlay was left alone",
        );
    }

    #[test]
    fn a_command_on_an_unknown_account_leaves_the_file_alone() {
        let source = "[accounts.work]\nemail = \"work@example.com\"\n";
        let (_dir, path) = config(source);
        let mut printer = TestPrinter::default();

        let err = AccountSignatureCommand {
            name: "nope".to_owned(),
            text: Some("hi".to_owned()),
            file: None,
            html: None,
            html_file: None,
            clear: false,
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap_err();

        assert!(err.to_string().contains("`nope` not found"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
        assert!(printer.0.is_empty(), "{}", printer.0);
    }

    #[test]
    fn a_command_the_file_already_holds_writes_nothing() {
        let source = "[accounts.work]\ndefault = true\nsignature = \"plain\"\n";
        let (_dir, path) = config(source);
        let mut printer = TestPrinter::default();

        AccountDefaultCommand {
            name: Some("work".to_owned()),
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(printer.0.contains("default: unchanged"), "{}", printer.0);
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn an_html_signature_file_is_named_and_not_read() {
        let (_dir, path) = config("[accounts.work]\nemail = \"work@example.com\"\n");
        let mut printer = TestPrinter::default();

        // NOTE: nothing is there to read, the command writing the path
        // alone.
        let html_file = PathBuf::from("/nowhere/signature.html");

        AccountSignatureCommand {
            name: "work".to_owned(),
            text: None,
            file: None,
            html: None,
            html_file: Some(html_file),
            clear: false,
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(
            printer.0.contains("signature-html-file: set"),
            "{}",
            printer.0,
        );
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("signature-html-file = \"/nowhere/signature.html\""),
            "the path was written as given",
        );
    }

    #[test]
    fn a_clear_command_removes_the_signature_the_file_holds() {
        let (_dir, path) = config(
            "[accounts.work]\n\
             signature = \"plain\"\n\
             signature-html-file = \"~/signature.html\"\n\
             email = \"work@example.com\"\n",
        );
        let mut printer = TestPrinter::default();

        AccountSignatureCommand {
            name: "work".to_owned(),
            text: None,
            file: None,
            html: None,
            html_file: None,
            clear: true,
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(printer.0.contains("signature: removed"), "{}", printer.0);
        assert!(
            printer.0.contains("signature-html-file: removed"),
            "{}",
            printer.0,
        );
        assert!(
            printer.0.contains("signature-file: unchanged"),
            "{}",
            printer.0,
        );

        let rendered = fs::read_to_string(&path).unwrap();
        assert!(!rendered.contains("signature"), "{rendered}");
        assert!(
            rendered.contains("email = \"work@example.com\""),
            "{rendered}"
        );
    }

    #[test]
    fn a_signature_command_given_nothing_reports_the_keys_it_holds() {
        let source = "[accounts.work]\n\
                      signature = \"Best, Roy\"\n\
                      signature-html-file = \"~/signature.html\"\n\
                      signature-delim = \"~~~\\n\"\n\
                      email = \"work@example.com\"\n";
        let (_dir, path) = config(source);
        let mut printer = TestPrinter::default();

        AccountSignatureCommand {
            name: "work".to_owned(),
            text: None,
            file: None,
            html: None,
            html_file: None,
            clear: false,
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(printer.0.contains("Account: work"), "{}", printer.0);
        assert!(printer.0.contains("Configuration: "), "{}", printer.0);
        assert!(printer.0.contains("signature: Best, Roy"), "{}", printer.0);
        assert!(printer.0.contains("signature-file: none"), "{}", printer.0);
        assert!(printer.0.contains("signature-html: none"), "{}", printer.0);
        assert!(
            printer.0.contains("signature-html-file: ~/signature.html"),
            "{}",
            printer.0,
        );

        // NOTE: the separator carries its own newline, so it is escaped
        // rather than broken across the report.
        assert!(
            printer.0.contains(r"signature-delim: ~~~\n"),
            "{}",
            printer.0
        );

        // NOTE: a signature is the user's own words, so a report names the
        // key it is held in and never the words themselves.
        assert!(printer.0.contains("Best, Roy"), "{}", printer.0);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            source,
            "a report writes nothing",
        );
    }

    #[test]
    fn a_signature_report_names_every_key_it_holds() {
        let source = "[accounts.work]\n\
                      signature = \"Best, Roy\"\n\
                      signature-file = \"~/signature.txt\"\n";
        let (_dir, path) = config(source);
        let mut printer = JsonPrinter::default();

        AccountSignatureCommand {
            name: "work".to_owned(),
            text: None,
            file: None,
            html: None,
            html_file: None,
            clear: false,
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(
            printer
                .0
                .contains(r#"{"key":"signature","held":{"named":"Best, Roy"}}"#),
            "{}",
            printer.0,
        );
        assert!(
            printer
                .0
                .contains(r#"{"key":"signature-file","held":{"named":"~/signature.txt"}}"#),
            "{}",
            printer.0,
        );
        assert!(printer.0.contains("Best, Roy"), "{}", printer.0);
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn a_default_command_given_no_name_reports_the_account_marked() {
        let source = "[accounts.work]\n\
                      default = true\n\
                      email = \"work@example.com\"\n\
                      \n\
                      [accounts.home]\n\
                      email = \"home@example.com\"\n";
        let (_dir, path) = config(source);
        let mut printer = TestPrinter::default();

        AccountDefaultCommand { name: None }
            .execute(&mut printer, &[path.clone()])
            .unwrap();

        assert!(printer.0.contains("Account: work"), "{}", printer.0);
        assert!(printer.0.contains("Configuration: "), "{}", printer.0);
        assert!(printer.0.contains("default: true"), "{}", printer.0);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            source,
            "a report writes nothing",
        );
    }

    #[test]
    fn a_default_report_names_no_account_when_none_is_marked() {
        let source = "[accounts.work]\nemail = \"work@example.com\"\n";
        let (_dir, path) = config(source);
        let mut printer = TestPrinter::default();

        AccountDefaultCommand { name: None }
            .execute(&mut printer, &[path.clone()])
            .unwrap();

        assert!(printer.0.contains("Account: none"), "{}", printer.0);
        assert!(printer.0.contains("default: none"), "{}", printer.0);
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn a_write_still_reports_the_change_it_made_as_json() {
        let (_dir, path) = config("[accounts.work]\nemail = \"work@example.com\"\n");
        let mut printer = JsonPrinter::default();

        AccountDefaultCommand {
            name: Some("work".to_owned()),
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(printer.0.contains(r#""account":"work""#), "{}", printer.0);
        assert!(printer.0.contains(r#""written":true"#), "{}", printer.0);
        assert!(printer.0.contains(r#""outcome":"set""#), "{}", printer.0);
    }

    #[test]
    fn a_signature_report_on_an_unknown_account_leaves_the_file_alone() {
        let source = "[accounts.work]\nemail = \"work@example.com\"\n";
        let (_dir, path) = config(source);
        let mut printer = TestPrinter::default();

        let err = AccountSignatureCommand {
            name: "nope".to_owned(),
            text: None,
            file: None,
            html: None,
            html_file: None,
            clear: false,
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap_err();

        assert!(err.to_string().contains("`nope` not found"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
        assert!(printer.0.is_empty(), "{}", printer.0);
    }

    #[test]
    fn a_signature_value_contradicts_every_other_one() {
        assert!(parse(&["work", "hi", "--file", "/tmp/signature.txt"]).is_err());
        assert!(parse(&["work", "hi", "--html", "<p>hi</p>"]).is_err());
        assert!(parse(&["work", "hi", "--html-file", "/tmp/signature.html"]).is_err());
        assert!(parse(&["work", "hi", "--clear"]).is_err());
        assert!(
            parse(&[
                "work",
                "--file",
                "/tmp/signature.txt",
                "--html",
                "<p>hi</p>"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "work",
                "--html",
                "<p>hi</p>",
                "--html-file",
                "/tmp/signature.html",
            ])
            .is_err()
        );
        assert!(parse(&["work", "--html-file", "/tmp/signature.html", "--clear",]).is_err());

        assert!(parse(&["work", "hi"]).is_ok());
        assert!(parse(&["work", "--file", "/tmp/signature.txt"]).is_ok());
        assert!(parse(&["work", "--html", "<p>hi</p>"]).is_ok());
        assert!(parse(&["work", "--html-file", "/tmp/signature.html"]).is_ok());
        assert!(parse(&["work", "--clear"]).is_ok());
    }

    /// A printer keeping what a command rendered, as JSON.
    #[derive(Default)]
    struct JsonPrinter(String);

    impl Printer for JsonPrinter {
        fn out<T: fmt::Display + Serialize>(&mut self, data: T) -> Result<()> {
            self.0 = serde_json::to_string(&data)?;
            Ok(())
        }
    }

    #[test]
    fn an_endpoint_write_lands_under_the_imap_cache_block() {
        let mut doc = doc(IMAP_ACCOUNT);

        set_embedding(&mut doc, "work", &endpoint_write()).unwrap();

        let parsed = parsed(&doc);
        let embedding = &parsed["accounts"]["work"]["imap"]["cache"]["embedding"];

        assert_eq!(embedding[URL_KEY].as_str(), Some(ENDPOINT_URL));
        assert_eq!(
            embedding[API_KEY_KEY][API_KEY_RAW_KEY].as_str(),
            Some(ENDPOINT_KEY),
        );
        assert_eq!(embedding[MODEL_KEY].as_str(), Some(ENDPOINT_MODEL));
        assert_eq!(embedding[INSTRUCT_KEY].as_str(), Some(ENDPOINT_INSTRUCT));

        // NOTE: a syntax tree is no proof that the configuration loads, so
        // the block is read back through the typed one too.
        let config: Config = toml::from_str(&doc.to_string()).expect("parse the configuration");
        let embedding = config.accounts["work"]
            .imap
            .as_ref()
            .expect("the imap block")
            .cache
            .embedding
            .as_ref()
            .expect("the endpoint");

        assert_eq!(embedding.url.as_deref(), Some(ENDPOINT_URL));
        assert_eq!(embedding.model.as_deref(), Some(ENDPOINT_MODEL));
        assert_eq!(embedding.instruct.as_deref(), Some(ENDPOINT_INSTRUCT));
        assert!(
            matches!(embedding.api_key, Some(Secret::Raw(_))),
            "the key is the literal the flag wrote",
        );
    }

    #[test]
    fn each_endpoint_setting_leaves_the_others_where_they_are() {
        let mut doc = doc(IMAP_ACCOUNT);

        set_embedding(
            &mut doc,
            "work",
            &EmbeddingWrite {
                url: Some(ENDPOINT_URL),
                ..Default::default()
            },
        )
        .unwrap();
        set_embedding(
            &mut doc,
            "work",
            &EmbeddingWrite {
                model: Some(ENDPOINT_MODEL),
                ..Default::default()
            },
        )
        .unwrap();
        set_embedding(
            &mut doc,
            "work",
            &EmbeddingWrite {
                api_key: Some(ENDPOINT_KEY),
                ..Default::default()
            },
        )
        .unwrap();

        let parsed = parsed(&doc);
        let embedding = &parsed["accounts"]["work"]["imap"]["cache"]["embedding"];

        assert_eq!(embedding[URL_KEY].as_str(), Some(ENDPOINT_URL));
        assert_eq!(embedding[MODEL_KEY].as_str(), Some(ENDPOINT_MODEL));
        assert_eq!(
            embedding[API_KEY_KEY][API_KEY_RAW_KEY].as_str(),
            Some(ENDPOINT_KEY),
        );
        assert_eq!(
            embedding.as_table().expect("the endpoint table").len(),
            3,
            "{}",
            doc.to_string(),
        );
    }

    #[test]
    fn an_endpoint_key_a_command_holds_is_written_as_a_command() {
        let mut doc = doc(IMAP_ACCOUNT);

        set_embedding(
            &mut doc,
            "work",
            &EmbeddingWrite {
                api_key_command: Some("pass show siliconflow"),
                ..Default::default()
            },
        )
        .unwrap();

        let parsed = parsed(&doc);
        let key = &parsed["accounts"]["work"]["imap"]["cache"]["embedding"][API_KEY_KEY];

        assert_eq!(
            key[API_KEY_COMMAND_KEY].as_str(),
            Some("pass show siliconflow"),
        );

        let config: Config = toml::from_str(&doc.to_string()).expect("parse the configuration");
        let embedding = config.accounts["work"]
            .imap
            .as_ref()
            .expect("the imap block")
            .cache
            .embedding
            .as_ref()
            .expect("the endpoint");

        assert!(
            matches!(embedding.api_key, Some(Secret::Command(_))),
            "the key is the command the flag wrote",
        );
    }

    #[test]
    fn the_two_endpoint_key_spellings_replace_each_other() {
        let mut doc = doc(IMAP_ACCOUNT);

        set_embedding(&mut doc, "work", &endpoint_write()).unwrap();

        set_embedding(
            &mut doc,
            "work",
            &EmbeddingWrite {
                api_key_command: Some("pass show siliconflow"),
                ..Default::default()
            },
        )
        .unwrap();

        let rendered = doc.to_string();
        assert!(
            rendered.contains("api-key.command = \"pass show siliconflow\""),
            "{rendered}",
        );
        assert!(!rendered.contains("api-key.raw"), "{rendered}");

        set_embedding(
            &mut doc,
            "work",
            &EmbeddingWrite {
                api_key: Some("sk-other"),
                ..Default::default()
            },
        )
        .unwrap();

        let rendered = doc.to_string();
        assert!(
            rendered.contains("api-key.raw = \"sk-other\""),
            "{rendered}"
        );
        assert!(!rendered.contains("api-key.command"), "{rendered}");
    }

    #[test]
    fn an_endpoint_write_the_file_already_holds_touches_nothing() {
        let source = format!("{IMAP_ACCOUNT}\n{WRITTEN_ENDPOINT}");
        let mut doc = doc(&source);

        set_embedding(&mut doc, "work", &endpoint_write()).unwrap();

        assert_eq!(doc.to_string(), source);
    }

    #[test]
    fn a_clear_removes_the_endpoint_block_and_nothing_else() {
        let source = format!(
            "[accounts.work.imap]\n\
             server = \"imap.example.com\"\n\
             \n\
             [accounts.work.imap.cache]\n\
             enabled = true\n\
             \n\
             {WRITTEN_ENDPOINT}",
        );

        let mut written = doc(&source);

        clear_embedding(&mut written, "work").unwrap();

        let rendered = written.to_string();
        assert!(!rendered.contains("embedding"), "{rendered}");
        assert!(rendered.contains("enabled = true"), "{rendered}");
        assert!(
            rendered.contains("server = \"imap.example.com\""),
            "{rendered}",
        );

        // NOTE: a clear meeting no block is a clear of nothing.
        let mut empty = doc(IMAP_ACCOUNT);

        clear_embedding(&mut empty, "work").unwrap();

        assert_eq!(empty.to_string(), IMAP_ACCOUNT);
    }

    #[test]
    fn an_endpoint_write_keeps_the_comments_and_the_key_order() {
        let mut doc = doc("# the account I read at work\n\
             [accounts.work]\n\
             email = \"work@example.com\" # where it sends from\n\
             \n\
             [accounts.work.imap]\n\
             server = \"imap.example.com\"\n\
             \n\
             # the cache I read offline from\n\
             [accounts.work.imap.cache]\n\
             enabled = true # on for 163.com\n");

        set_embedding(&mut doc, "work", &endpoint_write()).unwrap();

        let rendered = doc.to_string();

        for comment in [
            "# the account I read at work",
            "# where it sends from",
            "# the cache I read offline from",
            "# on for 163.com",
        ] {
            assert!(rendered.contains(comment), "{rendered}");
        }

        // NOTE: the block belongs under the cache it embeds for, after the
        // keys the user wrote there.
        let enabled = rendered
            .find("enabled = true")
            .expect("the cache key stayed");
        let block = rendered
            .find("[accounts.work.imap.cache.embedding]")
            .expect("the block landed");

        assert!(enabled < block, "{rendered}");

        // NOTE: key order is what a re-parse cannot see, so it is asserted
        // on the text.
        let email = rendered.find("email =").expect("email stayed");
        let server = rendered.find("server =").expect("server stayed");

        assert!(email < server, "{rendered}");
    }

    #[test]
    fn an_endpoint_write_needs_an_imap_backend() {
        let source = "[accounts.work]\nemail = \"work@example.com\"\n";
        let mut doc = doc(source);

        let err = set_embedding(&mut doc, "work", &endpoint_write()).unwrap_err();

        assert!(
            err.to_string().contains("declares no IMAP backend"),
            "{err}"
        );
        assert_eq!(doc.to_string(), source);
    }

    #[test]
    fn an_endpoint_write_nests_an_inline_account() {
        let mut doc = doc("[accounts]\n\
             work = { email = \"work@example.com\", imap = { server = \"imap.example.com\" } }\n");

        set_embedding(&mut doc, "work", &endpoint_write()).unwrap();

        // NOTE: an inline table holds no `[header]`, so the block nests
        // inline too, and the document it renders still has to parse.
        let config: Config = toml::from_str(&doc.to_string()).expect("parse the rendered document");
        let embedding = config.accounts["work"]
            .imap
            .as_ref()
            .expect("the imap block")
            .cache
            .embedding
            .as_ref()
            .expect("the endpoint");

        assert_eq!(embedding.url.as_deref(), Some(ENDPOINT_URL));
    }

    #[test]
    fn an_unknown_account_is_refused_by_an_endpoint_write_too() {
        let mut doc = doc(IMAP_ACCOUNT);

        let err = set_embedding(&mut doc, "nope", &endpoint_write()).unwrap_err();
        assert!(
            err.to_string().contains("Account `nope` not found"),
            "{err}"
        );
        assert_eq!(doc.to_string(), IMAP_ACCOUNT);

        let err = clear_embedding(&mut doc, "nope").unwrap_err();
        assert!(
            err.to_string().contains("Account `nope` not found"),
            "{err}"
        );
        assert_eq!(doc.to_string(), IMAP_ACCOUNT);
    }

    #[test]
    #[ignore = "`account embedding` is retired and refuses; these exercise it"]
    fn a_report_names_the_endpoint_the_account_holds() {
        let source = format!(
            "{IMAP_ACCOUNT}\n\
             [accounts.work.imap.cache.embedding]\n\
             url = \"{ENDPOINT_URL}\"\n\
             model = \"{ENDPOINT_MODEL}\"\n",
        );
        let (_dir, path) = config(&source);
        let mut printer = TestPrinter::default();

        embedding("work")
            .execute(&mut printer, &[path.clone()])
            .unwrap();

        assert!(
            printer.0.contains(&format!("url: {ENDPOINT_URL}")),
            "{}",
            printer.0,
        );
        assert!(printer.0.contains("api-key: none"), "{}", printer.0);
        assert!(
            printer.0.contains(&format!("model: {ENDPOINT_MODEL}")),
            "{}",
            printer.0,
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            source,
            "a report writes nothing",
        );

        let keyed = format!("{IMAP_ACCOUNT}\n{WRITTEN_ENDPOINT}");
        let (_dir, path) = config(&keyed);
        let mut printer = TestPrinter::default();

        embedding("work")
            .execute(&mut printer, &[path.clone()])
            .unwrap();

        assert!(printer.0.contains("api-key: raw"), "{}", printer.0);

        // NOTE: an emptied url is no endpoint, the url being the switch:
        // the report reads it as an absent one.
        let emptied = format!(
            "{IMAP_ACCOUNT}\n\
             [accounts.work.imap.cache.embedding]\n\
             url = \"\"\n",
        );
        let (_dir, path) = config(&emptied);
        let mut printer = TestPrinter::default();

        embedding("work")
            .execute(&mut printer, &[path.clone()])
            .unwrap();

        assert!(printer.0.contains("url: none"), "{}", printer.0);
    }

    #[test]
    #[ignore = "`account embedding` is retired and refuses; these exercise it"]
    fn an_endpoint_command_never_echoes_the_key_it_writes() {
        let (_dir, path) = config(IMAP_ACCOUNT);
        let mut printer = TestPrinter::default();

        AccountEmbeddingCommand {
            api_key: Some(ENDPOINT_KEY.to_owned()),
            ..embedding("work")
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(printer.0.contains("api-key: raw"), "{}", printer.0);
        assert!(!printer.0.contains(ENDPOINT_KEY), "{}", printer.0);

        let mut printer = JsonPrinter::default();

        AccountEmbeddingCommand {
            api_key: Some("sk-other".to_owned()),
            ..embedding("work")
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(printer.0.contains(r#""api_key":"raw""#), "{}", printer.0);
        assert!(!printer.0.contains("sk-other"), "{}", printer.0);
    }

    #[test]
    #[ignore = "`account embedding` is retired and refuses; these exercise it"]
    fn a_clear_command_removes_the_endpoint_the_file_holds() {
        let source = format!("{IMAP_ACCOUNT}\n{WRITTEN_ENDPOINT}");
        let (_dir, path) = config(&source);
        let mut printer = TestPrinter::default();

        AccountEmbeddingCommand {
            clear: true,
            ..embedding("work")
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert!(printer.0.contains("url: none"), "{}", printer.0);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            IMAP_ACCOUNT,
            "the tables the block lived in left with it",
        );
    }

    #[test]
    #[ignore = "`account embedding` is retired and refuses; these exercise it"]
    fn an_endpoint_command_on_an_unknown_account_leaves_the_file_alone() {
        let (_dir, path) = config(IMAP_ACCOUNT);
        let mut printer = TestPrinter::default();

        let err = AccountEmbeddingCommand {
            url: Some(ENDPOINT_URL.to_owned()),
            ..embedding("nope")
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap_err();

        assert!(err.to_string().contains("`nope` not found"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), IMAP_ACCOUNT);
        assert!(printer.0.is_empty(), "{}", printer.0);
    }

    #[test]
    #[ignore = "`account embedding` is retired and refuses; these exercise it"]
    fn an_endpoint_command_the_file_already_holds_writes_nothing() {
        let source = format!("{IMAP_ACCOUNT}\n{WRITTEN_ENDPOINT}");
        let (_dir, path) = config(&source);
        let mut printer = TestPrinter::default();

        AccountEmbeddingCommand {
            url: Some(ENDPOINT_URL.to_owned()),
            api_key: Some(ENDPOINT_KEY.to_owned()),
            api_key_command: None,
            model: Some(ENDPOINT_MODEL.to_owned()),
            ..embedding("work")
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn an_endpoint_key_contradicts_its_command() {
        assert!(parse_embedding(&["work", "--api-key", "k", "--api-key-command", "c"]).is_err());
        assert!(parse_embedding(&["work", "--clear", "--url", ENDPOINT_URL]).is_err());
        assert!(parse_embedding(&["work", "--clear", "--api-key", "k"]).is_err());
        assert!(parse_embedding(&["work", "--clear", "--api-key-command", "c"]).is_err());
        assert!(parse_embedding(&["work", "--clear", "--model", "m"]).is_err());
        assert!(parse_embedding(&["work", "--clear", "--instruct", "i"]).is_err());

        assert!(parse_embedding(&["work"]).is_ok());
        assert!(parse_embedding(&["work", "--clear"]).is_ok());
        assert!(parse_embedding(&["work", "--url", ENDPOINT_URL]).is_ok());
        assert!(parse_embedding(&["work", "--instruct", ENDPOINT_INSTRUCT]).is_ok());
        assert!(
            parse_embedding(&[
                "work",
                "--url",
                ENDPOINT_URL,
                "--api-key",
                "k",
                "--model",
                "m",
                "--instruct",
                ENDPOINT_INSTRUCT,
            ])
            .is_ok()
        );
    }

    #[test]
    fn an_endpoint_instruct_write_leaves_the_others_where_they_are() {
        let mut doc = doc(&format!("{IMAP_ACCOUNT}\n{WRITTEN_ENDPOINT}"));

        set_embedding(
            &mut doc,
            "work",
            &EmbeddingWrite {
                instruct: Some("another instruction"),
                ..Default::default()
            },
        )
        .unwrap();

        let parsed = parsed(&doc);
        let embedding = &parsed["accounts"]["work"]["imap"]["cache"]["embedding"];

        assert_eq!(
            embedding[INSTRUCT_KEY].as_str(),
            Some("another instruction"),
        );
        assert_eq!(embedding[URL_KEY].as_str(), Some(ENDPOINT_URL));
        assert_eq!(embedding[MODEL_KEY].as_str(), Some(ENDPOINT_MODEL));
        assert_eq!(
            embedding[API_KEY_KEY][API_KEY_RAW_KEY].as_str(),
            Some(ENDPOINT_KEY),
        );
    }

    #[test]
    #[ignore = "`account embedding` is retired and refuses; these exercise it"]
    fn an_instruct_command_writes_its_own_key_and_alone() {
        let (_dir, path) = config(IMAP_ACCOUNT);
        let mut printer = TestPrinter::default();

        AccountEmbeddingCommand {
            instruct: Some(ENDPOINT_INSTRUCT.to_owned()),
            ..embedding("work")
        }
        .execute(&mut printer, &[path.clone()])
        .unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!(
                "{IMAP_ACCOUNT}\n\
                 [accounts.work.imap.cache.embedding]\n\
                 instruct = \"{ENDPOINT_INSTRUCT}\"\n",
            ),
        );
        assert!(
            printer
                .0
                .contains(&format!("instruct: {ENDPOINT_INSTRUCT}")),
            "{}",
            printer.0,
        );
    }

    #[test]
    #[ignore = "`account embedding` is retired and refuses; these exercise it"]
    fn a_report_names_the_instruction_the_account_holds() {
        let source = format!("{IMAP_ACCOUNT}\n{WRITTEN_ENDPOINT}");
        let (_dir, path) = config(&source);
        let mut printer = TestPrinter::default();

        embedding("work")
            .execute(&mut printer, &[path.clone()])
            .unwrap();

        assert!(
            printer
                .0
                .contains(&format!("instruct: {ENDPOINT_INSTRUCT}")),
            "{}",
            printer.0,
        );
        assert!(!printer.0.contains(ENDPOINT_KEY), "{}", printer.0);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            source,
            "a report writes nothing",
        );

        let bare = format!(
            "{IMAP_ACCOUNT}\n[accounts.work.imap.cache.embedding]\nurl = \"{ENDPOINT_URL}\"\n"
        );
        let (_dir, path) = config(&bare);
        let mut printer = TestPrinter::default();

        embedding("work")
            .execute(&mut printer, &[path.clone()])
            .unwrap();

        assert!(printer.0.contains("instruct: none"), "{}", printer.0);
    }
}

/// The `account provider` command: list the presets, show one, apply one to
/// an account, or clear the assignment, reading and writing the base
/// configuration as a syntax tree so the file's comments and order are kept.
#[derive(Debug, Parser)]
pub struct AccountProviderCommand {
    /// The account whose provider to write or report.
    #[arg(value_name = "ACCOUNT", required = false)]
    pub name: Option<String>,
    /// Apply this provider preset to the account.
    #[arg(long, value_name = "PROVIDER", conflicts_with = "clear")]
    pub set: Option<String>,
    /// List the presets instead of applying one.
    #[arg(long, conflicts_with = "name")]
    pub list: bool,
    /// Show a preset's surfaces and window.
    #[arg(long, value_name = "PROVIDER", conflicts_with = "name")]
    pub show: Option<String>,
    /// Remove the provider assignment and every surface it expanded to.
    #[arg(long, conflicts_with_all = ["set", "list", "show"])]
    pub clear: bool,
}

impl AccountProviderCommand {
    /// Lists the presets, shows one, applies one, or clears the assignment.
    ///
    /// The cache windows are not this command's: a preset names the surfaces
    /// and nothing else, and `account cache` writes the windows an account
    /// keeps.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let Self {
            name,
            set,
            list,
            show,
            clear,
        } = self;

        if list {
            let summary: Vec<PresetSummary> = presets()
                .iter()
                .map(|preset| PresetSummary {
                    name: preset.name.to_owned(),
                    keep: preset.keep.to_owned(),
                    surfaces: preset.surfaces.len(),
                })
                .collect();
            return printer.out(PresetSummaries(summary));
        }

        if let Some(preset_name) = show.as_deref() {
            let Some(preset) = preset(preset_name) else {
                bail!("No provider preset named `{preset_name}`");
            };
            return printer.out(preset);
        }

        let account = name.unwrap_or_else(|| "default".to_owned());
        let (path, mut doc) = load_base(config_paths)?;
        let before = doc.to_string();

        if clear {
            clear_provider(&mut doc, &account)?;
        } else if let Some(preset_name) = set.as_deref() {
            let Some(preset) = preset(preset_name) else {
                bail!("No provider preset named `{preset_name}`");
            };
            set_provider(&mut doc, &account, &preset)?;
        } else {
            ensure_known(&account_names(&doc), &account)?;
        }

        let held = held_provider(&doc, &account);

        printer.out(ProviderReport {
            account,
            written: write_if_changed(&path, &before, &doc)?,
            path,
            provider: held.provider,
            surfaces: held.surfaces,
        })
    }
}

/// One preset as shown in `provider list`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PresetSummary {
    pub name: String,
    pub keep: String,
    pub surfaces: usize,
}

impl fmt::Display for PresetSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({} surfaces, keep {})",
            self.name, self.surfaces, self.keep
        )
    }
}

/// The presets as a list, in the order they are shown.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(transparent)]
struct PresetSummaries(Vec<PresetSummary>);

impl fmt::Display for PresetSummaries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for summary in &self.0 {
            writeln!(f, "{}", summary)?;
        }
        Ok(())
    }
}

/// The `account provider` output: what the account holds once the run is over.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProviderReport {
    pub account: String,
    pub written: bool,
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub surfaces: Vec<SearchSurfaceConfig>,
}

impl fmt::Display for ProviderReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_heading(f, &self.account, &self.path)?;
        writeln!(f, "  provider: {}", reported(self.provider.as_deref()))?;
        for surface in &self.surfaces {
            writeln!(
                f,
                "    - {} ({}): full_text={}, fields={}, timeout_ms={}",
                surface.name,
                format!("{:?}", surface.kind),
                surface
                    .full_text
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| NONE.to_owned()),
                surface.fields.join(","),
                surface
                    .timeout_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| NONE.to_owned()),
            )?;
        }
        Ok(())
    }
}

/// The provider assignment a document holds, expanded from the preset when
/// there is one.
#[derive(Clone, Debug, Default)]
struct ProviderHeld {
    provider: Option<String>,
    surfaces: Vec<SearchSurfaceConfig>,
}

fn held_provider(doc: &DocumentMut, account: &str) -> ProviderHeld {
    let Some(account) = doc
        .get("accounts")
        .and_then(Item::as_table_like)
        .and_then(|accounts| accounts.get(account))
        .and_then(Item::as_table_like)
    else {
        return ProviderHeld::default();
    };

    let provider = account
        .get("provider")
        .and_then(Item::as_str)
        .map(str::to_owned);

    let surfaces = provider
        .as_deref()
        .and_then(preset)
        .map(|preset| surfaces_of(&preset))
        .unwrap_or_default();

    ProviderHeld { provider, surfaces }
}

/// Applies `preset` to `account`, writing the assignment. The surfaces are
/// expanded at read time, so the file stays one line per choice.
fn set_provider(doc: &mut DocumentMut, account: &str, preset: &Preset) -> Result<()> {
    ensure_known(&account_names(doc), account)?;

    let accounts = accounts_mut(doc)?;
    let account = account_mut(accounts, account)?;

    write_value(account, "provider", preset.name);

    Ok(())
}

/// Writes the windows the local cache keeps, at the account level: the retention
/// span, the pull span, and whether the cache is on at all.
fn set_cache_windows(
    doc: &mut DocumentMut,
    account: &str,
    retention: Option<&str>,
    pull: Option<&str>,
    enabled: Option<bool>,
) -> Result<()> {
    ensure_known(&account_names(doc), account)?;
    let accounts = accounts_mut(doc)?;
    let account = account_mut(accounts, account)?;

    let inline = is_inline_table(account.get("imap"));
    let (cache, _) = create_path(account, &["imap", "cache"], inline)?;

    if let Some(enabled) = enabled {
        write_value(cache, "enabled", enabled);
    }
    if let Some(retention) = retention {
        write_value(cache, "retention", retention);
    }
    if let Some(pull) = pull {
        write_value(cache, "pull", pull);
    }

    Ok(())
}

/// The `account cache` command: report or write the windows the local cache
/// keeps.
///
/// The windows are the account's, not a preset's: a provider expands to the
/// surfaces and stops there, so how far back the cache reaches and how long a
/// body is kept are set here, in one place.
#[derive(Debug, Parser)]
pub struct AccountCacheCommand {
    /// The account whose cache windows to write or report.
    pub name: String,
    /// How long a body is kept: the retention span (`6mo`, `2y`, `forever`).
    ///
    /// Measured from the last reference to a message, not from its `Date:`.
    #[arg(long, value_name = "SPAN", alias = "hot")]
    pub retention: Option<String>,
    /// How far back a pull reaches: the pull span.
    ///
    /// Measured from the message's own `Date:`, which is what a server is
    /// asked about.
    #[arg(long, value_name = "SPAN", alias = "cold", alias = "keep")]
    pub pull: Option<String>,
    /// Whether the local cache takes part in a search.
    #[arg(long, value_name = "BOOL")]
    pub enabled: Option<bool>,
}

impl AccountCacheCommand {
    /// Writes the windows, reports them, or both.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let Self {
            name,
            retention,
            pull,
            enabled,
        } = self;

        let (path, mut doc) = load_base(config_paths)?;
        let before = doc.to_string();

        if retention.is_some() || pull.is_some() || enabled.is_some() {
            set_cache_windows(&mut doc, &name, retention.as_deref(), pull.as_deref(), enabled)?;
        } else {
            // NOTE: a report writes nothing, but it still only reports an
            // account the configuration declares.
            ensure_known(&account_names(&doc), &name)?;
        }

        let held = cache_windows_held(&doc, &name);

        printer.out(AccountCacheReport {
            account: name,
            written: write_if_changed(&path, &before, &doc)?,
            path,
            enabled: held.enabled,
            retention: held.retention,
            retention_days: held.retention_days,
            pull: held.pull,
            pull_days: held.pull_days,
        })
    }
}

/// The `account cache` output: the windows the account holds once the run is
/// over, and what they resolve to.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AccountCacheReport {
    /// The account that was reported or written to.
    pub account: String,
    /// The base configuration file holding the windows.
    pub path: PathBuf,
    /// Whether the file was written.
    pub written: bool,
    /// Whether the cache is on.
    pub enabled: bool,
    /// The retention span as written, absent when the default applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention: Option<String>,
    /// The retention span in days, absent when every body is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u32>,
    /// The pull span as written, absent when the default applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pull: Option<String>,
    /// The pull span in days, absent when nothing is bounded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pull_days: Option<u32>,
}

impl fmt::Display for AccountCacheReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_heading(f, &self.account, &self.path)?;
        writeln!(f, "  enabled: {}", self.enabled)?;
        writeln!(
            f,
            "  retention: {} ({} days)",
            reported(self.retention.as_deref()),
            self.retention_days
                .map(|days| days.to_string())
                .unwrap_or_else(|| "forever".to_owned()),
        )?;
        writeln!(
            f,
            "  pull: {} ({} days)",
            reported(self.pull.as_deref()),
            self.pull_days
                .map(|days| days.to_string())
                .unwrap_or_else(|| "forever".to_owned()),
        )?;
        Ok(())
    }
}

/// The windows a document holds, resolved the way the binary reads them.
#[derive(Clone, Debug, Default)]
struct CacheWindowsHeld {
    enabled: bool,
    retention: Option<String>,
    retention_days: Option<u32>,
    pull: Option<String>,
    pull_days: Option<u32>,
}

fn cache_windows_held(doc: &DocumentMut, account: &str) -> CacheWindowsHeld {
    let Some(account) = doc
        .get("accounts")
        .and_then(Item::as_table_like)
        .and_then(|accounts| accounts.get(account))
        .and_then(Item::as_table_like)
    else {
        return CacheWindowsHeld::default();
    };

    let cache = account
        .get("imap")
        .and_then(Item::as_table_like)
        .and_then(|imap| imap.get("cache"))
        .and_then(Item::as_table_like);

    let Some(cache) = cache else {
        return CacheWindowsHeld {
            retention_days: Some(crate::config::DEFAULT_RETENTION_DAYS),
            pull_days: Some(crate::config::DEFAULT_PULL_DAYS),
            ..Default::default()
        };
    };

    let enabled = cache
        .get("enabled")
        .and_then(Item::as_bool)
        .unwrap_or(false);
    // NOTE: the keys this build writes are read beside the ones it replaced,
    // so a report on a file an earlier build wrote names the span it holds.
    let retention = cache
        .get("retention")
        .or_else(|| cache.get("hot"))
        .and_then(Item::as_str)
        .map(str::to_owned);
    let pull = cache
        .get("pull")
        .or_else(|| cache.get("cold"))
        .or_else(|| cache.get("keep"))
        .and_then(Item::as_str)
        .map(str::to_owned);

    let mut held = CacheWindowsHeld {
        enabled,
        retention,
        pull,
        ..Default::default()
    };

    // NOTE: the spans are resolved by the same reader a search applies, so a
    // report cannot disagree with what the run would do.
    held.retention_days = span_days(held.retention.as_deref(), crate::config::DEFAULT_RETENTION_DAYS);
    held.pull_days = span_days(held.pull.as_deref(), crate::config::DEFAULT_PULL_DAYS);

    held
}

/// The days a written span resolves to: the default when none is written,
/// `None` for `forever`, and the default again for a span that is not one.
fn span_days(span: Option<&str>, default: u32) -> Option<u32> {
    match span.map(str::trim) {
        None | Some("") => Some(default),
        Some(span) if span.eq_ignore_ascii_case("forever") => None,
        Some(span) => Some(crate::config::parse_retention_span(span).unwrap_or(default)),
    }
}

/// Removes the provider assignment, leaving the cache window alone: a preset
/// only ever expanded to the surfaces, not to that.
fn clear_provider(doc: &mut DocumentMut, account: &str) -> Result<()> {
    ensure_known(&account_names(doc), account)?;
    let accounts = accounts_mut(doc)?;
    let account = account_mut(accounts, account)?;
    account.remove("provider");
    Ok(())
}

/// What a lifecycle command reports: the account, what the file holds, and
/// what a person still has to do by hand.
#[derive(Debug, Serialize)]
pub struct AccountLifecycleReport {
    /// The account the command acted on.
    pub account: String,
    /// One sentence saying what the file now holds.
    pub message: String,
    /// Whether the file changed, absent where nothing is written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written: Option<bool>,
    /// The file the change landed in.
    pub path: PathBuf,
    /// What the caller must do by hand, when anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manual: Option<String>,
}

impl fmt::Display for AccountLifecycleReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Account: {}", self.account)?;
        writeln!(f, "  {}", self.message)?;

        if let Some(manual) = &self.manual {
            writeln!(f)?;
            writeln!(f, "{manual}")?;
        }

        Ok(())
    }
}

/// What an address domain implies about reaching the mailbox.
///
/// A guess, not an authority: an explicit `--imap` and `--smtp` always win,
/// and `account check` is what tells a wrong guess from a right one.
struct Profile {
    /// Whether the provider reads its mail through Graph rather than IMAP.
    /// Only Microsoft does, having retired password authentication for both
    /// protocols.
    graph: bool,
    /// The servers the provider publishes, absent when it speaks no public
    /// IMAP at all.
    imap: Option<&'static str>,
    smtp: Option<&'static str>,
    /// The provider takes no password over IMAP either, so the IMAP path is
    /// authenticated with an OAuth token rather than one.
    oauth: bool,
    /// What the person still has to obtain, when it is not a login password.
    note: Option<&'static str>,
    /// Whether SMTP submission starts in the clear and upgrades with
    /// STARTTLS, which is what a `smtp://…:587` server expects.
    starttls: bool,
    /// Whether the IMAP session must announce itself with `ID` (RFC 2971)
    /// before a mailbox can be selected at all.
    id_auto: bool,
}

impl Profile {
    /// A provider reached over IMAP and SMTP with a password.
    fn imap_smtp(imap: &'static str, smtp: &'static str, note: Option<&'static str>) -> Self {
        Self {
            graph: false,
            imap: Some(imap),
            smtp: Some(smtp),
            oauth: false,
            note,
            starttls: false,
            id_auto: false,
        }
    }

    /// A provider whose protocols both demand OAuth, Graph being the default
    /// path and IMAP the one `--force-configure imap` reaches.
    fn oauth(imap: &'static str, smtp: &'static str, graph: bool) -> Self {
        Self {
            graph,
            imap: Some(imap),
            smtp: Some(smtp),
            oauth: true,
            note: None,
            starttls: false,
            id_auto: false,
        }
    }

    /// No guess: the caller names the servers.
    fn unknown() -> Self {
        Self {
            graph: false,
            imap: None,
            smtp: None,
            oauth: false,
            note: None,
            starttls: false,
            id_auto: false,
        }
    }

    /// SMTP submission upgrades with STARTTLS.
    fn starttls(mut self) -> Self {
        self.starttls = true;
        self
    }

    /// The IMAP session announces itself with `ID` before selecting.
    fn id_auto(mut self) -> Self {
        self.id_auto = true;
        self
    }
}

/// Which shape an account's configuration takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// IMAP and SMTP, authenticated with a password or, for a provider that
    /// retired them, an OAuth token.
    ImapSmtp,
    /// The Microsoft Graph API, authenticated with an OAuth token.
    Graph,
}

/// One backend block authenticating with an OAuth token, the way a provider
/// that retired passwords expects to be reached over IMAP and SMTP.
fn xoauth2_block(server: &str, username: &str, secret: &str, starttls: bool) -> Table {
    let mut xoauth2 = Table::new();
    xoauth2.set_dotted(true);
    xoauth2.insert("username", Item::Value(Value::from(username)));
    xoauth2.insert("token", Item::Table(password_block(secret, None)));

    let mut sasl = Table::new();
    sasl.set_dotted(true);
    sasl.insert("xoauth2", Item::Table(xoauth2));

    let mut backend = Table::new();
    backend.set_dotted(true);
    backend.insert("server", Item::Value(Value::from(server)));
    if starttls {
        backend.insert("starttls", Item::Value(Value::from(true)));
    }
    backend.insert("sasl", Item::Table(sasl));

    backend
}

/// An app password: the provider takes a generated one over IMAP, never the
/// login password the person uses on the web.
const APP_PASSWORD_NOTE: &str = "This provider no longer accepts your login password over IMAP: \
     generate an app password in its account settings (Gmail and AOL call it that, \
     iCloud an app-specific password) and set it with `himalaya-secret set <name>`.";

/// A client authorization code: the Chinese providers issue one from their
/// web settings, and the login password never works over IMAP.
const CLIENT_AUTH_CODE_NOTE: &str = "This provider wants a client authorization code, not your \
     login password: enable IMAP/SMTP in its web settings, generate one there, then set it with \
     `himalaya-secret set <name>`.";

/// A local bridge: the provider serves IMAP and SMTP on the machine itself.
const BRIDGE_NOTE: &str = "Proton serves IMAP and SMTP through Proton Bridge on this machine, not \
     at a public host: start the bridge, then `himalaya-secret set <name>` with the password it \
     shows. Both ports above assume its defaults.";

/// The Azure application a Microsoft account authorizes against when the
/// caller names none. It is the one Thunderbird registers, whose id is public
/// and whose scopes already cover IMAP and SMTP; using it is what every other
/// open-source mail client does, so a person holding only their password is
/// never asked to register an application.
const DEFAULT_MSGRAPH_CLIENT_ID: &str = "9e5f94bc-e8a4-4e73-b8be-63364c29d753";

/// Reads the reach a provider gives off the address domain.
fn infer_profile(email: &str) -> Profile {
    let domain = email
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();

    match domain.as_str() {
        "qq.com" | "foxmail.com" => Profile::imap_smtp(
            "imaps://imap.qq.com:993",
            "smtps://smtp.qq.com:465",
            Some(CLIENT_AUTH_CODE_NOTE),
        )
        .id_auto(),
        "163.com" | "yeah.net" => Profile::imap_smtp(
            "imaps://imap.163.com:993",
            "smtps://smtp.163.com:465",
            Some(CLIENT_AUTH_CODE_NOTE),
        )
        .id_auto(),
        "126.com" => Profile::imap_smtp(
            "imaps://imap.126.com:993",
            "smtps://smtp.126.com:465",
            Some(CLIENT_AUTH_CODE_NOTE),
        )
        .id_auto(),
        "gmail.com" | "googlemail.com" => Profile::imap_smtp(
            "imaps://imap.gmail.com:993",
            "smtps://smtp.gmail.com:465",
            Some(APP_PASSWORD_NOTE),
        ),
        "yahoo.com" | "yahoo.co.jp" | "ymail.com" => Profile::imap_smtp(
            "imaps://imap.mail.yahoo.com:993",
            "smtps://smtp.mail.yahoo.com:465",
            Some(APP_PASSWORD_NOTE),
        ),
        "icloud.com" | "me.com" | "mac.com" => Profile::imap_smtp(
            "imaps://imap.mail.me.com:993",
            "smtp://smtp.mail.me.com:587",
            Some(APP_PASSWORD_NOTE),
        )
        .starttls(),
        "aol.com" => Profile::imap_smtp(
            "imaps://imap.aol.com:993",
            "smtps://smtp.aol.com:465",
            Some(APP_PASSWORD_NOTE),
        ),
        "fastmail.com" | "fastmail.fm" => Profile::imap_smtp(
            "imaps://imap.fastmail.com:993",
            "smtps://smtp.fastmail.com:465",
            Some(APP_PASSWORD_NOTE),
        ),
        "zoho.com" => Profile::imap_smtp(
            "imaps://imap.zoho.com:993",
            "smtps://smtp.zoho.com:465",
            Some(APP_PASSWORD_NOTE),
        ),
        // NOTE: Proton publishes no public IMAP endpoint; its bridge answers
        // on the loopback, in cleartext, which is what the urls say.
        "proton.me" | "protonmail.com" | "pm.me" => Profile::imap_smtp(
            "imap://127.0.0.1:1143",
            "smtp://127.0.0.1:1025",
            Some(BRIDGE_NOTE),
        ),
        // NOTE: Microsoft retired password authentication for IMAP and SMTP,
        // so Graph is the default path; `--force-configure imap` reaches the
        // same mailbox over IMAP with an OAuth token, the way Thunderbird
        // does.
        "outlook.com" | "hotmail.com" | "live.com" | "office365.com" => Profile::oauth(
            "imaps://outlook.office365.com:993",
            "smtp://smtp.office365.com:587",
            true,
        )
        .starttls(),
        _ => Profile::unknown(),
    }
}

/// The Graph block: the mailbox owner and the token the API is called with.
fn graph_block(
    secret: &str,
    raw: Option<&str>,
    client_id: Option<&str>,
    tenant: Option<&str>,
) -> Table {
    let mut graph = Table::new();
    graph.set_dotted(true);
    graph.insert("user-id", Item::Value(Value::from("me")));

    let mut auth = Table::new();
    auth.set_dotted(true);

    // NOTE: the application is what `account password` authorizes against,
    // so it is written here rather than asked for later.
    if let Some(client_id) = client_id {
        auth.insert("client-id", Item::Value(Value::from(client_id)));
    }

    if let Some(tenant) = tenant {
        auth.insert("tenant", Item::Value(Value::from(tenant)));
    }

    auth.insert("token", Item::Table(password_block(secret, raw)));

    graph.insert("auth", Item::Table(auth));

    graph
}

/// The password block: the store reference by default, the literal on demand.
fn password_block(secret: &str, raw: Option<&str>) -> Table {
    let mut password = Table::new();
    password.set_dotted(true);

    match raw {
        Some(raw) => {
            password.insert("raw", Item::Value(Value::from(raw)));
        }
        None => {
            let mut command = toml_edit::Array::new();
            command.push("himalaya-secret");
            command.push("get");
            command.push(secret);
            password.insert("command", Item::Value(Value::Array(command)));
        }
    }

    password
}

/// One backend block carrying PLAIN authentication.
fn backend_block(
    server: &str,
    username: &str,
    secret: &str,
    raw: Option<&str>,
    starttls: bool,
) -> Table {
    let mut plain = Table::new();
    plain.set_dotted(true);
    plain.insert("username", Item::Value(Value::from(username)));
    plain.insert("password", Item::Table(password_block(secret, raw)));

    let mut sasl = Table::new();
    sasl.set_dotted(true);
    sasl.insert("plain", Item::Table(plain));

    let mut backend = Table::new();
    backend.set_dotted(true);
    backend.insert("server", Item::Value(Value::from(server)));
    if starttls {
        backend.insert("starttls", Item::Value(Value::from(true)));
    }
    backend.insert("sasl", Item::Table(sasl));

    backend
}

/// Whether the account is enabled, an absent key reading as enabled.
fn account_enabled(doc: &DocumentMut, name: &str) -> bool {
    account_ref(doc, name)
        .and_then(|account| account.get("enabled"))
        .and_then(Item::as_bool)
        .unwrap_or(true)
}

/// Refuses an account that is disabled, naming the way out.
fn ensure_enabled(doc: &DocumentMut, name: &str) -> Result<()> {
    ensure_known(&account_names(doc), name)?;

    if account_enabled(doc, name) {
        return Ok(());
    }

    bail!("account `{name}` is disabled: run `himalaya account enable {name}` first")
}

/// The `himalaya-secret` sitting next to this binary.
fn sibling_secret_binary() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let name = if cfg!(windows) {
        "himalaya-secret.exe"
    } else {
        "himalaya-secret"
    };

    let candidate = dir.join(name);
    candidate.exists().then_some(candidate)
}

/// The caches an account owns, by the name its cache files carry.
fn account_cache_files(doc: &DocumentMut, name: &str) -> Vec<PathBuf> {
    let Some(account) = account_ref(doc, name) else {
        return Vec::new();
    };
    let Some(imap) = account.get("imap").and_then(Item::as_table_like) else {
        return Vec::new();
    };

    let server = imap.get("server").and_then(Item::as_str);
    let username = imap
        .get("sasl")
        .and_then(Item::as_table_like)
        .and_then(|sasl| sasl.get("plain"))
        .and_then(Item::as_table_like)
        .and_then(|plain| plain.get("username"))
        .and_then(Item::as_str);

    let (Some(server), Some(username)) = (server, username) else {
        return Vec::new();
    };

    let dir = imap
        .get("cache")
        .and_then(Item::as_table_like)
        .and_then(|cache| cache.get("dir"))
        .and_then(Item::as_str)
        .map(PathBuf::from)
        .or_else(|| dirs::cache_dir().map(|dir| dir.join("himalaya").join("imap")));

    let Some(dir) = dir else {
        return Vec::new();
    };

    let prefix = crate::imap::cache::sanitize(&format!("{server}_{username}"));

    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };

    entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.starts_with(&prefix))
                .unwrap_or(false)
        })
        .collect()
}

/// Create an account from the command line.
#[derive(Debug, clap::Args)]
pub struct AccountAddCommand {
    /// The address it sends as, also its authentication name.
    #[arg(long)]
    pub email: String,
    /// The name the account takes, the address's local part by default.
    #[arg(long)]
    pub name: Option<String>,
    /// The name its `From` carries.
    #[arg(long)]
    pub display_name: Option<String>,
    /// The IMAP server; inferred from the address domain when omitted.
    #[arg(long)]
    pub imap: Option<String>,
    /// The SMTP server; inferred from the address domain when omitted.
    #[arg(long)]
    pub smtp: Option<String>,
    /// Force a configuration kind instead of reading it off the domain:
    /// `imap` for IMAP and SMTP, `msgraph` for the Graph API.
    ///
    /// The domain decides by default, which is what makes an Outlook address
    /// a Graph account. `imap` reaches the same mailbox the other way, the
    /// way Thunderbird does, when that is what the caller wants.
    #[arg(long, value_name = "KIND")]
    pub force_configure: Option<String>,
    /// The credential-store entry the password is read from, the account
    /// name by default.
    #[arg(long)]
    pub secret: Option<String>,
    /// Write the password in clear instead of naming the store.
    #[arg(long)]
    pub raw: Option<String>,
    /// The Azure application the account authorizes against, for a provider
    /// that needs OAuth rather than a password.
    #[arg(long)]
    pub client_id: Option<String>,
    /// The directory that application lives in, `consumers` by default.
    #[arg(long)]
    pub tenant: Option<String>,
    /// Mark it as the default account.
    #[arg(long)]
    pub default: bool,
}

impl AccountAddCommand {
    /// Creates the block, never the credential.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, mut doc) = load_base(config_paths)?;

        let email = self.email.clone();

        // NOTE: the name is the table key and the credential's entry, so it
        // defaults to what the address already calls itself rather than
        // being one more thing the caller has to invent.
        let name = self.name.clone().unwrap_or_else(|| {
            email
                .split('@')
                .next()
                .filter(|local| !local.is_empty())
                .unwrap_or("account")
                .to_owned()
        });

        if account_names(&doc).iter().any(|known| known == &name) {
            bail!(
                "the configuration already holds an account named `{name}`:                  `himalaya account config {name}` changes it, or pass --name"
            );
        }

        // NOTE: an explicit server pair means no guess is wanted, and no
        // refusal of the guess either: a mailbox reached through servers the
        // caller names is theirs to vouch for.
        let profile = if self.imap.is_some() && self.smtp.is_some() {
            Profile::unknown()
        } else {
            infer_profile(&email)
        };

        let kind = match self.force_configure.as_deref() {
            Some("imap") => Kind::ImapSmtp,
            Some("msgraph") => Kind::Graph,
            Some(other) => bail!(
                "unknown --force-configure `{other}`: expected `imap` or `msgraph`"
            ),
            None if profile.graph => Kind::Graph,
            None => Kind::ImapSmtp,
        };

        // A Graph account authorizes against an Azure application. The one
        // Thunderbird registers is public and carries the scopes this client
        // asks for, so the person is not sent to register their own.
        let graph_client_id = self
            .client_id
            .as_deref()
            .or(Some(DEFAULT_MSGRAPH_CLIENT_ID));

        let imap_server = self
            .imap
            .clone()
            .or_else(|| profile.imap.map(str::to_owned));
        let smtp_server = self
            .smtp
            .clone()
            .or_else(|| profile.smtp.map(str::to_owned));

        if matches!(kind, Kind::ImapSmtp) {
            imap_server
                .as_ref()
                .context("no IMAP server for this address: pass --imap")?;
            smtp_server
                .as_ref()
                .context("no SMTP server for this address: pass --smtp")?;
        }

        // NOTE: a provider that retired password authentication keeps it
        // retired on the IMAP path too, so that path carries a token.
        let oauth = profile.oauth && matches!(kind, Kind::ImapSmtp);

        // NOTE: an explicit server pair means the caller vouched for its own
        // provider, so the quirk of the domain's provider no longer applies.
        let _provider_note = if self.imap.is_none() || self.smtp.is_none() {
            profile.note
        } else {
            None
        };

        let secret = self.secret.clone().unwrap_or_else(|| name.clone());
        let raw = self.raw.as_deref();

        let before = doc.to_string();
        let accounts = accounts_mut(&mut doc)?;

        let mut account = Table::new();

        if self.default {
            account.insert("default", Item::Value(Value::from(true)));
        }

        account.insert("email", Item::Value(Value::from(email.as_str())));

        if let Some(display_name) = self.display_name.as_deref() {
            account.insert("display-name", Item::Value(Value::from(display_name)));
        }

        match kind {
            Kind::Graph => {
                account.insert(
                    "msgraph",
                    Item::Table(graph_block(
                        &secret,
                        raw,
                        graph_client_id,
                        self.tenant.as_deref(),
                    )),
                );
            }
            Kind::ImapSmtp => {
                let imap = imap_server.as_deref().unwrap_or_default();
                let smtp = smtp_server.as_deref().unwrap_or_default();

                let (mut imap_block, smtp_block) = if oauth {
                    (
                        xoauth2_block(imap, &email, &secret, false),
                        xoauth2_block(smtp, &email, &secret, profile.starttls),
                    )
                } else {
                    (
                        backend_block(imap, &email, &secret, raw, false),
                        backend_block(smtp, &email, &secret, raw, profile.starttls),
                    )
                };

                // NOTE: 163, QQ and their peers refuse a mailbox selection
                // from a client that never announced itself with `ID`.
                if profile.id_auto {
                    let mut id = Table::new();
                    id.set_dotted(true);
                    id.insert("auto", Item::Value(Value::from(true)));
                    imap_block.insert("id", Item::Table(id));
                }

                account.insert("imap", Item::Table(imap_block));
                account.insert("smtp", Item::Table(smtp_block));
            }
        }

        accounts.insert(&name, Item::Table(account));

        let written = write_if_changed(&path, &before, &doc)?;

        printer.out(AccountLifecycleReport {
            account: name.clone(),
            message: format!(
                "added, {}, enabled",
                match &kind {
                    Kind::Graph => "microsoft graph (OAuth 2.0)",
                    Kind::ImapSmtp => "imap and smtp",
                }
            ),
            written: Some(written),
            path,
            manual: Some(format!(
                "The password is not in the configuration: run `himalaya-secret set {secret}` yourself in a terminal, then `himalaya account check {name}`."
            )),
        })
    }
}

/// Rewrites the settings an account carries, leaving the rest alone.
///
/// Only the keys named change: comments, key order and every other setting
/// survive, and the credential is never written here.
#[derive(Debug, Parser)]
pub struct AccountConfigCommand {
    /// The account to rewrite.
    pub name: String,
    /// The address it sends as.
    #[arg(long)]
    pub email: Option<String>,
    /// The name its `From` carries.
    #[arg(long)]
    pub display_name: Option<String>,
    /// The IMAP server.
    #[arg(long)]
    pub imap: Option<String>,
    /// The SMTP server.
    #[arg(long)]
    pub smtp: Option<String>,
    /// Folders a watcher sits on, replacing the ones the account already names.
    #[arg(long = "watch", value_name = "NAME")]
    pub watch: Vec<String>,
    /// How often a folder no watcher sits on is swept, as a span (`5m`, `1h`).
    #[arg(long, value_name = "SPAN")]
    pub interval: Option<String>,
    /// Connections the account may hold while a login runs, watchers included.
    #[arg(long, value_name = "N")]
    pub pool: Option<u32>,
    /// Folders that keep connections of their own, as `FOLDER` or `FOLDER=N`.
    ///
    /// Replaced whole on every run: what is reserved is what this flag names,
    /// and an empty value (`--link ""`) reserves nothing.
    #[arg(long = "link", value_name = "FOLDER[=N]")]
    pub link: Vec<String>,
    /// The most one suffix-automaton block may take, as `100MB`.
    #[arg(long = "sam-block-bytes", value_name = "SIZE")]
    pub sam_block_bytes: Option<String>,
    /// How many suffix-automaton blocks are kept.
    #[arg(long = "sam-blocks", value_name = "N")]
    pub sam_blocks: Option<u32>,
}

impl AccountConfigCommand {
    /// Writes the named settings back, leaving the rest alone.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, mut doc) = load_base(config_paths)?;
        ensure_enabled(&doc, &self.name)?;

        if self.email.is_none()
            && self.display_name.is_none()
            && self.imap.is_none()
            && self.smtp.is_none()
            && self.watch.is_empty()
            && self.interval.is_none()
            && self.pool.is_none()
            && self.link.is_empty()
            && self.sam_block_bytes.is_none()
            && self.sam_blocks.is_none()
        {
            bail!(
                "nothing to write: name --email, --display-name, --imap, --smtp, --watch, --interval, --pool, --link, --sam-block-bytes or --sam-blocks"
            );
        }

        let before = doc.to_string();
        let accounts = accounts_mut(&mut doc)?;
        let account = account_mut(accounts, &self.name)?;

        if let Some(email) = self.email.as_deref() {
            write_value(account, "email", email);
        }
        if let Some(display_name) = self.display_name.as_deref() {
            write_value(account, "display-name", display_name);
        }
        if let Some(server) = self.imap.as_deref() {
            write_backend_server(account, "imap", server)?;
        }
        if let Some(server) = self.smtp.as_deref() {
            write_backend_server(account, "smtp", server)?;
        }
        if !self.watch.is_empty() {
            write_imap_array(account, "watch", &self.watch)?;
        }
        if let Some(interval) = self.interval.as_deref() {
            write_imap_value(account, "interval", interval)?;
        }
        if let Some(pool) = self.pool {
            write_imap_value(account, "pool", pool as i64)?;
        }
        if self.link.iter().any(|pair| pair.trim().is_empty()) {
            clear_imap_link(account)?;
        } else if !self.link.is_empty() {
            write_imap_link(account, &self.link)?;
        }
        if let Some(size) = self.sam_block_bytes.as_deref() {
            write_sam_value(account, "block-bytes", size)?;
        }
        if let Some(blocks) = self.sam_blocks {
            write_sam_value(account, "blocks", blocks as i64)?;
        }

        let written = write_if_changed(&path, &before, &doc)?;

        // NOTE: the file is read back before the run is called a success. What
        // this writes is a typed option, and a file that parses as nothing would
        // otherwise reach the next command as a failure that looks like its own.
        let reloaded = Config::from_paths_or_default(std::slice::from_ref(&path))?
            .ok_or_else(|| anyhow!("the file just written cannot be read back: {}", path.display()))?;

        let expected: std::collections::BTreeMap<String, u32> =
            if self.link.iter().any(|pair| pair.trim().is_empty()) {
                std::collections::BTreeMap::new()
            } else {
                self.link
                    .iter()
                    .map(|pair| match pair.split_once('=') {
                        Some((folder, count)) => (
                            crate::imap::cache::normalize_mailbox(folder.trim()).to_owned(),
                            count.trim().parse::<u32>().unwrap_or(1).max(1),
                        ),
                        None => (
                            crate::imap::cache::normalize_mailbox(pair.trim()).to_owned(),
                            1,
                        ),
                    })
                    .collect()
            };

        if !self.link.is_empty() {
            let actual = reloaded
                .accounts
                .get(&self.name)
                .and_then(|account| account.imap.as_ref())
                .map(|imap| imap.link.clone())
                .unwrap_or_default();

            if actual != expected {
                bail!(
                    "the file was written but does not read back: `imap.link` is {actual:?}, the run asked for {expected:?}"
                );
            }
        }

        // NOTE: what the resident client will hold is the consequence the person
        // writing these keys cannot see: `pool` is a budget of connections, and a
        // watcher spends one of them for the length of the login. Read back from
        // the file, because a run that writes only `--pool` keeps the `watch` an
        // earlier run wrote.
        let mut message = "settings rewritten, the password untouched".to_owned();

        if !self.watch.is_empty() || self.pool.is_some() || !self.link.is_empty() {
            let imap = reloaded
                .accounts
                .get(&self.name)
                .and_then(|account| account.imap.as_ref());

            let pool = self
                .pool
                .or_else(|| imap.and_then(|imap| imap.pool))
                .unwrap_or(crate::config::DEFAULT_POOL);

            let watching = if self.watch.is_empty() {
                imap.map(|imap| imap.watch.len() as u32).unwrap_or(0)
            } else {
                self.watch.len() as u32
            };

            let reserved: u32 = imap.map(|imap| imap.reserved()).unwrap_or(0);

            message.push_str(&format!(
                "; a login will hold at most {} connection(s) for this account: {pool} to borrow, {reserved} reserved for folders, {watching} watching, 1 sweeping",
                pool + reserved + watching + 1,
            ));
        }

        printer.out(AccountLifecycleReport {
            account: self.name,
            message,
            written: Some(written),
            path,
            manual: None,
        })
    }
}

/// The account's `imap` block, refusing one it does not declare.
///
/// The resident client's keys live inside it: a login that writes them where
/// nothing reads them is worse than one that refuses.
fn imap_block_mut(account: &mut dyn TableLike) -> Result<&mut dyn TableLike> {
    let Some(item) = account.get_mut("imap") else {
        bail!("the account declares no `imap` block to write into");
    };

    item.as_table_like_mut()
        .ok_or_else(|| anyhow!("the account's `imap` block is not a table"))
}

/// The account's `sam` block, which must already exist.
fn sam_block_mut(account: &mut dyn TableLike) -> Result<&mut dyn TableLike> {
    let Some(item) = account.get_mut("sam") else {
        bail!(
            "the account declares no `sam` block to write into: add an empty `[accounts.<name>.sam]` first"
        );
    };

    item.as_table_like_mut()
        .ok_or_else(|| anyhow!("the account's `sam` block is not a table"))
}

/// Writes one `sam.*` key, leaving its comments and order alone.
fn write_sam_value(account: &mut dyn TableLike, key: &str, value: impl Into<Value>) -> Result<()> {
    write_value(sam_block_mut(account)?, key, value);

    Ok(())
}

/// Writes one `imap.*` key, leaving its comments and order alone.
fn write_imap_value(account: &mut dyn TableLike, key: &str, value: impl Into<Value>) -> Result<()> {
    write_value(imap_block_mut(account)?, key, value);

    Ok(())
}

/// Writes one `imap.*` key whose value is a list, replacing what it held.
fn write_imap_array(account: &mut dyn TableLike, key: &str, values: &[String]) -> Result<()> {
    let array: toml_edit::Array = values.iter().map(|value| Value::from(value.as_str())).collect();

    write_imap_value(account, key, Value::Array(array))
}

/// Drops every reserved folder.
///
/// The key goes rather than being set empty: an account that reserves nothing
/// is an account that never wrote the key, and a file saying `link = {}`
/// invites the reader to wonder what it was for.
fn clear_imap_link(account: &mut dyn TableLike) -> Result<()> {
    imap_block_mut(account)?.remove("link");

    Ok(())
}

/// Writes the folders that keep connections of their own, replacing the table.
///
/// One entry per folder: `ITSM` reserves one connection and `ITSM=2` two. A value
/// that is not a number reserves one rather than failing the run — the folder is
/// the thing being named, and a typo in the count is not a reason to refuse it.
fn write_imap_link(account: &mut dyn TableLike, pairs: &[String]) -> Result<()> {
    let mut table = Table::new();

    for pair in pairs {
        let (folder, count) = match pair.split_once('=') {
            Some((folder, count)) => (folder.trim().to_owned(), count.trim().parse::<i64>().ok()),
            None => (pair.trim().to_owned(), None),
        };

        if folder.is_empty() {
            bail!("--link names no folder in `{pair}`");
        }

        table.insert(&folder, Item::Value(Value::from(count.unwrap_or(1).max(1))));
    }

    imap_block_mut(account)?.insert("link", Item::Table(table));

    Ok(())
}

/// Write one backend's `server`, refusing an account that has no such block.
fn write_backend_server(account: &mut dyn TableLike, backend: &str, server: &str) -> Result<()> {
    let Some(item) = account.get_mut(backend) else {
        bail!("the account declares no `{backend}` block to write a server into");
    };
    let Some(table) = item.as_table_like_mut() else {
        bail!("the account's `{backend}` block is not a table");
    };

    table.insert("server", Item::Value(Value::from(server)));

    Ok(())
}

/// Set an account's password, through the store that owns it.
#[derive(Debug, clap::Args)]
pub struct AccountPasswordCommand {
    /// The account whose password to set.
    pub name: String,
}

impl AccountPasswordCommand {
    /// Hands over to `himalaya-secret set`, the one implementation that
    /// writes a credential.
    ///
    /// An account whose provider needs OAuth is authorized instead of asked
    /// for a literal, the choice read off the configuration rather than
    /// asked of the caller: one command sets a password or mints a grant,
    /// and the person sees the same verb either way.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, doc) = load_base(config_paths)?;
        ensure_enabled(&doc, &self.name)?;

        let exe = sibling_secret_binary().context(
            "cannot find `himalaya-secret` next to this binary: \
             run `himalaya-secret set` yourself",
        )?;

        let authorization = graph_authorization(&doc, &self.name);

        let mut command = std::process::Command::new(&exe);
        command.arg("set").arg(&self.name);

        if let Some((client_id, tenant)) = &authorization {
            command.arg("--oauth").arg("--client-id").arg(client_id);

            if let Some(tenant) = tenant {
                command.arg("--tenant").arg(tenant);
            }
        }

        let status = command
            .status()
            .with_context(|| format!("run {}", exe.display()))?;

        if !status.success() {
            bail!("`himalaya-secret set {}` failed: {status}", self.name);
        }

        let message = match authorization {
            Some(_) => "authorized, the grant refreshes itself from now on",
            None => "password written to the credential store",
        };

        printer.out(AccountLifecycleReport {
            account: self.name,
            message: message.to_owned(),
            written: None,
            path,
            manual: None,
        })
    }
}

/// The Graph application an account authorizes against, when it names one.
///
/// Its presence is what tells `account password` to run an authorization
/// instead of asking for a literal password.
fn graph_authorization(doc: &DocumentMut, name: &str) -> Option<(String, Option<String>)> {
    let auth = account_ref(doc, name)?
        .get("msgraph")
        .and_then(Item::as_table_like)?
        .get("auth")
        .and_then(Item::as_table_like)?;

    let client_id = auth.get("client-id").and_then(Item::as_str)?.to_owned();
    let tenant = auth.get("tenant").and_then(Item::as_str).map(str::to_owned);

    Some((client_id, tenant))
}

/// Stop an account from taking part in a run.
#[derive(Debug, clap::Args)]
pub struct AccountDisableCommand {
    /// The account to disable.
    pub name: String,
}

impl AccountDisableCommand {
    /// Sets `enabled = false`, refusing the default account.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, mut doc) = load_base(config_paths)?;
        ensure_known(&account_names(&doc), &self.name)?;

        let is_default = account_ref(&doc, &self.name)
            .and_then(|account| account.get("default"))
            .and_then(Item::as_bool)
            .unwrap_or(false);

        if is_default {
            bail!(
                "account `{}` is the default one: `himalaya account default <name>` \
                 marks another first",
                self.name
            );
        }

        let before = doc.to_string();
        let accounts = accounts_mut(&mut doc)?;
        let account = account_mut(accounts, &self.name)?;
        account.insert("enabled", Item::Value(Value::from(false)));

        let written = write_if_changed(&path, &before, &doc)?;

        printer.out(AccountLifecycleReport {
            account: self.name,
            message: "disabled, so its commands fail and nothing of it reaches a server"
                .to_owned(),
            written: Some(written),
            path,
            manual: None,
        })
    }
}

/// Let a disabled account take part again.
#[derive(Debug, clap::Args)]
pub struct AccountEnableCommand {
    /// The account to enable.
    pub name: String,
}

impl AccountEnableCommand {
    /// Drops `enabled = false`, the absent key reading as enabled.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, mut doc) = load_base(config_paths)?;
        ensure_known(&account_names(&doc), &self.name)?;

        let before = doc.to_string();
        let accounts = accounts_mut(&mut doc)?;
        let account = account_mut(accounts, &self.name)?;
        account.remove("enabled");

        let written = write_if_changed(&path, &before, &doc)?;

        printer.out(AccountLifecycleReport {
            account: self.name,
            message: "enabled".to_owned(),
            written: Some(written),
            path,
            manual: None,
        })
    }
}

/// Remove an account, its caches and its credential.
#[derive(Debug, clap::Args)]
pub struct AccountDeleteCommand {
    /// The account to remove, which must be disabled.
    pub name: String,
}

impl AccountDeleteCommand {
    /// Removes the block, the cache files and the credential entry.
    pub fn execute(self, printer: &mut impl Printer, config_paths: &[PathBuf]) -> Result<()> {
        let (path, mut doc) = load_base(config_paths)?;
        ensure_known(&account_names(&doc), &self.name)?;

        if account_enabled(&doc, &self.name) {
            bail!(
                "account `{}` is enabled: `himalaya account disable {}` first",
                self.name,
                self.name
            );
        }

        let caches = account_cache_files(&doc, &self.name);

        let before = doc.to_string();
        accounts_mut(&mut doc)?.remove(&self.name);
        let written = write_if_changed(&path, &before, &doc)?;

        let removed = caches
            .iter()
            .filter(|file| std::fs::remove_file(file).is_ok())
            .count();

        let manual = match sibling_secret_binary() {
            Some(exe) => match std::process::Command::new(&exe)
                .args(["delete", &self.name])
                .output()
            {
                Ok(out) if out.status.success() => None,
                // NOTE: an absent entry is the state the caller asked for.
                Ok(out) if String::from_utf8_lossy(&out.stderr).contains("no entry named") => None,
                Ok(out) => Some(format!(
                    "The credential entry `{}` was left alone: {}. \
                     Run `himalaya-secret delete {}` yourself.",
                    self.name,
                    String::from_utf8_lossy(&out.stderr).trim(),
                    self.name
                )),
                Err(err) => Some(format!(
                    "The credential entry `{}` was left alone ({err}): \
                     run `himalaya-secret delete {}` yourself.",
                    self.name, self.name
                )),
            },
            None => Some(format!(
                "The credential entry `{}` is left alone: \
                 run `himalaya-secret delete {}` yourself.",
                self.name, self.name
            )),
        };

        printer.out(AccountLifecycleReport {
            account: self.name,
            message: format!("deleted, {removed} cache file(s) removed"),
            written: Some(written),
            path,
            manual,
        })
    }
}
