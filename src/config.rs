//! # Configuration
//!
//! The TOML schema: a global block plus named account blocks, each
//! carrying the optional per-backend sub-blocks its protocols need.
//!
//! Backend defaults are duplicated here rather than read from the io-*
//! crates, so the schema compiles under any feature subset, none included.

use std::{collections::HashMap, path::PathBuf};

use anyhow::{Error, Result, anyhow, bail};
use crossterm::style::Color;
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds,
    rfc7628::oauthbearer::SaslOauthbearerCreds, xoauth2::SaslXoauth2Creds,
};
use pimalaya_cli::table::ContentArrangement;
use pimalaya_config::{
    secret::{Secret, SecretResolver},
    toml::{TomlConfig, opt_shell_expanded_path, shell_expanded_path, shell_expanded_string},
};
use pimalaya_stream::{
    proxy::{Proxy, ProxyAuth},
    tls::{Rustls, RustlsCrypto, Tls, TlsProvider},
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use url::Url;

use crate::backend::Backend;

/// The documented sample configuration, pointed at when no configuration
/// is found.
pub const CONFIG_SAMPLE_URL: &str =
    "https://github.com/pimalaya/himalaya/blob/master/config.sample.toml";

/// How to get a configuration, for the errors meeting none.
pub const NO_CONFIG_HINT: &str = "add one with `himalaya account add <name> --email <address>`, \
     or write one by hand: https://github.com/pimalaya/himalaya/blob/master/config.sample.toml";

/// Skips a field equal to its type's default, so a wizard-generated
/// configuration omits defaulted scalars.
fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// The default of a switch that is on unless the file says otherwise.
fn enabled_by_default() -> bool {
    true
}

/// Skips `enabled = true`, a disabled account alone spelling the key.
fn is_enabled(value: &bool) -> bool {
    *value
}

fn is_default_imap_alpn(alpn: &[String]) -> bool {
    alpn == default_imap_alpn().as_slice()
}

fn is_default_smtp_alpn(alpn: &[String]) -> bool {
    alpn == default_smtp_alpn().as_slice()
}

fn is_default_sieve_alpn(alpn: &[String]) -> bool {
    alpn.is_empty()
}

fn is_default_jmap_alpn(alpn: &[String]) -> bool {
    alpn == default_jmap_alpn().as_slice()
}

// NOTE: these mirror the io-* crates' own `default_alpn()`, kept local so
// the schema depends on no backend crate.
pub(crate) fn default_imap_alpn() -> Vec<String> {
    vec![String::from("imap")]
}

pub(crate) fn default_smtp_alpn() -> Vec<String> {
    vec![String::from("smtp")]
}

pub(crate) fn default_sieve_alpn() -> Vec<String> {
    Vec::new()
}

pub(crate) fn default_jmap_alpn() -> Vec<String> {
    vec![String::from("http/1.1")]
}

fn is_default_gmail_alpn(alpn: &[String]) -> bool {
    alpn == default_gmail_alpn().as_slice()
}

fn is_default_msgraph_alpn(alpn: &[String]) -> bool {
    alpn == default_msgraph_alpn().as_slice()
}

/// The whole TOML configuration file.
///
/// `deny_unknown_fields` is omitted so one file can be shared with
/// himalaya-tui, whose own top-level fields are ignored here.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    /// Fallback for [`AccountConfig::display_name`].
    #[serde(alias = "from-name")]
    pub display_name: Option<String>,
    /// Directory attachments are downloaded to.
    #[serde(default, deserialize_with = "opt_shell_expanded_path")]
    pub downloads_dir: Option<PathBuf>,
    /// Table rendering quirks shared by every listing.
    #[serde(default)]
    pub table: TableConfig,
    /// `envelope list` rendering options.
    #[serde(default)]
    pub envelope: EnvelopeConfig,
    /// Mailbox aliases and `mailbox list` rendering options.
    #[serde(default)]
    pub mailbox: MailboxConfig,
    /// `attachment list` rendering options.
    #[serde(default)]
    pub attachment: AttachmentConfig,
    /// Fallback for [`AccountConfig::message`].
    #[serde(default)]
    pub message: MessageConfig,
    /// `account list` rendering options, global only: the listing of
    /// accounts belongs to no account, so nothing overrides it.
    #[serde(default)]
    pub account: AccountListingConfig,
    /// Where events go, once the resident client has recorded them.
    ///
    /// Global rather than per-account: a sink is a piece of software listening,
    /// and which account the mail came from is a field of the event rather than
    /// a reason to configure the same consumer twice.
    #[serde(default)]
    pub notify: NotifyConfig,
    /// The named `[accounts.<name>]` blocks.
    pub accounts: HashMap<String, AccountConfig>,
}

/// Where the events a login records are delivered.
///
/// No sink declared is the default and not an outage: events are still written
/// to the log, and a consumer may read them later by id.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct NotifyConfig {
    /// The consumers to deliver to, each receiving every event.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sink: Vec<SinkConfig>,
}

/// One consumer of the event log.
///
/// The set is open by design: a sink is "something that reads an ordered log and
/// knows where it is", so a new kind is a new consumer rather than a new concept.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum SinkConfig {
    /// Run a command once per event, the event on its standard input.
    ///
    /// The way to reach software that cannot listen: a shell script, a notifier,
    /// a queue producer. A command that fails is reported and does not end the
    /// login.
    Command {
        /// The program and its arguments, the event on standard input.
        ///
        /// A list rather than a shell string: an argument with a space in it
        /// stays one argument, and nothing here has to guess where a quote ends.
        exec: Vec<String>,
    },
    /// Append the event to a file, one JSON object per line.
    ///
    /// What a program that cannot listen but can tail reads.
    File {
        /// The file to append to, created when absent.
        path: String,
    },
}


impl TomlConfig for Config {
    type Account = AccountConfig;

    fn project_name() -> &'static str {
        env!("CARGO_PKG_NAME")
    }

    fn take_named_account(&mut self, name: &str) -> Option<(String, Self::Account)> {
        let (name, mut account) = self.accounts.remove_entry(name)?;
        account.inherit_proxy();
        Some((name, account))
    }

    fn take_default_account(&mut self) -> Option<(String, Self::Account)> {
        let name = self
            .accounts
            .iter()
            .find_map(|(name, account)| account.default.then(|| name.clone()))?;

        self.take_named_account(&name)
    }
}

/// The order a rendered account groups its keys in, most defining first.
///
/// A key outside this list still renders, after the listed ones, so a
/// field added to [`AccountConfig`] can never go missing from a generated
/// document just because nobody updated this table.
#[cfg(feature = "wizard")]
const RENDER_ORDER: [&str; 23] = [
    "default",
    "email",
    "display-name",
    "signature",
    "signature-delim",
    "proxy",
    "imap",
    "jmap",
    "gmail",
    "msgraph",
    "feishu",
    "routing",
    "maildir",
    "m2dir",
    "mbox",
    "pimdir",
    "smtp",
    "sieve",
    "mailbox",
    "envelope",
    "attachment",
    "message",
    "table",
];

impl AccountConfig {
    /// Hands the account proxy to every network backend naming none of
    /// its own.
    fn inherit_proxy(&mut self) {
        let Some(proxy) = &self.proxy else {
            return;
        };

        let slots = [
            self.imap.as_mut().map(|c| &mut c.proxy),
            self.jmap.as_mut().map(|c| &mut c.proxy),
            self.gmail.as_mut().map(|c| &mut c.proxy),
            self.msgraph.as_mut().map(|c| &mut c.proxy),
            self.smtp.as_mut().map(|c| &mut c.proxy),
            self.sieve.as_mut().map(|c| &mut c.proxy),
        ];

        for slot in slots.into_iter().flatten() {
            slot.get_or_insert_with(|| proxy.clone());
        }
    }

    /// The error of account `name` where nothing matches `backend`, the
    /// caller being able to use `supported` alone.
    ///
    /// Names the v1 `backend` table when present, it being the likely
    /// cause.
    pub fn no_backend_error(&self, name: &str, backend: Backend, supported: &[Backend]) -> Error {
        let reason = match backend {
            Backend::Auto => {
                let supported: Vec<String> = supported.iter().map(|b| format!("`{b}`")).collect();
                let supported = supported.join(", ");
                format!("Account `{name}` configures no supported backend ({supported})")
            }
            backend if !supported.contains(&backend) => {
                format!("Backend `{backend}` is not supported by this command or build")
            }
            backend => format!("Account `{name}` has no `{backend}` block"),
        };

        if self.backend.is_some() {
            anyhow!("{reason}: its v1 `backend` table is ignored since v2, see MIGRATION.md")
        } else {
            anyhow!(reason)
        }
    }

    /// Renders this account as an `[accounts.<name>]` block.
    ///
    /// What this adds over the serializer is reading order: dotted keys
    /// come out alphabetically, burying `imap.server` under the
    /// credentials authenticating against it. Groups are reordered and
    /// each endpoint lifted to the top of its own.
    #[cfg(feature = "wizard")]
    pub fn render(&self, name: &str) -> Result<String> {
        // NOTE: borrowed rather than built into a `Config`, which would
        // mean cloning the account, and so deriving `Clone` down every
        // backend config, to render it.
        #[derive(Serialize)]
        struct AccountDocument<'a> {
            accounts: HashMap<&'a str, &'a AccountConfig>,
        }

        let document = AccountDocument {
            accounts: HashMap::from([(name, self)]),
        };
        let rendered = pimalaya_config::toml::to_string(&document)?;

        let (header, body) = match rendered.split_once('\n') {
            Some((header, body)) => (header, body),
            None => return Ok(rendered),
        };

        let mut groups: Vec<(String, Vec<&str>)> = Vec::new();

        for line in body.lines().filter(|line| !line.trim().is_empty()) {
            let key = line.split(['.', ' ']).next().unwrap_or(line).to_string();

            match groups.iter_mut().find(|(name, _)| *name == key) {
                Some((_, lines)) => lines.push(line),
                None => groups.push((key, vec![line])),
            }
        }

        groups.sort_by_key(|(key, _)| {
            RENDER_ORDER
                .iter()
                .position(|known| known == key)
                .unwrap_or(RENDER_ORDER.len())
        });

        let mut document = format!("{header}\n");

        for (index, (key, mut lines)) in groups.into_iter().enumerate() {
            if index > 0 {
                document.push('\n');
            }

            // NOTE: the endpoint is what the group is about, so it reads
            // first, the credentials and the quirks qualifying it.
            let server = format!("{key}.server ");
            lines.sort_by_key(|line| !line.starts_with(&server));

            for line in lines {
                document.push_str(line);
                document.push('\n');
            }
        }

        Ok(document)
    }
}

/// One surface an account may be searched through: one server-side API that
/// can answer a query, with the ability it declares to have.
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SearchSurfaceConfig {
    /// The name the surface answers and reports by.
    pub name: String,
    /// The protocol or API shape of the surface.
    pub kind: SearchSurfaceKind,
    /// The endpoint the surface is reached at.
    pub endpoint: String,
    /// How the surface is authenticated with: `password`, `oauth2-user` or
    /// `oauth2-app`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// Whether the surface can be offered a keyword clause. `false` means its
    /// answer to one cannot be trusted — Feishu's IMAP, which answers a text
    /// clause with an empty set, is the case the declaration exists for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_text: Option<bool>,
    /// The fields the surface can filter on.
    #[serde(default)]
    pub fields: Vec<String>,
    /// Whether a date range is expressible on this surface.
    #[serde(default)]
    pub date: bool,
    /// How long the surface may take before it is left for the next one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// The protocol or API shape of a surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum SearchSurfaceKind {
    Imap,
    Jmap,
    Graph,
    Gmail,
    Rest,
}

/// The surfaces a search is answered over, expanded from the account's
/// provider preset when it names one.
#[derive(Clone, Debug)]
pub struct SearchContext {
    /// The surfaces a query may be answered by, in the order they are tried.
    pub surfaces: Vec<SearchSurfaceConfig>,
    /// The provider preset the surfaces were expanded from, when the account
    /// names one.
    pub provider: Option<String>,
}

/// The surfaces an account's search is answered over, expanded from its
/// provider preset when it names one.
pub fn search_context_of(account: &AccountConfig) -> SearchContext {
    let surfaces = if !account.search.is_empty() {
        account.search.clone()
    } else if let Some(name) = account.provider.as_deref() {
        crate::provider::preset(name)
            .map(|preset| crate::provider::surfaces_of(&preset))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    SearchContext {
        surfaces,
        provider: account.provider.clone(),
    }
}

/// One `[accounts.<name>]` block.
///
/// `deny_unknown_fields` is omitted so a block written for one binary
/// loads in the other: the CLI-only sub-blocks have to be tolerated by
/// himalaya-tui, which models the rest.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AccountConfig {
    /// Whether a command with no `-a/--account` runs against this one.
    #[serde(default, skip_serializing_if = "is_default")]
    pub default: bool,
    /// Whether the account takes part in a run at all.
    ///
    /// A disabled account keeps its configuration, its cached mail and its
    /// credential, and is left alone: a foreground command naming it fails
    /// and points at `account enable`, and nothing of it reaches a server.
    /// Only a disabled account may be deleted, which is what keeps a
    /// moment's inattention from removing one in use.
    #[serde(default = "enabled_by_default", skip_serializing_if = "is_enabled")]
    pub enabled: bool,
    /// The search surfaces a query may be answered by, in the order they are
    /// tried.
    #[serde(default)]
    pub search: Vec<SearchSurfaceConfig>,
    /// The provider preset the surfaces expand from, when the account names
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Address this account sends as, absent `--from`.
    ///
    /// Neither validated nor required, an account that never composes
    /// having no use for it. Aliased to `from`, the spelling himalaya-tui
    /// writes, the two binaries sharing one file.
    #[serde(alias = "from")]
    pub email: Option<String>,
    /// Name the `From` address carries, falling back to the global one.
    ///
    /// Quoting and encoding are the MIME builder's business, so write the
    /// name as it should read. Aliased to `from-name`, the spelling
    /// himalaya-tui writes.
    #[serde(alias = "from-name")]
    pub display_name: Option<String>,
    /// Signature appended to a composed message.
    ///
    /// A signature belongs to the account it is sent from, so it is
    /// declared here and nowhere else: the top level carries no fallback
    /// for it, a key left there being ignored.
    ///
    /// The value is the signature alone, the separator before it being
    /// `signature-delim`'s business, so one written for either binary
    /// reads the same in the other.
    pub signature: Option<String>,
    /// File the plain-text signature is read from, taking precedence over
    /// `signature` when set.
    ///
    /// A signature Thunderbird already owns is a file, so pointing at it
    /// keeps the two in step rather than copying its bytes here.
    #[serde(default, deserialize_with = "opt_shell_expanded_path")]
    pub signature_file: Option<PathBuf>,
    /// Inline HTML signature, turning a composed message into a
    /// `multipart/alternative` carrying an HTML part beside the text one.
    ///
    /// Written as found, its local images attached as `cid:` parts.
    pub signature_html: Option<String>,
    /// File the HTML signature is read from, taking precedence over
    /// `signature_html` when set.
    ///
    /// Unreadable, it leaves the message without an HTML part rather than
    /// failing the send.
    #[serde(default, deserialize_with = "opt_shell_expanded_path")]
    pub signature_html_file: Option<PathBuf>,
    /// Separator written before the signature, defaulting to the RFC 3676
    /// section 4.3 `"-- \n"`.
    ///
    /// Written verbatim, so a value meant to stand on its own line carries
    /// its own trailing newline.
    pub signature_delim: Option<String>,
    /// Directory attachments are downloaded to.
    #[serde(default, deserialize_with = "opt_shell_expanded_path")]
    pub downloads_dir: Option<PathBuf>,
    /// Table rendering quirks shared by every listing.
    #[serde(default)]
    pub table: TableConfig,
    /// `envelope list` rendering options.
    #[serde(default)]
    pub envelope: EnvelopeConfig,
    /// Mailbox aliases and `mailbox list` rendering options.
    #[serde(default)]
    pub mailbox: MailboxConfig,
    /// `attachment list` rendering options.
    #[serde(default)]
    pub attachment: AttachmentConfig,
    /// Message sending options.
    #[serde(default)]
    pub message: MessageConfig,
    /// The suffix-automaton blocks kept for fast substring search over the
    /// newest bodies, sized as a fixed budget rather than per folder.
    #[serde(default)]
    pub sam: crate::imap::sam::SamConfig,
    /// Proxy every network backend of this account goes through, unless
    /// its own block names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// The IMAP backend of this account.
    #[allow(unused)]
    pub imap: Option<ImapConfig>,
    /// The JMAP backend of this account.
    #[allow(unused)]
    pub jmap: Option<JmapConfig>,
    /// The Gmail backend of this account.
    #[allow(unused)]
    pub gmail: Option<GmailConfig>,
    /// The Microsoft Graph backend of this account.
    #[allow(unused)]
    pub msgraph: Option<MsgraphConfig>,
    /// The Feishu user mail API backend of this account.
    #[allow(unused)]
    pub feishu: Option<FeishuConfig>,
    /// Per-operation native API, cache and protocol fallback policy.
    #[serde(default, skip_serializing_if = "is_default")]
    pub routing: OperationRoutingConfig,
    /// The Maildir backend of this account.
    #[allow(unused)]
    pub maildir: Option<MaildirConfig>,
    /// The m2dir backend of this account.
    #[allow(unused)]
    pub m2dir: Option<M2dirConfig>,
    /// The mbox backend of this account.
    #[allow(unused)]
    pub mbox: Option<MboxConfig>,
    /// The pimdir backend of this account.
    #[allow(unused)]
    pub pimdir: Option<PimdirConfig>,
    /// The SMTP transport of this account.
    #[allow(unused)]
    pub smtp: Option<SmtpConfig>,
    /// The ManageSieve endpoint of this account.
    #[allow(unused)]
    pub sieve: Option<SieveConfig>,
    /// The v1 `backend` table, kept only to point at MIGRATION.md.
    #[serde(default, skip_serializing)]
    pub backend: Option<IgnoredAny>,
}

/// Envelope-level rendering options.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EnvelopeConfig {
    /// `envelope list` rendering options.
    #[serde(default)]
    pub list: EnvelopeListConfig,
}

/// Mailbox aliases and `mailbox list` rendering options.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MailboxConfig {
    /// Friendly names mapped to backend-native mailbox ids, resolved
    /// case-insensitively.
    ///
    /// An alias named after a mailbox role overrides the role the backend
    /// reports, the `inbox` one being the default mailbox of a shared
    /// command omitting `-f/--folder`.
    #[serde(default, rename = "alias", alias = "aliases")]
    pub aliases: HashMap<String, String>,
    /// `mailbox list` rendering options.
    #[serde(default)]
    pub list: MailboxListConfig,
}

/// `mailbox list` rendering options under `mailbox.list.*`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MailboxListConfig {
    /// Per-column colors of the rendered table.
    #[serde(default)]
    pub table: MailboxListTableConfig,
}

/// Per-column color overrides for the `mailbox list` table.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MailboxListTableConfig {
    /// Color of the ID column.
    pub id_color: Option<Color>,
    /// Color of the NAME column.
    pub name_color: Option<Color>,
    /// Color of the ROLE column.
    pub role_color: Option<Color>,
    /// Color of the TOTAL column.
    pub total_color: Option<Color>,
    /// Color of the UNREAD column.
    pub unread_color: Option<Color>,
}

/// Message options under `message.*`.
///
/// Unknown keys are accepted rather than denied, so the rest of a v1
/// `[message]` table (`read`, `write`, `delete`...) keeps loading.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct MessageConfig {
    /// Sending options.
    #[serde(default)]
    pub send: MessageSendConfig,
}

/// Sending options under `message.send.*`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct MessageSendConfig {
    /// Mailbox a sent message is copied to when `--save` is not passed.
    ///
    /// Leave it unset on Gmail and Microsoft Graph, which file the sent
    /// message themselves.
    pub save_copy: Option<SaveCopyConfig>,
}

/// The `message.send.save-copy` value.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SaveCopyConfig {
    /// `true` for the `sent` mailbox, `false` for no copy, the v1 form.
    Enabled(bool),
    /// A mailbox name, alias or role.
    Mailbox(String),
}

/// `attachment list` rendering options.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AttachmentConfig {
    /// `attachment list` rendering options.
    #[serde(default)]
    pub list: AttachmentListConfig,
}

/// `attachment list` rendering options under `attachment.list.*`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AttachmentListConfig {
    /// Per-column colors of the rendered table.
    #[serde(default)]
    pub table: AttachmentListTableConfig,
}

/// Per-column color overrides for the `attachment list` table.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AttachmentListTableConfig {
    /// Color of the ID column.
    pub id_color: Option<Color>,
    /// Color of the FILENAME column.
    pub filename_color: Option<Color>,
    /// Color of the TYPE column.
    pub type_color: Option<Color>,
    /// Color of the SIZE column.
    pub size_color: Option<Color>,
    /// Color of the INLINE column.
    pub inline_color: Option<Color>,
    /// Color of the PATH column.
    pub path_color: Option<Color>,
}

/// `account list` rendering options, top-level only.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AccountListingConfig {
    /// `account list` rendering options.
    #[serde(default)]
    pub list: AccountListingListConfig,
}

/// `account list` rendering options under `account.list.*`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AccountListingListConfig {
    /// Per-column colors of the rendered table.
    #[serde(default)]
    pub table: AccountListingTableConfig,
}

/// Per-column color overrides for the `account list` table.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AccountListingTableConfig {
    /// Color of the NAME column.
    pub name_color: Option<Color>,
    /// Color of the BACKENDS column.
    pub backends_color: Option<Color>,
    /// Color of the DEFAULT column.
    pub default_color: Option<Color>,
}

/// `envelope list` rendering options under `envelope.list.*`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EnvelopeListConfig {
    /// chrono `strftime` format of the DATE column, defaulting to
    /// `"%F %R%:z"`.
    pub datetime_fmt: Option<String>,
    /// Whether the `Date:` offset is converted to the local timezone
    /// before formatting, the default `false` keeping the wire offset.
    pub datetime_local_tz: Option<bool>,
    /// Whether a recent date renders relative to today in the local
    /// timezone (time of day, `yesterday`, weekday), an older one falling
    /// back to `datetime-fmt`, the default `false` never doing so.
    pub datetime_relative: Option<bool>,
    /// Default `-s/--page-size`, the flag winning when passed and 25
    /// being the hard fallback.
    pub page_size: Option<u32>,
    /// Per-column colors and flag glyphs of the rendered table.
    ///
    /// A color is a named [crossterm color], or an `{ Rgb = { r, g, b } }`
    /// or `{ AnsiValue = N }` table.
    ///
    /// [crossterm color]: https://docs.rs/crossterm/latest/crossterm/style/enum.Color.html
    #[serde(default)]
    pub table: EnvelopeListTableConfig,
}

/// Per-column color and flag glyph overrides for the envelopes table.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EnvelopeListTableConfig {
    /// FLAGS glyph of a message lacking `\Seen`, defaulting to `*`.
    pub unseen_char: Option<char>,
    /// FLAGS glyph of a message carrying `\Answered`, defaulting to `R`.
    pub replied_char: Option<char>,
    /// FLAGS glyph of a message carrying `\Flagged`, defaulting to `!`.
    pub flagged_char: Option<char>,
    /// ATT glyph of a message with an attachment, defaulting to `@`.
    pub attachment_char: Option<char>,
    /// Color of the ID column.
    pub id_color: Option<Color>,
    /// Color of the FLAGS column.
    pub flags_color: Option<Color>,
    /// Color of the ATT column.
    pub att_color: Option<Color>,
    /// Color of the SUBJECT column.
    pub subject_color: Option<Color>,
    /// Color of the TERMS column.
    pub terms_color: Option<Color>,
    /// Color of the THREAD column.
    pub thread_color: Option<Color>,
    /// Color of the FROM column.
    pub from_color: Option<Color>,
    /// Color of the TO column.
    pub to_color: Option<Color>,
    /// Color of the DATE column.
    pub date_color: Option<Color>,
    /// Color of the SIZE column.
    pub size_color: Option<Color>,
}

/// Table rendering quirks shared by every listing.
///
/// The per-column colors live under `*.list.table.*-color` instead, one
/// block per listing.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TableConfig {
    /// One character per table component, a space skipping it,
    /// defaulting to `UTF8_FULL_CONDENSED`.
    ///
    /// [`style_from_preset`] documents the component order.
    ///
    /// [`style_from_preset`]: crate::shared::table::style_from_preset
    pub preset: Option<String>,
    /// Column-arrangement strategy, defaulting to `dynamic`.
    pub arrangement: Option<TableArrangementConfig>,
}

/// Column-arrangement strategy for rendered tables.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum TableArrangementConfig {
    /// Fit the columns to the terminal width.
    #[default]
    Dynamic,
    /// Fit the columns to the terminal width, always filling it.
    DynamicFullWidth,
    /// Let each column take the width of its widest cell.
    Disabled,
}

impl From<TableArrangementConfig> for ContentArrangement {
    fn from(arrangement: TableArrangementConfig) -> Self {
        match arrangement {
            TableArrangementConfig::Dynamic => ContentArrangement::Dynamic,
            TableArrangementConfig::DynamicFullWidth => ContentArrangement::DynamicFullWidth,
            TableArrangementConfig::Disabled => ContentArrangement::Disabled,
        }
    }
}

/// Parses a backend `server` string into a [`Url`].
///
/// A full URL, a bare authority or a bare host, the two bare forms taking
/// the default scheme. Absence of `://` is what detects them, the parser
/// otherwise reading `mail.example.com:993` as a scheme.
pub fn parse_server(server: &str, default_scheme: &str, allowed: &[&str]) -> Result<Url> {
    let url = if server.contains("://") {
        Url::parse(server)?
    } else {
        Url::parse(&format!("{default_scheme}://{server}"))?
    };

    let scheme = url.scheme();

    if !allowed.contains(&scheme) {
        bail!("Invalid server scheme `{scheme}`: expected one of {allowed:?}");
    }

    Ok(url)
}

/// IMAP configuration.
#[allow(unused)]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ImapConfig {
    /// IMAP server address, a bare authority or a full URL.
    ///
    /// A bare authority takes `imaps://`, implicit TLS. A full URL is used
    /// verbatim, `imap://` being cleartext with an optional STARTTLS
    /// upgrade. Mirrors [`JmapConfig::server`].
    pub server: String,
    /// TLS provider and custom certificate used by the connection.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Proxy the connection goes through, falling back to the account one
    /// and then to the `all_proxy`/`https_proxy` environment variables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// Whether to upgrade the connection with `STARTTLS` after the
    /// greeting, valid only for an `imap://` server.
    #[serde(default, skip_serializing_if = "is_default")]
    pub starttls: bool,
    /// ALPN identifiers offered during the TLS handshake, defaulting to
    /// the RFC 7595 registered `["imap"]`.
    ///
    /// An empty list skips ALPN negotiation. Only rustls reads it,
    /// `native-tls` ignoring ALPN.
    #[serde(
        default = "default_imap_alpn",
        skip_serializing_if = "is_default_imap_alpn"
    )]
    pub alpn: Vec<String>,
    /// SASL credentials, omitted to skip authentication entirely.
    ///
    /// No `AUTHENTICATE` command is then sent at all. Advertising the
    /// ANONYMOUS mechanism is `sasl.anonymous = {}` instead.
    pub sasl: Option<SaslConfig>,
    /// RFC 4959 SASL-IR quirk, unset following the advertised capability.
    ///
    /// `false` waits for the server's continuation request rather than
    /// inlining the credentials, which Coremail (126.com, 163.com) needs:
    /// it advertises SASL-IR falsely.
    #[serde(default, skip_serializing_if = "is_default")]
    pub sasl_ir: Option<bool>,
    /// RFC 2971 `ID` extension quirks.
    ///
    /// Some providers, notably mail.qq.com and fastmail, want an `ID`
    /// exchange straight after authentication: `id.auto = true` opts in.
    #[serde(default)]
    pub id: ImapIdConfig,
    /// RFC 5256 `SORT` extension options.
    #[serde(default)]
    pub sort: ImapSortConfig,
    /// Local cache of envelopes and bodies, off unless configured.
    ///
    /// Its reason to exist is a provider whose `SEARCH` answers a text
    /// clause with an empty set while the mailbox is not empty — 163.com
    /// and Strato both do. Without a cache there is then no way to search
    /// at all, the answer being `OK` with nothing in it.
    #[serde(default)]
    pub cache: ImapCacheConfig,
    /// Connections a command may borrow — all of them, temporaries.
    ///
    /// 借走一条用完还回来，池里始终有这么多条可借。常驻连接不算在里面：`imap.link`
    /// 命名的文件夹各有一条盯着它，watcher 和扫描也各占一条，所以账号最多持有
    /// `pool + link + watch + 1` 条。Absent, five. Ten is the ceiling, and a value
    /// above it is refused rather than clamped, so a typo is seen rather than
    /// obeyed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<u32>,
    /// How often a folder no watcher sits on is swept, as a span.
    ///
    /// The span is written the way `imap.cache.retention` writes one, so an
    /// account naming none sweeps every five minutes. A folder a watcher sits
    /// on is not swept: it is told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    /// Folders a watcher sits on, each holding `IDLE` for the login's life.
    ///
    /// Absent, nothing idles: every folder is swept at `interval` and the
    /// cache moves silently. Named, every message that arrives in one of these
    /// folders writes an event, which is what a consumer reads.
    ///
    /// At most five. A watcher's connection sits outside `pool`, so a watch list
    /// no longer competes with the commands for the budget.
    #[serde(default, skip_serializing_if = "is_default")]
    pub watch: Vec<String>,
    /// Folders that keep connections of their own, each entry naming how many.
    ///
    /// A connection holds one folder at a time, so a command whose folder is
    /// served by a dedicated connection finds it already selected — no
    /// round-trip to move it. Every connection not named here stays idle and
    /// answers any folder a command asks about, which is what keeps a folder
    /// nobody reserved from waiting for a reservation.
    ///
    /// The sum of these sits outside `imap.pool`: a reserved connection is kept
    /// for its folder, not borrowed from the temporary budget, so the two do not
    /// subtract from each other.
    #[serde(default, skip_serializing_if = "is_default")]
    pub link: std::collections::BTreeMap<String, u32>,
}

impl ImapConfig {
    /// The connections this account may hold, five when it names none.
    ///
    /// Returns `None` above the ceiling, which the caller refuses.
    pub fn pool_size(&self) -> Option<u32> {
        match self.pool {
            None => Some(DEFAULT_POOL),
            Some(size) if (1..=MAX_POOL).contains(&size) => Some(size),
            Some(_) => None,
        }
    }

    /// Whether a watcher may sit on every folder `watch` names.
    ///
    /// At most five watchers. `pool` is not consulted: a watcher's connection
    /// sits outside the budget a command borrows from, and it is the watcher
    /// count the ceiling bounds.
    pub fn watch_fits(&self) -> bool {
        self.watch.len() <= MAX_WATCH
    }

    /// The connections the reserved folders claim.
    pub fn reserved(&self) -> u32 {
        self.link.values().copied().sum()
    }

    /// Whether the reservations are within the ceiling.
    ///
    /// 常驻连接在 `pool` 之外：`imap.pool` 是临时可借的，`imap.link` 是额外常驻
    /// 盯着指定文件夹的，两者不互相扣减。所以这里只剩一个界 —— 一个账号别把常驻
    /// 连接堆到离谱，用 `MAX_POOL` 当这个界。
    pub fn link_fits(&self) -> bool {
        self.reserved() <= MAX_POOL
    }

    /// The folders this account keeps track of without being told: the inbox.
    pub fn idle_folders(&self) -> Vec<String> {
        self.link.keys().cloned().collect()
    }
}

/// Connections an account holds when it names no `imap.pool`.
pub const DEFAULT_POOL: u32 = 5;

/// Connections an account may hold at most.
pub const MAX_POOL: u32 = 10;

/// Watchers an account may run at most.
pub const MAX_WATCH: usize = 5;


/// Per-account `imap.cache.*` options.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ImapCacheConfig {
    /// Whether the mailbox is held locally.
    ///
    /// Off, every search takes the server path it took before this existed.
    /// Nothing is copied to disk until this is on and a cache populated.
    #[serde(default, skip_serializing_if = "is_default")]
    pub enabled: bool,
    /// Directory the cache files live in, defaulting to the user cache
    /// directory of the platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    /// How many messages of a mailbox may hold a token and still make it a
    /// term, absent leaving the default of ten.
    ///
    /// The terms a message is kept by are the names it carries, and what
    /// makes a token a name is that the mailbox holds it rarely: `hwadm` in
    /// a handful of messages is a server, `the` in every one of them is a
    /// word. A mailbox whose vocabulary is unlike a mailbox's — a folder of
    /// machine mail, a database dump kept as email — raises the ceiling to
    /// keep more of it, or lowers it to keep only what is oddest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_ceiling: Option<u32>,
    /// How long a body is kept: the **retention** span.
    ///
    /// Inside this span the cache holds a body. Outside it only the body
    /// goes: the envelope, the terms, the vectors and the threads are left
    /// standing, so a message older than the span is still listed and still
    /// ranked, and its body is fetched again when a search has to match one.
    ///
    /// What the span is measured from is the last *reference* to the
    /// message — a body downloaded, a message read, a search that matched
    /// it — never the date the mail was sent. A mail that arrived last week
    /// and has not been touched since is as old as one from 2019 nothing has
    /// read. `hot` loads as an alias.
    #[serde(default, alias = "hot", skip_serializing_if = "Option::is_none")]
    pub retention: Option<String>,
    /// How far back a pull reaches: the **pull** span.
    ///
    /// It bounds what is asked of the server, the way `--since` bounds one
    /// run: a message older than this is never pulled, so it is never in the
    /// cache at all. Between it and `retention` the cache holds envelope and
    /// terms and no body; beyond it nothing is pulled.
    ///
    /// What it is measured from is the message's own `Date:` — the only
    /// clock a server can be asked about, and what `SENTSINCE` means. That
    /// makes it a different question from `retention`: this one asks how old
    /// the mail is, where that one asks how long we have left it alone.
    /// `cold` and `keep` load as aliases.
    #[serde(
        default,
        alias = "cold",
        alias = "keep",
        skip_serializing_if = "Option::is_none"
    )]
    pub pull: Option<String>,
    /// Search endpoint the mailbox is searched by meaning with, absent
    /// leaving the substring matcher as the only one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding: Option<EmbeddingConfig>,
}

/// The span retention covers when the account names none: six months.
pub const DEFAULT_RETENTION_DAYS: u32 = 180;

/// The span a pull reaches back when the account names none: two years.
pub const DEFAULT_PULL_DAYS: u32 = 730;

impl ImapCacheConfig {
    /// The days a body is kept: the account's span, the default when it
    /// names none, `None` when it asked to keep every body.
    pub fn retention_days(&self) -> Option<u32> {
        let span = self.retention.as_deref().map(str::trim);

        match span {
            None | Some("") => Some(DEFAULT_RETENTION_DAYS),
            Some(span) if span.eq_ignore_ascii_case("forever") => None,
            Some(span) => match parse_retention_span(span) {
                Some(days) => Some(days),
                None => {
                    log::warn!(
                        "`imap.cache.retention` names no span: `{span}`; \
                         keeping bodies for {DEFAULT_RETENTION_DAYS} days"
                    );
                    Some(DEFAULT_RETENTION_DAYS)
                }
            },
        }
    }

    /// The days a pull reaches back: the account's span, the default when it
    /// names none, `None` when it asked to hold everything.
    pub fn pull_days(&self) -> Option<u32> {
        let span = self.pull.as_deref().map(str::trim);

        match span {
            None | Some("") => Some(DEFAULT_PULL_DAYS),
            Some(span) if span.eq_ignore_ascii_case("forever") => None,
            Some(span) => match parse_retention_span(span) {
                Some(days) => Some(days),
                None => {
                    log::warn!(
                        "`imap.cache.pull` names no span: `{span}`; \
                         pulling {DEFAULT_PULL_DAYS} days back"
                    );
                    Some(DEFAULT_PULL_DAYS)
                }
            },
        }
    }
}

/// The days a span names: `<n>d`, `<n>w`, `<n>mo`, `<n>y`, a bare number of
/// days. `None` when it names no span at all, which every caller answers
/// for itself.
pub(crate) fn parse_retention_span(span: &str) -> Option<u32> {
    let at = span
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(span.len());
    let (digits, unit) = span.split_at(at);
    let n: u32 = digits.parse().ok()?;

    match unit.trim() {
        "" | "d" | "D" => Some(n),
        "w" | "W" => n.checked_mul(7),
        "mo" | "MO" | "Mo" => n.checked_mul(30),
        "y" | "Y" => n.checked_mul(365),
        _ => None,
    }
}

/// Per-account `imap.cache.embedding.*` options.
///
/// The endpoint turns meaning into vectors; nothing else here needs to
/// know which one, and the keys stay the endpoint's own business rather
/// than being modelled into one provider's shape.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EmbeddingConfig {
    /// Endpoint the vectors are asked for.
    ///
    /// The url is the switch: absent or empty, the account searches by
    /// substring as it did before this block existed, so no `enabled`
    /// key sits beside it to disagree with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Key the endpoint authenticates the requests with.
    ///
    /// Absent, no `Authorization` header is sent at all: an endpoint on
    /// localhost authenticates by being reachable, and demanding a key
    /// there would only make one be invented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<Secret>,
    /// Model the endpoint is asked to embed with, absent leaving the
    /// choice to the endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Instruction a query is prefixed with where the model wants its
    /// queries and its documents embedded differently, absent embedding
    /// both sides alike.
    ///
    /// Which side carries it is not configured: the search path decides,
    /// this only saying what is carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruct: Option<String>,
}

/// Per-account `imap.sort.*` options.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ImapSortConfig {
    /// Forces the client-side sort fallback on or off.
    ///
    /// On, the client sorts with SEARCH and FETCH; off, it always issues a
    /// server `SORT`. Unset, the fallback runs only when the server lacks
    /// the SORT capability.
    pub fallback: Option<bool>,
}

/// Per-account `imap.id.*` quirks.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ImapIdConfig {
    /// Whether the auth coroutine chains an `ID` round-trip after the
    /// tagged auth response, default `false` skipping it.
    #[serde(default, skip_serializing_if = "is_default")]
    pub auto: bool,
    /// Parameters sent with the auto-`ID` command, empty sending `ID NIL`.
    ///
    /// `true` substitutes himalaya's canned value for a well-known key
    /// (`name`, `version`, `vendor`, `support-url`) and `NIL` otherwise,
    /// `false` always sends `NIL`, and an absent key is not transmitted.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub fields: HashMap<String, bool>,
}

/// Header carrying custom keywords inline with a message body.
///
/// Mirrors io-maildir's `KeywordHeader`, kept local so the config
/// schema does not depend on any backend crate.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MaildirKeywordHeaderConfig {
    /// `X-Keywords`, comma-separated (OfflineIMAP, mbsync).
    XKeywords,
    /// `X-Label`, space-separated (mutt, notmuch).
    XLabel,
}

/// Per-account `maildir.keywords.*` options, both unset reading none.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MaildirKeywordsConfig {
    /// Whether keywords are resolved through each mailbox's own
    /// dovecot-keywords file, which maps a lowercase info-section letter
    /// to a keyword, default `false` leaving those letters unread.
    #[serde(default, skip_serializing_if = "is_default")]
    pub dovecot: bool,
    /// The body header keywords are read from, unset reading none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<MaildirKeywordHeaderConfig>,
}

/// Maildir configuration.
#[allow(unused)]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MaildirConfig {
    /// The Maildir root, one directory per mailbox below it.
    #[serde(deserialize_with = "shell_expanded_path")]
    pub root: PathBuf,
    /// How custom, non-IANA keywords are read, if at all.
    #[serde(default)]
    pub keywords: MaildirKeywordsConfig,
}

/// m2dir configuration.
#[allow(unused)]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct M2dirConfig {
    /// The m2dir root, one directory per mailbox below it.
    #[serde(deserialize_with = "shell_expanded_path")]
    pub root: PathBuf,
}

/// mbox configuration: a directory of mbox files, plus the spool.
#[allow(unused)]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MboxConfig {
    /// The directory holding the mbox files, one file per mailbox,
    /// walked recursively.
    #[serde(deserialize_with = "shell_expanded_path")]
    pub root: PathBuf,
    /// The spool surfaced as the `INBOX` mailbox, typically `$MAIL`,
    /// wherever it lives.
    #[serde(
        default,
        deserialize_with = "opt_shell_expanded_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub inbox: Option<PathBuf>,
    /// The variant new messages are written in, and whose quoting reads
    /// undo.
    #[serde(default, skip_serializing_if = "is_default")]
    pub format: MboxFormatConfig,
    /// Whether the children of mailbox `a` live in `a.sbd`, as
    /// Thunderbird lays them out, rather than in `a`.
    #[serde(default, skip_serializing_if = "is_default")]
    pub thunderbird: bool,
    /// The locks every write takes.
    #[serde(default, skip_serializing_if = "is_default")]
    pub lock: MboxLockConfig,
}

/// One of the four mbox variants.
///
/// Mirrors io-mbox's `MboxFormat`, kept local so the config schema does
/// not depend on any backend crate.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MboxFormatConfig {
    /// `From ` lines quoted with one `>`, lossy.
    Mboxo,
    /// Reversible quoting of `>*From ` lines.
    #[default]
    Mboxrd,
    /// mboxo quoting plus a `Content-Length` header.
    Mboxcl,
    /// No quoting, a `Content-Length` header delimits the body.
    Mboxcl2,
}

/// Per-account `mbox.lock.*` options, both locks taken by default.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MboxLockConfig {
    /// Whether to take the `<mbox>.lock` dotlock, which a spool
    /// directory the user cannot write to refuses.
    #[serde(default = "default_true")]
    pub dotlock: bool,
    /// Whether to take the fcntl lock.
    #[serde(default = "default_true")]
    pub fcntl: bool,
    /// Seconds to wait for a lock another process holds, 10 when
    /// unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
}

impl Default for MboxLockConfig {
    fn default() -> Self {
        Self {
            dotlock: true,
            fcntl: true,
            timeout: None,
        }
    }
}

fn default_true() -> bool {
    true
}

/// pimdir configuration, a local store read as an offline cache.
///
/// The store is a SQLite index beside content-addressed blobs, populated
/// by the Neverest sync engine.
#[allow(unused)]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PimdirConfig {
    /// The store directory, holding `pimdir.db` and `objects/`.
    #[serde(deserialize_with = "shell_expanded_path")]
    pub root: PathBuf,
    /// The sync engine account whose collections this client reads,
    /// per pimdir SPEC section 9.2.
    ///
    /// Usually left unset, a store synced by one account being read as
    /// that one. Set it for a store several accounts share, where guessing
    /// would show the wrong mailbox set.
    #[serde(default)]
    pub account: Option<String>,
}

/// SMTP configuration.
#[allow(unused)]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SmtpConfig {
    /// SMTP server address, a bare authority or a full URL.
    ///
    /// A bare authority takes `smtps://`, implicit TLS. A full URL is used
    /// verbatim, `smtp://` being cleartext with an optional STARTTLS
    /// upgrade. Mirrors [`JmapConfig::server`].
    pub server: String,
    /// TLS provider and custom certificate used by the connection.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Proxy the connection goes through, falling back to the account one
    /// and then to the `all_proxy`/`https_proxy` environment variables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// Whether to upgrade the connection with `STARTTLS` after the
    /// greeting, valid only for an `smtp://` server.
    #[serde(default, skip_serializing_if = "is_default")]
    pub starttls: bool,
    /// ALPN identifiers offered during the TLS handshake, defaulting to
    /// the RFC 7595 registered `["smtp"]`.
    ///
    /// An empty list skips ALPN negotiation. Only rustls reads it,
    /// `native-tls` ignoring ALPN.
    #[serde(
        default = "default_smtp_alpn",
        skip_serializing_if = "is_default_smtp_alpn"
    )]
    pub alpn: Vec<String>,
    /// SASL credentials, see [`ImapConfig::sasl`].
    pub sasl: Option<SaslConfig>,
}

/// ManageSieve configuration.
#[allow(unused)]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SieveConfig {
    /// ManageSieve server address, a bare authority or a full URL.
    ///
    /// RFC 5804 registers one port and reaches TLS on it through STARTTLS,
    /// so a bare authority takes `sieve://` unlike the IMAP and SMTP ones.
    /// `sieves://` is for the deployments the specification does not
    /// define, listening for a handshake straight away.
    pub server: String,
    /// TLS provider and custom certificate used by the connection.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Proxy the connection goes through, falling back to the account one
    /// and then to the `all_proxy`/`https_proxy` environment variables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// Whether to upgrade the connection with `STARTTLS` after the
    /// greeting, unset following the scheme.
    ///
    /// On for `sieve://`, the only upgrade path RFC 5804 defines, off for
    /// `sieves://` and `unix://`. Setting it on `sieves://` is an error,
    /// TLS being already up.
    #[serde(default, skip_serializing_if = "is_default")]
    pub starttls: Option<bool>,
    /// ALPN identifiers offered during the TLS handshake, defaulting to
    /// none since ManageSieve registers none.
    #[serde(
        default = "default_sieve_alpn",
        skip_serializing_if = "is_default_sieve_alpn"
    )]
    pub alpn: Vec<String>,
    /// Whether a mechanism disclosing a reusable credential may run over a
    /// cleartext connection.
    ///
    /// `plain`, `login`, `oauthbearer` and `xoauth2` hand a passive
    /// observer something it can replay, so they are refused unless the
    /// connection is encrypted. Set this for a trusted local link.
    #[serde(default, skip_serializing_if = "is_default")]
    pub allow_cleartext_auth: bool,
    /// SASL credentials, see [`ImapConfig::sasl`].
    pub sasl: Option<SaslConfig>,
}

/// Proxy configuration.
///
/// `url` is a `socks5://`, `socks5h://` or `http://` proxy URL. Its user
/// info authenticates too, but `username` and `password` keep the secret
/// out of the URL.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProxyConfig {
    /// The proxy URL.
    pub url: String,
    /// The proxy username, required by `password`.
    pub username: Option<String>,
    /// The proxy password.
    pub password: Option<Secret>,
}

impl ProxyConfig {
    /// Resolves an optional configuration, an absent one reading the
    /// environment at connect time.
    pub fn resolve(config: Option<Self>, resolver: &mut SecretResolver) -> Result<Proxy> {
        match config {
            Some(config) => config.try_into_proxy(resolver),
            None => Ok(Proxy::System),
        }
    }

    /// Resolves the configuration into a runtime [`Proxy`], the password
    /// going through `resolver`.
    pub fn try_into_proxy(self, resolver: &mut SecretResolver) -> Result<Proxy> {
        let mut proxy = Proxy::from_url(&self.url)?;

        let auth = match (self.username, self.password) {
            (None, None) => return Ok(proxy),
            (None, Some(_)) => bail!("Proxy password requires a username"),
            (Some(user), pass) => ProxyAuth {
                user,
                pass: match pass {
                    Some(pass) => resolver.resolve(pass)?,
                    None => SecretString::default(),
                },
            },
        };

        match &mut proxy {
            Proxy::Socks5 { auth: slot, .. } | Proxy::Http { auth: slot, .. } => {
                *slot = Some(auth);
            }
            Proxy::None | Proxy::System => {}
        }

        Ok(proxy)
    }
}

/// SSL/TLS configuration.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TlsConfig {
    /// The TLS implementation, defaulting to rustls.
    pub provider: Option<TlsProviderConfig>,
    /// Rustls-only options.
    #[serde(default)]
    pub rustls: RustlsConfig,
    /// A custom certificate to trust, in PEM format.
    #[serde(default, deserialize_with = "opt_shell_expanded_path")]
    pub cert: Option<PathBuf>,
}

/// SSL/TLS provider configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum TlsProviderConfig {
    /// The pure-Rust rustls stack.
    Rustls,
    /// The platform's own TLS stack.
    NativeTls,
}

/// Rustls configuration.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RustlsConfig {
    /// The cryptographic provider rustls runs on.
    pub crypto: Option<RustlsCryptoConfig>,
}

/// Rustls crypto provider configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum RustlsCryptoConfig {
    /// aws-lc-rs.
    Aws,
    /// ring.
    Ring,
}

impl TlsConfig {
    /// Builds the runtime [`Tls`] handle the connect helpers expect,
    /// folding in the protocol-level `alpn` list.
    ///
    /// The TOML schema never exposes `tls.rustls.alpn` directly, the
    /// per-protocol `*.alpn` field standing for it. An empty list skips
    /// ALPN.
    pub fn into_tls(self, alpn: Vec<String>) -> Tls {
        Tls {
            provider: self.provider.map(|p| match p {
                TlsProviderConfig::Rustls => TlsProvider::Rustls,
                TlsProviderConfig::NativeTls => TlsProvider::NativeTls,
            }),
            rustls: Rustls {
                crypto: self.rustls.crypto.map(|c| match c {
                    RustlsCryptoConfig::Aws => RustlsCrypto::Aws,
                    RustlsCryptoConfig::Ring => RustlsCrypto::Ring,
                }),
                alpn,
            },
            cert: self.cert,
        }
    }
}

/// SASL configuration, exactly one mechanism per `[*.sasl]` block.
///
/// Each variant carries only what its mechanism transmits, and serde picks
/// it from the field name.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum SaslConfig {
    /// The ANONYMOUS mechanism.
    Anonymous(SaslAnonymousConfig),
    /// The LOGIN mechanism.
    Login(SaslLoginConfig),
    /// The PLAIN mechanism.
    Plain(SaslPlainConfig),
    /// The OAUTHBEARER mechanism.
    Oauthbearer(SaslOauthbearerConfig),
    /// The XOAUTH2 mechanism.
    Xoauth2(SaslXoauth2Config),
    /// The SCRAM-SHA-256 mechanism.
    #[serde(rename = "scram-sha-256")]
    ScramSha256(SaslScramSha256Config),
}

/// SASL ANONYMOUS configuration <sup>[rfc4505]</sup>.
///
/// [rfc4505]: https://www.iana.org/go/rfc4505
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SaslAnonymousConfig {
    /// The optional trace message handed to the server.
    pub message: Option<String>,
}

/// SASL LOGIN configuration <sup>[draft]</sup>.
///
/// [draft]: https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login-00
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SaslLoginConfig {
    /// The account to authenticate as.
    #[serde(deserialize_with = "shell_expanded_string")]
    pub username: String,
    /// Its password.
    pub password: Secret,
}

/// SASL PLAIN configuration <sup>[rfc4616]</sup>.
///
/// [rfc4616]: https://www.iana.org/go/rfc4616
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SaslPlainConfig {
    /// The identity to act as, when it differs from the authenticated one.
    pub authzid: Option<String>,
    /// The account to authenticate as.
    #[serde(deserialize_with = "shell_expanded_string")]
    #[serde(alias = "username")]
    pub authcid: String,
    /// Its password.
    #[serde(alias = "password")]
    pub passwd: Secret,
}

/// SASL OAUTHBEARER configuration <sup>[rfc7628]</sup>.
///
/// The host and port echoed in the GS2 header come from the live server
/// URL at connect time, so neither is configured here.
///
/// [rfc7628]: https://www.iana.org/go/rfc7628
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SaslOauthbearerConfig {
    /// The account to authenticate as.
    #[serde(deserialize_with = "shell_expanded_string")]
    pub username: String,
    /// Its OAuth 2.0 access token.
    pub token: Secret,
}

/// SASL XOAUTH2 configuration, [Google's pre-standard scheme][xoauth2].
///
/// [xoauth2]: https://developers.google.com/gmail/imap/xoauth2-protocol
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SaslXoauth2Config {
    /// The account to authenticate as.
    #[serde(deserialize_with = "shell_expanded_string")]
    pub username: String,
    /// Its OAuth 2.0 access token.
    pub token: Secret,
}

/// SASL SCRAM-SHA-256 configuration <sup>[rfc7677]</sup>.
///
/// [rfc7677]: https://www.iana.org/go/rfc7677
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SaslScramSha256Config {
    /// The account to authenticate as.
    #[serde(deserialize_with = "shell_expanded_string")]
    pub username: String,
    /// Its password.
    pub password: Secret,
}

impl SaslConfig {
    /// The account the mechanism authenticates as, `None` for ANONYMOUS.
    ///
    /// Used to name the account's cache file: two accounts behind one server
    /// are two mailboxes, and a server URL alone does not tell them apart.
    ///
    /// The password is deliberately not part of this, and no `Debug` of the
    /// configuration is either — a `Secret` renders as a placeholder, but a
    /// cache file name must not depend on that staying true.
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::Anonymous(_) => None,
            Self::Login(c) => Some(c.username.as_str()),
            // PLAIN names the account `authcid`, `username` being its serde
            // alias rather than its field.
            Self::Plain(c) => Some(c.authcid.as_str()),
            Self::Oauthbearer(c) => Some(c.username.as_str()),
            Self::Xoauth2(c) => Some(c.username.as_str()),
            Self::ScramSha256(c) => Some(c.username.as_str()),
        }
    }

    /// Resolves the configuration into a runtime [`Sasl`].
    ///
    /// The host and port come from the live server URL. OAUTHBEARER alone
    /// reads them, echoing them in its GS2 header.
    ///
    /// The credential goes through `resolver`, so an account whose IMAP,
    /// SMTP and ManageSieve blocks name one command spawns it once.
    pub fn try_into_sasl(
        self,
        host: impl ToString,
        port: u16,
        resolver: &mut SecretResolver,
    ) -> Result<Sasl> {
        Ok(match self {
            SaslConfig::Anonymous(c) => Sasl::Anonymous(SaslAnonymousCreds { message: c.message }),
            SaslConfig::Login(c) => Sasl::Login(SaslLoginCreds {
                username: c.username,
                password: resolver.resolve(c.password)?,
            }),
            SaslConfig::Plain(c) => Sasl::Plain(SaslPlainCreds {
                authzid: c.authzid,
                authcid: c.authcid,
                passwd: resolver.resolve(c.passwd)?,
            }),
            SaslConfig::Oauthbearer(c) => Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: c.username,
                host: host.to_string(),
                port,
                token: resolver.resolve(c.token)?,
            }),
            SaslConfig::Xoauth2(c) => Sasl::Xoauth2(SaslXoauth2Creds {
                username: c.username,
                token: resolver.resolve(c.token)?,
            }),
            // NOTE: an empty nonce means draw one for me: the client fills
            // it in, an I/O-free coroutine having no randomness of its own.
            SaslConfig::ScramSha256(c) => Sasl::ScramSha256(SaslScramCreds {
                username: c.username,
                password: resolver.resolve(c.password)?,
                nonce: Vec::new(),
                channel_binding: SaslGs2ChannelBinding::Unsupported,
            }),
        })
    }
}

/// JMAP configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct JmapConfig {
    /// The JMAP server address, a bare authority or a full URL.
    ///
    /// A bare authority is discovered through `GET /.well-known/jmap`,
    /// a full URL reaching the session endpoint directly. The schemes are
    /// `http`, `https`, `jmap` and `jmaps`.
    pub server: String,
    /// TLS provider and custom certificate used by the connection.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Proxy the connection goes through, falling back to the account one
    /// and then to the `all_proxy`/`https_proxy` environment variables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// ALPN identifiers offered during the TLS handshake, defaulting to
    /// `["http/1.1"]`, JMAP riding on HTTP/1.1.
    ///
    /// An empty list skips ALPN negotiation. Only rustls reads it,
    /// `native-tls` ignoring ALPN.
    #[serde(
        default = "default_jmap_alpn",
        skip_serializing_if = "is_default_jmap_alpn"
    )]
    pub alpn: Vec<String>,
    /// Authentication configuration.
    pub auth: JmapAuthConfig,
    /// Identity id `message send` submits under, required for JMAP send
    /// alone and discoverable with `himalaya jmap identity get`.
    pub identity_id: Option<String>,
    /// Mailbox id `message send` stages a message in before submitting it.
    ///
    /// Required for JMAP send alone, and discoverable with `himalaya jmap
    /// mailbox query --role drafts`.
    pub drafts_mailbox_id: Option<String>,
    /// Mailbox id a sent message is moved to once submitted, defaulting
    /// to the `sent`-role mailbox.
    ///
    /// Discoverable with `himalaya jmap mailbox query --role sent`.
    pub sent_mailbox_id: Option<String>,
}

/// JMAP authentication configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum JmapAuthConfig {
    /// A full `Authorization` header value, sent verbatim.
    Header(Secret),
    /// An OAuth 2.0 bearer token.
    Bearer {
        /// The access token.
        token: Secret,
    },
    /// HTTP Basic authentication.
    Basic {
        /// The account to authenticate as.
        #[serde(deserialize_with = "shell_expanded_string")]
        username: String,
        /// Its password.
        password: Secret,
    },
}

/// Gmail REST API configuration.
///
/// Gmail has no per-account server address, the client always talking to
/// gmail.googleapis.com, so only the mailbox owner, TLS and the OAuth 2.0
/// credential are configured.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct GmailConfig {
    /// The mailbox owner, defaulting to `me`, the authenticated user.
    #[serde(default = "default_gmail_user_id")]
    pub user_id: String,
    /// TLS provider and custom certificate used by the connection.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Proxy the connection goes through, falling back to the account one
    /// and then to the `all_proxy`/`https_proxy` environment variables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// ALPN identifiers offered during the TLS handshake, defaulting to
    /// `["http/1.1"]`, the REST API riding on HTTP/1.1.
    ///
    /// An empty list skips ALPN negotiation. Only rustls reads it,
    /// `native-tls` ignoring ALPN.
    #[serde(
        default = "default_gmail_alpn",
        skip_serializing_if = "is_default_gmail_alpn"
    )]
    pub alpn: Vec<String>,
    /// Authentication configuration.
    pub auth: GmailAuthConfig,
}

fn default_gmail_user_id() -> String {
    String::from("me")
}

fn default_gmail_alpn() -> Vec<String> {
    vec![String::from("http/1.1")]
}

/// Gmail authentication configuration.
///
/// Gmail accepts OAuth 2.0 bearer tokens alone, so this is a short-lived
/// access token an external helper such as ortie mints. Refreshing it is
/// the caller's business.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct GmailAuthConfig {
    /// The access token, sent as `Bearer <token>`.
    pub token: Secret,
}

/// Microsoft Graph API configuration.
///
/// Graph has no per-account server address, the client always talking to
/// graph.microsoft.com, so only the mailbox owner, TLS and the OAuth 2.0
/// credential are configured.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MsgraphConfig {
    /// The mailbox owner, defaulting to `me`, the authenticated user.
    ///
    /// Set it to a user id or a principal name to target another mailbox.
    #[serde(default = "default_msgraph_user_id")]
    pub user_id: String,
    /// TLS provider and custom certificate used by the connection.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Proxy the connection goes through, falling back to the account one
    /// and then to the `all_proxy`/`https_proxy` environment variables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// ALPN identifiers offered during the TLS handshake, defaulting to
    /// `["http/1.1"]`, the Graph API riding on HTTP/1.1.
    ///
    /// An empty list skips ALPN negotiation. Only rustls reads it,
    /// `native-tls` ignoring ALPN.
    #[serde(
        default = "default_msgraph_alpn",
        skip_serializing_if = "is_default_msgraph_alpn"
    )]
    pub alpn: Vec<String>,
    /// Authentication configuration.
    pub auth: MsgraphAuthConfig,
}

fn default_msgraph_user_id() -> String {
    String::from("me")
}

fn default_msgraph_alpn() -> Vec<String> {
    vec![String::from("http/1.1")]
}

/// Microsoft Graph authentication configuration.
///
/// Graph accepts OAuth 2.0 bearer tokens alone, so this is a short-lived
/// access token an external helper such as ortie mints. Refreshing it is
/// the caller's business.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MsgraphAuthConfig {
    /// The access token, sent as `Bearer <token>`.
    pub token: Secret,
    /// The application the token is minted for, when this tool authorizes
    /// the account rather than a token being obtained elsewhere.
    ///
    /// `account password` reads it to run the device-code flow on the
    /// person's behalf; absent, the tool asks for a token it cannot mint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The directory the application lives in, `consumers` for a personal
    /// account, `common` for either kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

/// Feishu user mail API configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FeishuConfig {
    /// OpenAPI root, without a trailing slash.
    #[serde(default = "default_feishu_endpoint")]
    pub endpoint: String,
    /// User mailbox address, or `me` for user-token calls.
    #[serde(default = "default_feishu_mailbox")]
    pub user_mailbox_id: String,
    /// Application and user credentials.
    pub auth: FeishuAuthConfig,
    /// API-derived local message cache.
    #[serde(default)]
    pub cache: FeishuCacheConfig,
}

/// Feishu API-derived cache. It is opt-in, separate from the IMAP UID cache,
/// and keyed by Feishu's opaque string message ids.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FeishuCacheConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "opt_shell_expanded_path")]
    pub dir: Option<PathBuf>,
}

fn default_feishu_endpoint() -> String {
    String::from("https://open.feishu.cn/open-apis")
}

fn default_feishu_mailbox() -> String {
    String::from("me")
}

/// Feishu authentication. Search and send require the user access token;
/// tenant credentials are used only by operations that accept application
/// identity and the granted mail-data permission.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FeishuAuthConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_secret: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_access_token: Option<Secret>,
}

/// One surface in an operation's fallback chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RouteSurface {
    Api,
    CacheApi,
    Imap,
    Smtp,
}

/// Per-operation routing. `api` means the account's configured native API;
/// `cache-api` reads the API-derived cache and refreshes it through that API.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct OperationRoutingConfig {
    #[serde(default = "default_read_route")]
    pub search: Vec<RouteSurface>,
    #[serde(default = "default_read_route")]
    pub list: Vec<RouteSurface>,
    #[serde(default = "default_read_route")]
    pub read: Vec<RouteSurface>,
    #[serde(default = "default_read_route")]
    pub download: Vec<RouteSurface>,
    #[serde(default = "default_write_route")]
    pub write: Vec<RouteSurface>,
    #[serde(default = "default_send_route")]
    pub send: Vec<RouteSurface>,
}

impl Default for OperationRoutingConfig {
    fn default() -> Self {
        Self {
            search: default_read_route(),
            list: default_read_route(),
            read: default_read_route(),
            download: default_read_route(),
            write: default_write_route(),
            send: default_send_route(),
        }
    }
}

fn default_read_route() -> Vec<RouteSurface> {
    vec![
        RouteSurface::Api,
        RouteSurface::CacheApi,
        RouteSurface::Imap,
    ]
}

fn default_write_route() -> Vec<RouteSurface> {
    vec![RouteSurface::Api, RouteSurface::Imap]
}

fn default_send_route() -> Vec<RouteSurface> {
    vec![RouteSurface::Api, RouteSurface::Smtp]
}

#[cfg(test)]
mod tests {
    use std::env::var;

    use super::*;

    const IMAP: &[&str] = &["imap", "imaps"];

    #[test]
    fn feishu_native_api_and_operation_routes_parse() {
        let config: Config = toml::from_str(
            r#"
            [accounts.work]
            feishu.user-mailbox-id = "me"
            feishu.auth.user-access-token.raw = "secret"
            feishu.cache.enabled = true
            routing.search = ["api", "cache-api", "imap"]
            routing.send = ["api", "smtp"]
            "#,
        )
        .unwrap();
        let account = &config.accounts["work"];
        let feishu = account.feishu.as_ref().unwrap();
        assert_eq!(feishu.user_mailbox_id, "me");
        assert!(feishu.cache.enabled);
        assert_eq!(
            account.routing.search,
            vec![
                RouteSurface::Api,
                RouteSurface::CacheApi,
                RouteSurface::Imap
            ]
        );
        assert_eq!(
            account.routing.send,
            vec![RouteSurface::Api, RouteSurface::Smtp]
        );
    }

    #[test]
    fn a_retention_and_a_pull_span_are_read_or_default_to_six_and_twenty_four_months() {
        let named = |span: &str, key: &str| {
            toml::from_str::<ImapCacheConfig>(&format!("enabled = true\n{key} = \"{span}\""))
                .unwrap()
        };

        // Nothing named is six months of retention and two years of pull.
        let config: ImapCacheConfig = toml::from_str("enabled = true").unwrap();
        assert_eq!(config.retention_days(), Some(DEFAULT_RETENTION_DAYS));
        assert_eq!(config.pull_days(), Some(DEFAULT_PULL_DAYS));

        // A bare number is days.
        assert_eq!(named("30", "retention").retention_days(), Some(30));
        assert_eq!(named("30d", "retention").retention_days(), Some(30));
        assert_eq!(named("2w", "retention").retention_days(), Some(14));
        assert_eq!(named("18mo", "retention").retention_days(), Some(540));
        assert_eq!(named("2y", "pull").pull_days(), Some(730));

        // Every body kept is a span that never arrives.
        assert_eq!(named("forever", "retention").retention_days(), None);
        assert_eq!(named("forever", "pull").pull_days(), None);

        // The keys this change replaced load as the new ones.
        assert_eq!(named("18mo", "hot").retention_days(), Some(540));
        assert_eq!(named("12mo", "cold").pull_days(), Some(360));
        assert_eq!(named("12mo", "keep").pull_days(), Some(360));

        // A span that is not one keeps the default rather than guessing.
        assert_eq!(
            named("soon", "retention").retention_days(),
            Some(DEFAULT_RETENTION_DAYS)
        );
        assert_eq!(named("soon", "pull").pull_days(), Some(DEFAULT_PULL_DAYS));
    }

    #[test]
    fn the_terms_ceiling_is_absent_until_the_account_names_one() {
        let config: ImapCacheConfig = toml::from_str(r#"enabled = true"#).unwrap();
        assert_eq!(config.terms_ceiling, None);

        let config: ImapCacheConfig = toml::from_str(
            r#"
                enabled = true
                dir = "/tmp/cache"
                terms-ceiling = 25
            "#,
        )
        .unwrap();

        assert_eq!(config.terms_ceiling, Some(25));
        assert_eq!(config.dir.as_deref(), Some("/tmp/cache"));
    }

    #[test]
    fn maildir_root_alone_keeps_keywords_off() {
        let config: MaildirConfig = toml::from_str(r#"root = "/tmp/mail""#).unwrap();
        assert!(!config.keywords.dovecot);
        assert_eq!(config.keywords.header, None);
    }

    #[test]
    fn maildir_keyword_options_parse() {
        let config: MaildirConfig = toml::from_str(
            r#"
                root = "/tmp/mail"
                keywords.dovecot = true
                keywords.header = "x-label"
            "#,
        )
        .unwrap();

        assert!(config.keywords.dovecot);
        assert_eq!(
            config.keywords.header,
            Some(MaildirKeywordHeaderConfig::XLabel)
        );
    }

    #[test]
    fn mbox_root_alone_takes_both_locks_and_writes_mboxrd() {
        let config: MboxConfig = toml::from_str(r#"root = "/tmp/mail""#).unwrap();

        assert_eq!(config.inbox, None);
        assert_eq!(config.format, MboxFormatConfig::Mboxrd);
        assert!(!config.thunderbird);
        assert_eq!(config.lock, MboxLockConfig::default());
        assert!(config.lock.dotlock && config.lock.fcntl);
    }

    #[test]
    fn mbox_options_parse() {
        let config: MboxConfig = toml::from_str(
            r#"
                root = "/tmp/mail"
                inbox = "/var/mail/me"
                format = "mboxcl2"
                thunderbird = true
                lock.dotlock = false
                lock.timeout = 30
            "#,
        )
        .unwrap();

        assert_eq!(config.inbox, Some(PathBuf::from("/var/mail/me")));
        assert_eq!(config.format, MboxFormatConfig::Mboxcl2);
        assert!(config.thunderbird);
        assert!(!config.lock.dotlock && config.lock.fcntl);
        assert_eq!(config.lock.timeout, Some(30));
    }

    #[test]
    fn sieve_config_defaults_to_no_alpn_and_refuses_cleartext_auth() {
        let config: SieveConfig = toml::from_str(
            r#"
                server = "sieve.example.com:4190"
            "#,
        )
        .unwrap();

        assert_eq!(config.server, "sieve.example.com:4190");
        assert_eq!(config.starttls, None);
        assert!(config.alpn.is_empty());
        assert!(!config.allow_cleartext_auth);
        assert!(config.sasl.is_none());
    }

    #[test]
    fn bare_host_defaults_to_secure_scheme() {
        let url = parse_server("mail.example.com", "imaps", IMAP).unwrap();
        assert_eq!(url.scheme(), "imaps");
        assert_eq!(url.host_str(), Some("mail.example.com"));
        // NOTE: with no explicit port, the backend client applies the
        // protocol default rather than this parser.
        assert_eq!(url.port(), None);
    }

    #[test]
    fn bare_host_port_keeps_port_and_secure_scheme() {
        let url = parse_server("mail.example.com:1993", "imaps", IMAP).unwrap();
        assert_eq!(url.scheme(), "imaps");
        assert_eq!(url.host_str(), Some("mail.example.com"));
        assert_eq!(url.port(), Some(1993));
    }

    #[test]
    fn full_url_scheme_host_port_is_kept_verbatim() {
        let url = parse_server("imap://mail.example.com:143", "imaps", IMAP).unwrap();
        assert_eq!(url.scheme(), "imap");
        assert_eq!(url.host_str(), Some("mail.example.com"));
        assert_eq!(url.port(), Some(143));
    }

    #[test]
    fn unknown_scheme_is_rejected() {
        let err = parse_server("ftp://mail.example.com", "imaps", IMAP).unwrap_err();
        assert!(err.to_string().contains("Invalid server scheme `ftp`"));
    }

    /// himalaya-tui spells the identity `from` and `from-name`, and one
    /// file backs both binaries, so a config it wrote must reach the same
    /// fields the composers read.
    #[test]
    fn the_composing_config_reads_under_the_tui_spelling() {
        let config: Config = toml::from_str(
            r#"
            from-name = "Alice"
            # NOTE: a signature belongs to the account it is sent from, so
            # a top-level one is ignored rather than rejected, the top
            # level staying open for himalaya-tui.
            signature = "Alice"

            [accounts.example]
            from = "alice@example.org"
            from-name = "Alice at work"
            signature-delim = "~~~\n"
            "#,
        )
        .expect("the himalaya-tui spelling must deserialize");

        let account = config.accounts.get("example").expect("the example account");

        assert_eq!(config.display_name.as_deref(), Some("Alice"));
        assert_eq!(account.email.as_deref(), Some("alice@example.org"));
        assert_eq!(account.display_name.as_deref(), Some("Alice at work"));
        assert_eq!(account.signature.as_deref(), None);
        assert_eq!(account.signature_delim.as_deref(), Some("~~~\n"));
    }

    #[test]
    fn backends_inherit_the_account_proxy_unless_they_name_one() {
        let mut config: Config = toml::from_str(
            r#"
            [accounts.example]
            proxy.url = "socks5h://account:1080"
            imap.server = "imap.example.org"
            smtp.server = "smtp.example.org"
            smtp.proxy.url = "http://smtp:3128"
            "#,
        )
        .expect("the proxy blocks must deserialize");

        let (_, account) = config.take_named_account("example").unwrap();
        let proxy = |proxy: Option<ProxyConfig>| proxy.map(|proxy| proxy.url);

        assert_eq!(
            proxy(account.imap.unwrap().proxy).as_deref(),
            Some("socks5h://account:1080")
        );
        assert_eq!(
            proxy(account.smtp.unwrap().proxy).as_deref(),
            Some("http://smtp:3128")
        );
    }

    #[test]
    fn local_roots_expand_the_leading_tilde() {
        let home = PathBuf::from(var("HOME").expect("HOME must be set"));

        let maildir: MaildirConfig = toml::from_str(r#"root = "~/Mail""#).unwrap();
        let m2dir: M2dirConfig = toml::from_str(r#"root = "~/Mail""#).unwrap();
        let pimdir: PimdirConfig = toml::from_str(r#"root = "~/Mail""#).unwrap();
        let mbox: MboxConfig = toml::from_str(
            r#"root = "~/Mail"
inbox = "~/spool""#,
        )
        .unwrap();

        assert_eq!(maildir.root, home.join("Mail"));
        assert_eq!(m2dir.root, home.join("Mail"));
        assert_eq!(pimdir.root, home.join("Mail"));
        assert_eq!(mbox.root, home.join("Mail"));
        assert_eq!(mbox.inbox, Some(home.join("spool")));
    }

    #[test]
    fn optional_paths_expand_the_leading_tilde_and_stay_absent() {
        let home = PathBuf::from(var("HOME").expect("HOME must be set"));

        let tls: TlsConfig = toml::from_str(r#"cert = "~/ca.pem""#).unwrap();
        assert_eq!(tls.cert, Some(home.join("ca.pem")));

        let tls: TlsConfig = toml::from_str("").unwrap();
        assert_eq!(tls.cert, None);
    }

    #[test]
    fn path_is_preserved_for_full_url() {
        let url = parse_server("https://example.com/jmap/session", "https", &["https"]).unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.path(), "/jmap/session");
    }
}
