//! # Email client
//!
//! The cross-protocol client every shared subcommand runs over: one
//! storage backend, plus an SMTP transport for the backends that cannot
//! send.
//!
//! The storage backend is the first configured one `--backend` allows,
//! local before network. Each method matches on it and calls that
//! protocol's adapter, which takes and returns the CLI's own
//! [`crate::email`] types.
//!
//! The active [`Account`] is threaded as a sibling argument through every
//! `execute` chain rather than bundled into the client.

#[cfg(backend)]
use std::collections::BTreeMap;
#[cfg(feature = "smtp")]
use std::mem;

use anyhow::{Result, anyhow, bail};

#[cfg(feature = "feishu")]
use crate::feishu::client::FeishuClient;
#[cfg(feature = "gmail")]
use crate::gmail::client::GmailClient;
#[cfg(feature = "imap")]
use crate::imap::client::ImapClient;
#[cfg(feature = "jmap")]
use crate::jmap::client::JmapClient;
#[cfg(feature = "m2dir")]
use crate::m2dir::client::M2dirClient;
#[cfg(feature = "maildir")]
use crate::maildir::client::MaildirClient;
#[cfg(feature = "mbox")]
use crate::mbox::client::MboxClient;
#[cfg(feature = "msgraph")]
use crate::msgraph::client::MsgraphClient;
#[cfg(feature = "pimdir")]
use crate::pimdir::client::PimdirClient;
// NOTE: the mailbox types carry the same `backend` gate as the methods
// dispatching on them, where `Flag` also serves the ungated send path.
#[cfg(backend)]
use crate::email::{
    envelope::Envelope,
    flag::FlagOp,
    mailbox::{Mailbox, MailboxRole},
    search::{
        provenance::{BodyPending, SearchProvenance},
        query::SearchEmailsQuery,
    },
};
use crate::{
    account::context::Account,
    backend::Backend,
    config::{AccountConfig, Config},
    email::flag::Flag,
};
#[cfg(feature = "smtp")]
use crate::{config::SmtpConfig, smtp::client::SmtpClient};

/// The client every shared subcommand runs over.
pub struct EmailClient {
    storage: Option<BackendClient>,
    routing: crate::config::OperationRoutingConfig,
    #[cfg(all(feature = "feishu", feature = "imap"))]
    imap_fallback: Option<(crate::config::ImapConfig, crate::config::SearchContext)>,
    #[cfg(all(feature = "feishu", feature = "imap"))]
    imap_fallback_client: Option<Box<ImapClient>>,
    #[cfg(backend)]
    fallback_provenance: Option<SearchProvenance>,
    #[cfg(feature = "smtp")]
    smtp: SmtpTransport,
}

/// The SMTP transport, connected on the first send so a read-only command
/// opens no SMTP connection.
#[cfg(feature = "smtp")]
enum SmtpTransport {
    /// No SMTP configured, or `--backend` excluded it.
    Absent,
    /// Configured but not connected yet.
    Pending(Box<SmtpConfig>),
    /// Connected.
    Ready(SmtpClient),
}

/// The active storage backend, one of the compiled-in per-protocol
/// clients.
enum BackendClient {
    #[cfg(feature = "imap")]
    Imap(Box<ImapClient>),
    #[cfg(feature = "jmap")]
    Jmap(Box<JmapClient>),
    #[cfg(feature = "gmail")]
    Gmail(Box<GmailClient>),
    #[cfg(feature = "msgraph")]
    Msgraph(Box<MsgraphClient>),
    #[cfg(feature = "feishu")]
    Feishu(Box<FeishuClient>),
    #[cfg(feature = "maildir")]
    Maildir(Box<MaildirClient>),
    #[cfg(feature = "m2dir")]
    M2dir(Box<M2dirClient>),
    #[cfg(feature = "mbox")]
    Mbox(Box<MboxClient>),
    #[cfg(feature = "pimdir")]
    Pimdir(Box<PimdirClient>),
}

impl EmailClient {
    /// The IMAP connection behind this client, when that is what serves it.
    ///
    /// The resident process keeps one client per account and runs whatever a
    /// command asked on it. A command needing the protocol directly — a read
    /// state, an automaton — reaches it here rather than holding a second one.
    #[cfg(feature = "imap")]
    pub fn imap_mut(&mut self) -> Option<&mut ImapClient> {
        match self.storage.as_mut() {
            Some(BackendClient::Imap(client)) => Some(client.as_mut()),
            _ => None,
        }
    }

    /// Keeps a body the account had to be asked for, so the next read of the
    /// same message is local. A backend keeping no cache does nothing.
    #[cfg(all(feature = "imap", backend))]
    pub fn keep_message(&mut self, mailbox: &str, uid: u32, raw: &[u8]) {
        if let Some(BackendClient::Imap(client)) = self.storage.as_mut() {
            client.keep_raw(mailbox, uid, raw);
        }
    }

    /// Reads one message's body out of the local cache alone, when it holds
    /// it. `None` for a backend keeping no cache, or a body never fetched.
    #[cfg(all(feature = "imap", backend))]
    pub fn get_message_cached(
        &mut self,
        mailbox: &str,
        uid: u32,
    ) -> Option<(Vec<u8>, chrono::DateTime<chrono::Utc>)> {
        match self.storage.as_mut()? {
            BackendClient::Imap(client) => client.cached_raw(mailbox, uid),
            _ => None,
        }
    }

    /// Reads a mailbox's page out of the local cache alone, when the account
    /// keeps one.
    ///
    /// `None` for a backend that keeps no cache, and for an account whose
    /// cache holds nothing for the mailbox: the caller then asks the server,
    /// which is always correct and only slower. What comes back is a
    /// snapshot, so the caller says as of when rather than presenting it as
    /// the account's present state.
    #[cfg(all(feature = "imap", backend))]
    pub fn list_envelopes_cached(
        &mut self,
        mailbox: &str,
        page: Option<u32>,
        page_size: Option<u32>,
    ) -> Option<(
        Vec<crate::email::envelope::Envelope>,
        chrono::DateTime<chrono::Utc>,
    )> {
        match self.storage.as_mut()? {
            BackendClient::Imap(client) => client.cached_envelopes(mailbox, page, page_size),
            _ => None,
        }
    }

    /// Opens the connections of the active account, bailing when nothing
    /// usable is configured.
    pub fn new(
        config: Config,
        name: &str,
        #[allow(unused_mut)] mut account_config: AccountConfig,
        backend: Backend,
    ) -> Result<(Account, Self)> {
        let routing = account_config.routing.clone();
        #[cfg(all(feature = "feishu", feature = "imap"))]
        let imap_fallback = if backend == Backend::Auto && account_config.feishu.is_some() {
            let search_context = crate::config::search_context_of(&account_config);
            account_config
                .imap
                .clone()
                .map(|config| (config, search_context))
        } else {
            None
        };
        let storage = select_storage(&mut account_config, backend)?;

        // NOTE: left unconnected, so a read-only command opens no SMTP
        // connection and a single-session proxy serves storage alone.
        #[cfg(feature = "smtp")]
        let smtp = match (backend.allows_smtp(), account_config.smtp.take()) {
            (true, Some(config)) => SmtpTransport::Pending(Box::new(config)),
            _ => SmtpTransport::Absent,
        };

        #[cfg(feature = "smtp")]
        let has_transport = storage.is_some() || !matches!(smtp, SmtpTransport::Absent);
        #[cfg(not(feature = "smtp"))]
        let has_transport = storage.is_some();
        if !has_transport {
            // NOTE: ManageSieve holds no mailbox, so no shared command runs on it.
            let supported: Vec<Backend> = Backend::COMPILED
                .iter()
                .copied()
                .filter(|b| *b != Backend::Sieve)
                .collect();

            return Err(account_config.no_backend_error(name, backend, &supported));
        }

        let account = Account::from(config).merge(Account::from(account_config));

        Ok((
            account,
            Self {
                storage,
                routing,
                #[cfg(all(feature = "feishu", feature = "imap"))]
                imap_fallback,
                #[cfg(all(feature = "feishu", feature = "imap"))]
                imap_fallback_client: None,
                #[cfg(backend)]
                fallback_provenance: None,
                #[cfg(feature = "smtp")]
                smtp,
            },
        ))
    }

    /// Lists every mailbox available to the active account.
    #[cfg(backend)]
    pub fn list_mailboxes(&mut self, with_counts: bool) -> Result<Vec<Mailbox>> {
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => client.list_mailboxes(with_counts),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => client.list_mailboxes(with_counts),
        }
    }

    /// Lists envelopes from `mailbox`.
    #[cfg(backend)]
    pub fn list_envelopes(
        &mut self,
        mailbox: &str,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
    ) -> Result<Vec<Envelope>> {
        let mailbox = self.resolve_mailbox_id(mailbox)?;
        let mailbox = mailbox.as_str();
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => {
                client.list_envelopes(mailbox, page, page_size, with_attachment)
            }
        }
    }

    /// Searches a mailbox with the shared query, or, where the caller names
    /// none, every mailbox the account holds.
    ///
    /// The backends that speak to one mailbox at a time answer their inbox
    /// where the caller names none, which is what an omitted `-f/--folder`
    /// has always defaulted to. IMAP reads the account instead, a search
    /// being scoped to the account: `-f/--folder` narrows it where a caller
    /// names one rather than being what scopes it.
    ///
    /// `by_thread` asks for the hits of one conversation together rather
    /// than by date, which only a backend keeping a tree can draw: the
    /// others answer in the order they answer in.
    #[cfg(backend)]
    #[allow(clippy::too_many_arguments)]
    pub fn search_envelopes(
        &mut self,
        mailbox: Option<&str>,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
        refresh: bool,
    ) -> Result<Vec<Envelope>> {
        let mailbox = match mailbox {
            Some(mailbox) => Some(self.resolve_mailbox_id(mailbox)?),
            None => None,
        };
        let one = match &mailbox {
            Some(mailbox) => mailbox.clone(),
            None => self.resolve_mailbox_id(MailboxRole::Inbox.as_str())?,
        };
        self.fallback_provenance = None;
        #[cfg(feature = "imap")]
        let imap_query =
            if matches!(self.storage.as_ref(), Some(BackendClient::Imap(_))) && !by_thread {
                Some(with_default_date_order(query))
            } else {
                None
            };
        #[cfg(feature = "imap")]
        let query = imap_query.as_ref().or(query);

        let result = match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.search_envelopes(
                mailbox.as_deref(),
                query,
                page,
                page_size,
                with_attachment,
                by_thread,
                refresh,
            ),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => {
                client.search_envelopes(&one, query, page, page_size, with_attachment)
            }
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => {
                client.search_envelopes(&one, query, page, page_size, with_attachment)
            }
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => {
                client.search_envelopes(&one, query, page, page_size, with_attachment)
            }
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => {
                client.search_envelopes(&one, query, page, page_size, with_attachment)
            }
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => {
                client.search_envelopes(&one, query, page, page_size, with_attachment)
            }
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => {
                client.search_envelopes(&one, query, page, page_size, with_attachment)
            }
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => {
                client.search_envelopes(&one, query, page, page_size, with_attachment)
            }
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => {
                client.search_envelopes(mailbox.as_deref(), query, page, page_size, with_attachment)
            }
        };

        #[cfg(all(feature = "feishu", feature = "imap"))]
        if let Err(err) = &result
            && matches!(self.storage.as_ref(), Some(BackendClient::Feishu(_)))
            && self
                .routing
                .search
                .contains(&crate::config::RouteSurface::Imap)
            && read_fallback_allowed(err)
        {
            let (envelopes, provenance) = {
                let client = self.imap_fallback_mut()?;
                let envelopes = client.search_envelopes(
                    mailbox.as_deref(),
                    query,
                    page,
                    page_size,
                    with_attachment,
                    by_thread,
                    refresh,
                )?;
                (envelopes, client.search_provenance())
            };
            let mut provenance = provenance.unwrap_or(SearchProvenance {
                answered_by: "feishu-imap".into(),
                left: Vec::new(),
                cache_consulted: false,
                server_asked: true,
                coverage: None,
                cache: None,
                pending: None,
                stale: None,
                searched: None,
            });
            provenance.left.insert(
                0,
                crate::email::search::provenance::SurfaceLeft {
                    name: "feishu-api".into(),
                    reason: leave_reason(err),
                },
            );
            self.fallback_provenance = Some(provenance);
            return Ok(envelopes);
        }

        result
    }

    /// Searches only the folders named rather than the whole account.
    ///
    /// One folder, or none, is the existing search. Several are answered one
    /// folder at a time — each by whatever answers `-m` for it, the cache
    /// where its pull covered the folder and the server where it did not —
    /// and each is asked for the first `page × page_size` hits only, the same
    /// prefix an account-wide search asks of one mailbox. The hits are ordered
    /// together and one page is taken from the ordered whole, so a caller
    /// naming two folders does not pay for the other six.
    #[cfg(backend)]
    #[allow(clippy::too_many_arguments)]
    pub fn search_envelopes_scoped(
        &mut self,
        folders: &[String],
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        with_attachment: bool,
        by_thread: bool,
        refresh: bool,
    ) -> Result<Vec<Envelope>> {
        if folders.len() <= 1 {
            return self.search_envelopes(
                folders.first().map(String::as_str),
                query,
                page,
                page_size,
                with_attachment,
                by_thread,
                refresh,
            );
        }
        if by_thread {
            bail!("a search over several folders cannot be ordered by conversation: `--thread` needs one mailbox or the whole account");
        }

        use crate::email::search::eval::sort_envelopes;

        let reach = page
            .unwrap_or(1)
            .max(1)
            .saturating_mul(page_size.unwrap_or(DEFAULT_SEARCH_PAGE_SIZE));

        let mut envelopes = Vec::new();
        let mut provenances = Vec::new();
        for folder in folders {
            envelopes.extend(self.search_envelopes(
                Some(folder),
                query,
                Some(1),
                Some(reach),
                with_attachment,
                false,
                refresh,
            )?);
            provenances.push((folder.clone(), self.search_provenance()));
        }

        // NOTE: each folder was answered under the same default date order,
        // so ordering the union by it is the order the folders already had.
        sort_envelopes(&mut envelopes, with_default_date_order(query).sort.as_deref());
        self.fallback_provenance = merge_scope_provenance(provenances);

        let page = page.unwrap_or(1).max(1) as usize;
        let page_size = page_size.unwrap_or(DEFAULT_SEARCH_PAGE_SIZE) as usize;
        Ok(envelopes
            .into_iter()
            .skip((page - 1).saturating_mul(page_size))
            .take(page_size)
            .collect())
    }

    /// What the last search answered with — the surface, what it covered
    /// and what was left unasked — `None` before the first search and from
    /// every backend that keeps no surfaces.
    #[cfg(backend)]
    pub fn search_provenance(&mut self) -> Option<SearchProvenance> {
        if let Some(provenance) = &self.fallback_provenance {
            return Some(provenance.clone());
        }
        match self.storage_mut().ok()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.search_provenance(),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.search_provenance(),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Sets what the next body search may spend on fetching bodies, and
    /// which pending search it continues. Only the IMAP backend fetches
    /// bodies on demand; other backends keep their own behaviour.
    #[cfg(backend)]
    pub fn set_body_fetch_plan(&mut self, plan: crate::email::search::plan::BodyFetchPlan) {
        #[cfg(feature = "imap")]
        if let Ok(BackendClient::Imap(client)) = self.storage_mut() {
            client.set_body_fetch_plan(plan);
        }
        #[cfg(not(feature = "imap"))]
        let _ = plan;
    }

    /// The terms a listing displays beside the envelopes it returned, keyed
    /// by the id of the envelope they belong to.
    ///
    /// A decoration rather than an answer: every backend but IMAP keeps no
    /// terms today, and an account whose cache was never indexed holds none,
    /// so an empty map is an answer rather than a failure — a result renders
    /// without the column instead of failing for want of it.
    #[cfg(backend)]
    pub fn envelope_terms(
        &mut self,
        mailbox: Option<&str>,
        envelopes: &[Envelope],
    ) -> BTreeMap<String, Vec<String>> {
        let mailbox = match mailbox {
            Some(mailbox) => match self.resolve_mailbox_id(mailbox) {
                Ok(mailbox) => Some(mailbox),
                Err(_) => return BTreeMap::new(),
            },
            None => None,
        };

        #[cfg(feature = "imap")]
        if let Some(BackendClient::Imap(client)) = &self.storage {
            return client.display_terms(mailbox.as_deref(), envelopes);
        }

        // NOTE: the mailbox and the envelopes are read by a backend that
        // keeps no terms, which is the answer this is.
        let _ = (mailbox, envelopes);
        BTreeMap::new()
    }

    /// Marks one message read in the local cache, when the backend keeps one.
    ///
    /// Reading a message is the strongest statement a reader makes about it, so
    /// the cache has to hear it: the `\Seen` written to the server is that same
    /// statement, and the two must not disagree about what was just opened.
    #[cfg(backend)]
    pub fn mark_read_locally(&mut self, mailbox: &str, id: &str) -> bool {
        let Ok(uid) = id.parse::<u32>() else {
            return false;
        };

        let Ok(mailbox) = self.resolve_mailbox_id(mailbox) else {
            return false;
        };

        let mailbox = mailbox.as_str();

        #[cfg(feature = "imap")]
        if let Some(BackendClient::Imap(client)) = self.storage.as_mut() {
            let key = crate::imap::backend::CACHE_ACCOUNT;

            let Some(state) = client.cache().and_then(|cache| cache.mailbox_state(key, mailbox))
            else {
                return false;
            };

            return client
                .cache()
                .and_then(|cache| cache.set_unseen(key, mailbox, state.uidvalidity, &[uid], false))
                .is_some();
        }

        let _ = (mailbox, uid);
        false
    }

    /// Adds, sets or removes flags on a set of messages.
    #[cfg(backend)]
    pub fn store_flags(
        &mut self,
        mailbox: &str,
        ids: &[&str],
        flags: &[Flag],
        op: FlagOp,
    ) -> Result<()> {
        let mailbox = self.resolve_mailbox_id(mailbox)?;
        let mailbox = mailbox.as_str();
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => client.store_flags(mailbox, ids, flags, op),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => client.store_flags(mailbox, ids, flags, op),
        }
    }

    /// Fetches one message's raw RFC 5322 bytes, marking it seen when
    /// asked.
    ///
    /// IMAP folds the flag into the fetch itself, where the other
    /// backends issue a separate update.
    #[cfg(backend)]
    pub fn get_message(&mut self, mailbox: &str, id: &str, seen: bool) -> Result<Vec<u8>> {
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => client.get_message(mailbox, id, seen),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => client.get_message(mailbox, id, seen),
        }
    }

    /// Pulls one mailbox's new envelopes, so a listing answers the present
    /// rather than the instant of the last run.
    ///
    /// A sync that cannot happen is an error: a listing that quietly stops at
    /// the last pull is a listing that lies about what arrived since.
    ///
    /// Answers what the probe found, so the caller can say its answer was not
    /// confirmed rather than passing it off as the present: a folder the server
    /// will not describe is reported, a folder that could not be asked is not
    /// silently skipped.
    #[cfg(backend)]
    pub fn catch_up_mailbox(&mut self, mailbox: &str) -> Result<crate::imap::backend::Probe> {
        use crate::imap::backend::Probe;

        let mailbox = self.resolve_mailbox_id(mailbox)?;
        let mailbox = mailbox.as_str();

        #[cfg(feature = "imap")]
        if let Some(BackendClient::Imap(client)) = self.storage.as_mut() {
            // NOTE: the probe answers whether the pull is worth it; the pull
            // answers what to read. Asking the cheap one first is what keeps a
            // listing from paying for a search over a current folder.
            let probe = client.probe(mailbox)?;

            if probe.behind() > 0 {
                // NOTE: a failed pull is reported as an unconfirmed folder, not
                // as a failed listing: the pager still answers from the cache
                // and says the answer is not the present.
                return match client.catch_up(mailbox) {
                    Ok(_) => Ok(Probe::Current),
                    Err(err) => Ok(Probe::Unreachable(
                        crate::imap::link::classify_anyhow(&err),
                    )),
                };
            }

            return Ok(probe);
        }

        let _ = mailbox;
        // NOTE: a backend holding no IMAP cache has nothing to catch up and
        // nothing to be stale about, so the answer claims no freshness at all.
        Ok(Probe::Current)
    }

    /// Fills the local cache of a mailbox with the bodies it lacks, within a
    /// byte budget, and reports how many and how much.
    ///
    /// A backend keeping no cache of its own reaches the account's IMAP
    /// fallback when the configuration declares one, which is the same
    /// channel a search takes; without one, the answer is that this build
    /// has nowhere to put a body for this account.
    #[cfg(all(feature = "imap", backend))]
    pub fn download_bodies(
        &mut self,
        mailbox: &str,
        max_bytes: Option<u64>,
    ) -> Result<(u32, u64)> {
        if matches!(self.storage, Some(BackendClient::Imap(_))) {
            let Some(BackendClient::Imap(client)) = self.storage.as_mut() else {
                unreachable!("checked above")
            };

            return client.download_bodies(mailbox, max_bytes);
        }

        if let Some(client) = self.imap_fallback_client.as_mut() {
            return client.download_bodies(mailbox, max_bytes);
        }

        bail!(
            "this account keeps no IMAP cache: downloading bodies writes into one, 
             so add an `imap` block or an `imap.cache` block to the account"
        )
    }

    /// Pulls a mailbox's envelopes into the local cache.
    ///
    /// One pass that fills the part of the index a later search or read
    /// works from. The local IMAP backend does it directly; a backend
    /// without one uses the declared IMAP fallback.
    #[cfg(all(feature = "imap", backend))]
    pub fn cache_mailbox(
        &mut self,
        mailbox: &str,
        limit: Option<u32>,
        since: Option<chrono::NaiveDate>,
        until: Option<chrono::NaiveDate>,
    ) -> Result<crate::imap::backend::CacheReport> {
        if matches!(self.storage, Some(BackendClient::Imap(_))) {
            let Some(BackendClient::Imap(client)) = self.storage.as_mut() else {
                unreachable!("checked above")
            };

            return client.cache_mailbox(mailbox, limit, since, until);
        }

        if let Some(client) = self.imap_fallback_client.as_mut() {
            return client.cache_mailbox(mailbox, limit, since, until);
        }

        bail!("this account keeps no IMAP cache: nothing to pull envelopes into")
    }

    /// Derives the terms the cached bodies of a mailbox carry, so that a
    /// search can narrow a candidate set, rank what it finds and name it.
    ///
    /// One half of the index: `download` runs it once the bodies are in.
    #[cfg(all(feature = "imap", backend))]
    pub fn index_mailbox(&mut self, mailbox: &str, limit: Option<u32>) -> Result<crate::imap::backend::TermReport> {
        if matches!(self.storage, Some(BackendClient::Imap(_))) {
            let Some(BackendClient::Imap(client)) = self.storage.as_mut() else {
                unreachable!("checked above")
            };

            return client.index_mailbox(mailbox, limit);
        }

        if let Some(client) = self.imap_fallback_client.as_mut() {
            return client.index_mailbox(mailbox, limit);
        }

        bail!("this account keeps no IMAP cache: nothing to derive terms from")
    }

    /// Adds a raw message to a mailbox with the given flags, which Gmail
    /// and Microsoft Graph do not implement. Returns the new message id,
    /// absent when an IMAP or JMAP server does not report it.
    pub fn add_message(
        &mut self,
        mailbox: &str,
        flags: &[Flag],
        raw: Vec<u8>,
    ) -> Result<Option<String>> {
        let mailbox = self.resolve_mailbox_id(mailbox)?;
        let mailbox = mailbox.as_str();
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.add_message(mailbox, flags, raw),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.add_message(mailbox, flags, raw),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => client.add_message(mailbox, flags, raw).map(Some),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => client.add_message(mailbox, flags, raw).map(Some),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => client.add_message(mailbox, flags, raw).map(Some),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => client
                .add_message(mailbox, flags, raw)
                .map(|staged| Some(staged.message_id)),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.add_message(mailbox, flags, raw).map(Some),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(_) => bail!("Microsoft Graph does not support adding messages"),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.add_message(mailbox, flags, raw),
            // NOTE: `storage_mut` bails first in a send-only build, so
            // this arm only keeps the match exhaustive over an empty enum.
            #[cfg(not(backend))]
            _ => bail!("No storage backend is configured for this account"),
        }
    }

    /// Copies messages between two mailboxes, returning how many landed.
    #[cfg(backend)]
    pub fn copy_messages(&mut self, from: &str, to: &str, ids: &[&str]) -> Result<usize> {
        let from = self.resolve_mailbox_id(from)?;
        let to = self.resolve_mailbox_id(to)?;
        let (from, to) = (from.as_str(), to.as_str());
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => client.copy_messages(from, to, ids),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => client.copy_messages(from, to, ids),
        }
    }

    /// Moves messages between two mailboxes, returning how many landed.
    #[cfg(backend)]
    pub fn move_messages(&mut self, from: &str, to: &str, ids: &[&str]) -> Result<usize> {
        let from = self.resolve_mailbox_id(from)?;
        let to = self.resolve_mailbox_id(to)?;
        let (from, to) = (from.as_str(), to.as_str());
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => client.move_messages(from, to, ids),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => client.move_messages(from, to, ids),
        }
    }

    /// The id of the mailbox the backend marks with `role`, `None` when it
    /// marks none.
    ///
    /// JMAP, Gmail and Graph carry roles, IMAP only the reserved `INBOX`
    /// until SPECIAL-USE is read, mbox the spool as `INBOX`, and Maildir,
    /// m2dir and pimdir none, the caller falling back on the
    /// `mailbox.alias.<role>` entry.
    #[cfg(backend)]
    pub fn role_mailbox_id(&mut self, role: &MailboxRole) -> Result<Option<String>> {
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(_) => {
                Ok((*role == MailboxRole::Inbox).then(|| String::from("INBOX")))
            }
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.role_mailbox_id(role),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.role_mailbox_id(role),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.role_mailbox_id(role),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.role_mailbox_id(role),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(_) => Ok(None),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(_) => Ok(None),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => Ok(client.role_mailbox_id(role)),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(_) => Ok(None),
        }
    }

    /// Permanently deletes messages from the trash.
    ///
    /// Returns whether they were really removed, an IMAP server without
    /// UIDPLUS only flagging them `\Deleted`.
    #[cfg(backend)]
    pub fn delete_messages(&mut self, mailbox: &str, ids: &[&str]) -> Result<bool> {
        match self.storage_mut()? {
            #[cfg(feature = "imap")]
            BackendClient::Imap(client) => client.delete_messages(mailbox, ids),
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.delete_messages(ids).map(|()| true),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.delete_messages(ids).map(|()| true),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.delete_messages(ids).map(|()| true),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.delete_messages(mailbox, ids),
            #[cfg(feature = "maildir")]
            BackendClient::Maildir(client) => client.delete_messages(mailbox, ids).map(|()| true),
            #[cfg(feature = "m2dir")]
            BackendClient::M2dir(client) => client.delete_messages(mailbox, ids).map(|()| true),
            #[cfg(feature = "mbox")]
            BackendClient::Mbox(client) => client.delete_messages(mailbox, ids).map(|()| true),
            #[cfg(feature = "pimdir")]
            BackendClient::Pimdir(client) => client.delete_messages(mailbox, ids).map(|()| true),
        }
    }

    /// Sends a raw message through the storage backend when it can send,
    /// and through the SMTP transport otherwise.
    ///
    /// `mailbox` is the sent mailbox, and `copy` asks for the message to
    /// be filed there. A backend may file that copy itself as part of the
    /// send and return `true`; most ignore both and return `false`, the
    /// copy being the caller's.
    #[cfg_attr(not(feature = "pimdir"), allow(unused_variables))]
    pub fn send_message(
        &mut self,
        mailbox: Option<&str>,
        raw: Vec<u8>,
        copy: bool,
    ) -> Result<bool> {
        #[cfg(feature = "feishu")]
        let mut native_send_error = None;
        match &mut self.storage {
            #[cfg(feature = "jmap")]
            Some(BackendClient::Jmap(client)) => return client.send_message(raw).map(|()| false),
            #[cfg(feature = "gmail")]
            Some(BackendClient::Gmail(client)) => return client.send_message(raw).map(|()| false),
            #[cfg(feature = "msgraph")]
            Some(BackendClient::Msgraph(client)) => {
                return client.send_message(raw).map(|()| false);
            }
            #[cfg(feature = "feishu")]
            Some(BackendClient::Feishu(client)) => match client.send_message(raw.clone()) {
                Ok(()) => return Ok(false),
                Err(err)
                    if self
                        .routing
                        .send
                        .contains(&crate::config::RouteSurface::Smtp)
                        && write_fallback_allowed(&err) =>
                {
                    native_send_error = Some(err);
                }
                Err(err) => return Err(err),
            },
            #[cfg(feature = "pimdir")]
            Some(BackendClient::Pimdir(client)) => {
                return client
                    .send_message(mailbox, raw, copy)
                    .map(|sent| sent.carried);
            }
            _ => {}
        }

        #[cfg(feature = "smtp")]
        if let Some(smtp) = self.smtp_client_mut()? {
            return match smtp.send_message(raw) {
                Ok(()) => Ok(false),
                Err(err) => {
                    match crate::link::smtp::classify_send(&err) {
                        // NOTE: the body was being read when it failed, so the
                        // server may have kept it. Saying "not sent" would be a
                        // guess, and the guess that sends a message twice.
                        crate::link::smtp::SendFailure::Ambiguous => Err(anyhow!(
                            "delivery failed during DATA: the message may already have been sent. \
                             Check the sent mailbox before sending it again."
                        )),
                        failure => Err(err.context(format!(
                            "delivery failed ({}); nothing was sent",
                            failure.as_str()
                        ))),
                    }
                }
            };
        }

        #[cfg(feature = "feishu")]
        if let Some(err) = native_send_error {
            return Err(err);
        }

        bail!(
            "No send-capable backend (JMAP/Gmail/Graph/Feishu/pimdir) or SMTP is configured for this account"
        )
    }

    /// Connects the SMTP transport on first use, `None` when none is
    /// configured.
    #[cfg(feature = "smtp")]
    fn smtp_client_mut(&mut self) -> Result<Option<&mut SmtpClient>> {
        if let SmtpTransport::Pending(_) = &self.smtp {
            let SmtpTransport::Pending(config) =
                mem::replace(&mut self.smtp, SmtpTransport::Absent)
            else {
                unreachable!()
            };
            self.smtp = SmtpTransport::Ready(SmtpClient::new(*config)?);
        }

        Ok(match &mut self.smtp {
            SmtpTransport::Ready(client) => Some(client),
            _ => None,
        })
    }

    /// Maps a human mailbox name onto the backend-native id every
    /// operation method expects.
    ///
    /// Identity where the name already is the id, and a cached listing
    /// where the backend mints an opaque one. Every dispatching method
    /// runs it first, so an adapter only ever receives ids.
    ///
    /// Idempotent, an already-resolved id passing through unchanged,
    /// which is what lets a caller compare a mailbox against the trash.
    pub fn resolve_mailbox_id(&mut self, mailbox: &str) -> Result<String> {
        match self.storage_mut()? {
            #[cfg(feature = "jmap")]
            BackendClient::Jmap(client) => client.resolve_mailbox_id(mailbox),
            #[cfg(feature = "gmail")]
            BackendClient::Gmail(client) => client.resolve_mailbox_id(mailbox),
            #[cfg(feature = "msgraph")]
            BackendClient::Msgraph(client) => client.resolve_mailbox_id(mailbox),
            #[cfg(feature = "feishu")]
            BackendClient::Feishu(client) => client.resolve_mailbox_id(mailbox),
            _ => Ok(mailbox.to_string()),
        }
    }

    #[cfg(all(feature = "feishu", feature = "imap"))]
    fn imap_fallback_mut(&mut self) -> Result<&mut ImapClient> {
        if self.imap_fallback_client.is_none() {
            let (config, search_context) = self
                .imap_fallback
                .take()
                .ok_or_else(|| anyhow!("Feishu IMAP fallback is not configured"))?;
            self.imap_fallback_client = Some(Box::new(ImapClient::new(config, search_context)?));
        }
        Ok(self.imap_fallback_client.as_deref_mut().unwrap())
    }

    fn storage_mut(&mut self) -> Result<&mut BackendClient> {
        self.storage
            .as_mut()
            .ok_or_else(|| anyhow!("No storage backend is configured for this account"))
    }
}

#[cfg(feature = "feishu")]
fn write_fallback_allowed(err: &anyhow::Error) -> bool {
    err.downcast_ref::<crate::adapter::AdapterError>()
        .is_some_and(crate::adapter::AdapterError::write_fallback_allowed)
}

#[cfg(all(feature = "feishu", feature = "imap"))]
fn read_fallback_allowed(err: &anyhow::Error) -> bool {
    err.downcast_ref::<crate::adapter::AdapterError>()
        .is_some_and(crate::adapter::AdapterError::read_fallback_allowed)
}

#[cfg(all(feature = "feishu", feature = "imap"))]
fn leave_reason(err: &anyhow::Error) -> crate::email::search::provenance::LeaveReason {
    use crate::email::search::provenance::LeaveReason;

    match err.downcast_ref::<crate::adapter::AdapterError>() {
        Some(err) if err.kind == crate::adapter::AdapterErrorKind::Unsupported => {
            LeaveReason::Unsupported
        }
        _ => LeaveReason::Refused,
    }
}

#[cfg(feature = "imap")]
fn with_default_date_order(query: Option<&SearchEmailsQuery>) -> SearchEmailsQuery {
    use crate::email::search::sort::query::{
        SearchEmailsSorter, SearchEmailsSorterKind, SearchEmailsSorterOrder,
    };

    let mut query = query.cloned().unwrap_or(SearchEmailsQuery {
        filter: None,
        sort: None,
    });
    if query.sort.as_ref().is_none_or(Vec::is_empty) {
        query.sort = Some(vec![SearchEmailsSorter(
            SearchEmailsSorterKind::Date,
            SearchEmailsSorterOrder::Descending,
        )]);
    }
    query
}

/// The page size the backends fall back to, mirrored here to size the prefix
/// a scoped search asks of each folder.
#[cfg(backend)]
const DEFAULT_SEARCH_PAGE_SIZE: u32 = 50;

/// One provenance for a search answered folder by folder.
///
/// A surface is named once, however many folders it answered; the flags are
/// ORed, one folder having asked the server making the answer a server-backed
/// one. Coverage and cache windows are dropped rather than taken from the
/// first folder: one folder's window is not the union's, and reporting it as
/// though it were would claim a coverage the answer does not have.
#[cfg(backend)]
fn merge_scope_provenance(
    provenances: Vec<(String, Option<SearchProvenance>)>,
) -> Option<SearchProvenance> {
    let mut surfaces: Vec<String> = Vec::new();
    let mut left = Vec::new();
    let mut cache_consulted = false;
    let mut server_asked = false;
    let mut answered_any = false;
    let mut pendings = Vec::new();

    for (folder, provenance) in provenances {
        let Some(provenance) = provenance else {
            continue;
        };
        answered_any = true;
        if !surfaces.contains(&provenance.answered_by) {
            surfaces.push(provenance.answered_by);
        }
        left.extend(provenance.left);
        cache_consulted |= provenance.cache_consulted;
        server_asked |= provenance.server_asked;
        if let Some(pending) = provenance.pending {
            pendings.push((folder, pending));
        }
    }

    if !answered_any {
        return None;
    }

    Some(SearchProvenance {
        answered_by: surfaces.join("+"),
        left,
        cache_consulted,
        server_asked,
        coverage: None,
        cache: None,
        pending: merge_scope_pending(pendings),
        stale: None,
        searched: None,
    })
}

/// The remainders of a scoped search, summed when several folders left one.
///
/// A single remainder is kept as it came, `--resume` continuing it as usual.
/// Several cannot share one search id, so the counts are summed and the prompt
/// names each folder's own resume command instead of offering one id that
/// would continue only part of the answer.
#[cfg(backend)]
fn merge_scope_pending(pendings: Vec<(String, BodyPending)>) -> Option<BodyPending> {
    let mut pendings = pendings.into_iter();
    let (first_folder, first) = pendings.next()?;
    let rest: Vec<(String, BodyPending)> = pendings.collect();
    if rest.is_empty() {
        return Some(first);
    }

    let mut merged = BodyPending {
        candidates: 0,
        answered: 0,
        to_fetch: 0,
        bytes: 0,
        est_seconds: 0,
        search_id: first.search_id.clone(),
        prompt: String::new(),
    };
    for (_folder, pending) in std::iter::once((first_folder, first)).chain(rest) {
        merged.candidates += pending.candidates;
        merged.answered += pending.answered;
        merged.to_fetch += pending.to_fetch;
        merged.bytes += pending.bytes;
        merged.est_seconds += pending.est_seconds;
    }
    // The remainders are keyed by their own query, so running the same search
    // again finds them: no id for the caller to carry back.
    merged.prompt =
        "Several folders left bodies unfetched; re-run the same search to continue them."
            .to_owned();

    Some(merged)
}

#[cfg(all(test, feature = "imap"))]
mod tests {
    use super::*;

    #[test]
    fn imap_queries_default_to_absolute_date_descending() {
        let query = with_default_date_order(None);
        let sorters = query.sort.unwrap();
        assert_eq!(sorters.len(), 1);
        assert_eq!(
            sorters[0].0,
            crate::email::search::sort::query::SearchEmailsSorterKind::Date
        );
        assert_eq!(
            sorters[0].1,
            crate::email::search::sort::query::SearchEmailsSorterOrder::Descending
        );
    }

    #[test]
    fn an_explicit_order_is_not_replaced() {
        use crate::email::search::sort::query::{
            SearchEmailsSorter, SearchEmailsSorterKind, SearchEmailsSorterOrder,
        };

        let query = SearchEmailsQuery {
            filter: None,
            sort: Some(vec![SearchEmailsSorter(
                SearchEmailsSorterKind::Subject,
                SearchEmailsSorterOrder::Ascending,
            )]),
        };
        assert_eq!(with_default_date_order(Some(&query)), query);
    }

    fn provenance(answered_by: &str, cache_consulted: bool, server_asked: bool) -> SearchProvenance {
        SearchProvenance {
            answered_by: answered_by.to_owned(),
            left: Vec::new(),
            cache_consulted,
            server_asked,
            coverage: None,
            cache: None,
            pending: None,
            stale: None,
            searched: None,
        }
    }

    fn pending(search_id: &str, to_fetch: u32, bytes: u64) -> BodyPending {
        BodyPending {
            candidates: to_fetch + 1,
            answered: 1,
            to_fetch,
            bytes,
            est_seconds: 1,
            search_id: search_id.to_owned(),
            prompt: String::new(),
        }
    }

    #[test]
    fn a_scoped_answer_names_each_surface_once_and_claims_no_union_coverage() {
        use crate::email::search::provenance::Coverage;

        let mut cached = provenance("local", true, false);
        cached.coverage = Some(Coverage {
            since: None,
            until: None,
            at: None,
        });
        cached.cache = None;
        let merged = merge_scope_provenance(vec![
            ("INBOX".into(), Some(cached)),
            ("已发送".into(), Some(provenance("local", true, true))),
        ])
        .unwrap();

        assert_eq!(merged.answered_by, "local");
        assert!(merged.cache_consulted);
        assert!(merged.server_asked);
        assert!(merged.coverage.is_none());
        assert!(merged.cache.is_none());
        assert!(merged.pending.is_none());
    }

    #[test]
    fn a_scoped_answer_with_no_provenance_stays_none() {
        assert!(merge_scope_provenance(vec![("INBOX".into(), None)]).is_none());
    }

    #[test]
    fn one_folder_remainder_is_kept_as_it_came() {
        let merged = merge_scope_pending(vec![("INBOX".into(), pending("abc", 3, 30))]).unwrap();
        assert_eq!(merged.search_id, "abc");
        assert_eq!(merged.to_fetch, 3);
        assert_eq!(merged.bytes, 30);
        assert!(merged.prompt.is_empty());
    }

    #[test]
    fn several_folders_remainders_are_summed_and_ask_for_a_rerun() {
        let merged = merge_scope_pending(vec![
            ("INBOX".into(), pending("abc", 3, 30)),
            ("已发送".into(), pending("def", 5, 50)),
        ])
        .unwrap();

        assert_eq!(merged.candidates, 10);
        assert_eq!(merged.answered, 2);
        assert_eq!(merged.to_fetch, 8);
        assert_eq!(merged.bytes, 80);
        assert_eq!(merged.est_seconds, 2);
        assert!(merged.prompt.contains("re-run the same search"));
    }
}

/// Picks the account's storage backend: the first configured one
/// `--backend` allows, local before network.
#[cfg_attr(
    not(any(
        feature = "maildir",
        feature = "m2dir",
        feature = "mbox",
        feature = "pimdir",
        feature = "jmap",
        feature = "gmail",
        feature = "msgraph",
        feature = "imap"
    )),
    allow(unused_variables)
)]
fn select_storage(
    account_config: &mut AccountConfig,
    backend: Backend,
) -> Result<Option<BackendClient>> {
    #[cfg(feature = "maildir")]
    if backend.allows_maildir()
        && let Some(config) = account_config.maildir.take()
    {
        return Ok(Some(BackendClient::Maildir(Box::new(MaildirClient::new(
            config,
        )))));
    }

    #[cfg(feature = "m2dir")]
    if backend.allows_m2dir()
        && let Some(config) = account_config.m2dir.take()
    {
        return Ok(Some(BackendClient::M2dir(Box::new(M2dirClient::new(
            config,
        )))));
    }

    #[cfg(feature = "mbox")]
    if backend.allows_mbox()
        && let Some(config) = account_config.mbox.take()
    {
        return Ok(Some(BackendClient::Mbox(Box::new(MboxClient::new(config)))));
    }

    #[cfg(feature = "pimdir")]
    if backend.allows_pimdir()
        && let Some(config) = account_config.pimdir.take()
    {
        return Ok(Some(BackendClient::Pimdir(Box::new(PimdirClient::new(
            config,
        )?))));
    }

    #[cfg(feature = "feishu")]
    if backend.allows_feishu()
        && let Some(config) = account_config.feishu.take()
    {
        return Ok(Some(BackendClient::Feishu(Box::new(FeishuClient::new(
            config,
        )?))));
    }

    #[cfg(feature = "jmap")]
    if backend.allows_jmap()
        && let Some(config) = account_config.jmap.take()
    {
        return Ok(Some(BackendClient::Jmap(Box::new(JmapClient::new(
            config,
        )?))));
    }

    #[cfg(feature = "gmail")]
    if backend.allows_gmail()
        && let Some(config) = account_config.gmail.take()
    {
        return Ok(Some(BackendClient::Gmail(Box::new(GmailClient::new(
            config,
        )?))));
    }

    #[cfg(feature = "msgraph")]
    if backend.allows_msgraph()
        && let Some(config) = account_config.msgraph.take()
    {
        return Ok(Some(BackendClient::Msgraph(Box::new(MsgraphClient::new(
            config,
        )?))));
    }

    #[cfg(feature = "imap")]
    if backend.allows_imap() {
        let search_context = crate::config::search_context_of(account_config);
        if let Some(config) = account_config.imap.take() {
            // NOTE: taken before the account config is consumed, and armed here
            // rather than only in `build_imap_client`: `search` reaches the IMAP
            // client through this function, so arming it there alone left the
            // automaton never opened on the one command that reads it.
            let sam_config = account_config.sam.clone();
            let mut client = ImapClient::new(config, search_context)?;

            if sam_config.enabled()
                && let Some(dir) = client
                    .cache_path()
                    .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
            {
                let key = client.cache_account().to_owned();

                client.sam_pending = Some((crate::imap::sam::sam_dir(&dir, &key), sam_config));
            }

            return Ok(Some(BackendClient::Imap(Box::new(client))));
        }
    }

    Ok(None)
}
