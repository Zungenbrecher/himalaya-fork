//! # IMAP client
//!
//! The wrapper around io-imap's blocking client every IMAP-specific
//! subcommand receives.
//!
//! The dispatch layer opens the session up front and hands the ready
//! wrapper down, the merged [`Account`] riding along as a sibling
//! argument.
//!
//! Every IMAP command is issued through this wrapper, so it is also where
//! each one is timed and recounted into the cost channel: see
//! [`super::round_trip`], which forwards the whole command surface.

use std::{
    ops::{Deref, DerefMut},
    path::PathBuf,
};

use anyhow::{Result, anyhow};
use io_imap::{
    client::{
        ImapClientStd as Inner, ImapClientStdConnectOptions, ImapMailboxWatchStream,
        ImapMailboxWatchStreamOptions, default_port,
    },
    has_imap_capability,
    session::ImapSessionOpenOptions,
    types::response::Capability,
};
use io_sasl::mechanism::Sasl;
use pimalaya_config::secret::SecretResolver;
use url::Url;

use crate::{
    account::context::Account,
    config::{AccountConfig, Config, ImapConfig, ProxyConfig, SearchContext, parse_server},
    email::search::{
        plan::BodyFetchPlan,
        provenance::{BodyPending, SearchProvenance},
    },
    imap::{
        backend::{TERM_CEILING, TermReport, ThreadReport},
        cache::ImapCache,
        id::resolve_auto_id_params,
    },
};

/// A live IMAP session, its capabilities and the sort fallback policy.
pub struct ImapClient {
    inner: Inner,
    capabilities: Vec<Capability<'static>>,
    sort_fallback: Option<bool>,
    /// How many messages of a mailbox may hold a token and still make it a
    /// term, `imap.cache.terms-ceiling` when the account names one.
    terms_ceiling: u32,
    /// The local cache of this account, `None` when it is not configured or
    /// the file cannot be opened — every search then takes the server path,
    /// which is always correct and only slower.
    cache: Option<ImapCache>,
    /// The key the cache files this account's rows under, kept beside it so a
    /// cached read needs no configuration pass.
    cache_account: String,
    /// The file that key names, kept so the cache can be dropped whole.
    cache_file: Option<PathBuf>,
    /// The run this client is working for, `None` when it is not one a claim
    /// tracks. Every batch it writes moves the job's cursor forward.
    pub(crate) job_id: Option<i64>,
    /// The suffix-automaton blocks over the newest bodies, `None` when the
    /// account declares no `sam` block or its directory cannot be opened.
    ///
    /// Read on first use rather than at build time: the blocks are hundreds of
    /// megabytes, and a command that never matches text would pay seconds of
    /// disk for every socket it opens.
    pub(crate) sam: Option<crate::imap::sam::SamStore>,
    /// The automaton's directory and budget, kept so [`Self::sam_store`] can open
    /// it the first time a search needs it.
    pub(crate) sam_pending: Option<(PathBuf, crate::imap::sam::SamConfig)>,
    /// What this run already knows about the folders it is about to ask.
    ///
    /// A resident process probes every folder of an account across several
    /// connections and hands the answers here, so a command that would have
    /// probed thirty folders in sequence finds all thirty already answered. The
    /// map belongs to one call: it is cleared before the next, because a probe
    /// result is an answer about an instant, not a standing fact.
    pub(crate) probes: std::collections::HashMap<String, crate::imap::backend::Probe>,
    /// The surfaces this account's searches are answered over, expanded from
    /// its provider preset when it names one.
    pub(crate) search_context: SearchContext,
    /// The pull span: how far back a cache pull reaches,
    /// `imap.cache.pull` in days, `None` leaving a pull unbounded.
    pub(crate) cache_pull_days: Option<u32>,
    /// What the last search answered with: the surface, what it covered and
    /// what was left unasked, read back by the command that prints the page.
    pub(crate) last_search: Option<SearchProvenance>,
    /// How the current body search may spend its fetch, set by the caller
    /// before `search_envelopes` runs.
    pub(crate) body_fetch_plan: BodyFetchPlan,
    /// What the last body search left unfetched, folded into the provenance
    /// by `search_envelopes` rather than returned as an error.
    pub(crate) last_pending: Option<BodyPending>,
    /// The mailbox the last `SELECT` left open, which is the one every command
    /// after it speaks inside, and what the round-trip forwards report their
    /// own cost against.
    pub(crate) selected: Option<String>,
    /// What the last mailbox scan cost: how many messages it left as
    /// candidates, how many it looked at, and the window it walked.
    pub(crate) last_work: FolderWork,
}

/// What scanning one mailbox cost.
#[derive(Clone, Debug, Default)]
pub(crate) struct FolderWork {
    pub available: u32,
    pub scanned: u32,
    pub since: Option<chrono::DateTime<chrono::FixedOffset>>,
    pub until: Option<chrono::DateTime<chrono::FixedOffset>>,
}

impl ImapClient {
    /// Builds the index of the folders named: the terms their bodies carry,
    /// then the conversations the account's headers form.
    ///
    /// One entry point because the index is one thing. A caller that built
    /// half of it would get a search that narrows and ranks but cannot name a
    /// thread, and nothing about a caller says which half it wanted.
    pub fn build_index(&mut self, folders: &[String], limit: Option<u32>) -> Result<IndexReport> {
        let mut terms = Vec::with_capacity(folders.len());

        for folder in folders {
            terms.push(self.index_mailbox(folder, limit)?);
        }

        let threads = self.index_threads()?;

        Ok(IndexReport { terms, threads })
    }

    /// Rebuilds the index over the folders named, fetching nothing.
    ///
    /// The backfill a cache older than the index needs. Same report as
    /// `build_index`, because it is the same index: only the bodies' origin
    /// differs — already held here, freshly pulled there.
    pub fn rebuild_index(&mut self, folders: &[String]) -> Result<IndexReport> {
        let mut terms = Vec::with_capacity(folders.len());

        for folder in folders {
            terms.push(self.index_held_bodies(folder)?);
        }

        let threads = self.index_threads()?;

        Ok(IndexReport { terms, threads })
    }

    /// Builds the index over the folders named by fetching each body once and
    /// keeping none of them.
    ///
    /// The half of `download` that a cache without bodies still needs: the
    /// index covers the whole pull window while the disk holds envelopes alone.
    pub fn stream_index(&mut self, folders: &[String]) -> Result<IndexReport> {
        let mut terms = Vec::with_capacity(folders.len());

        for folder in folders {
            terms.push(self.index_streaming(folder)?);
        }

        let threads = self.index_threads()?;

        Ok(IndexReport { terms, threads })
    }

    /// Keeps a body the account had to be asked for, so the next read of the
    /// same message is local. A cache that cannot take it is not an error:
    /// the body was fetched, which is what the caller wanted.
    #[cfg(backend)]
    pub(crate) fn keep_raw(&self, mailbox: &str, uid: u32, raw: &[u8]) -> bool {
        let Some(cache) = self.cache.as_ref() else {
            return false;
        };
        let Some(state) = cache.mailbox_state(super::backend::CACHE_ACCOUNT, mailbox) else {
            return false;
        };

        cache
            .write_raw(
                super::backend::CACHE_ACCOUNT,
                mailbox,
                state.uidvalidity,
                uid,
                raw,
            )
            .is_some()
    }

    /// Reads one message's raw bytes out of the cache alone.
    ///
    /// `None` when no cache holds them — the caller then asks the server,
    /// which is always correct and only slower. What comes back is the body
    /// as it was cached, the caller saying as of when.
    #[cfg(backend)]
    pub(crate) fn cached_raw(&self, mailbox: &str, uid: u32) -> Option<(Vec<u8>, chrono::DateTime<chrono::Utc>)> {
        let cache = self.cache.as_ref()?;
        let mailbox = cache
            .canonical_mailbox(super::backend::CACHE_ACCOUNT, mailbox)?
            .to_owned();
        let mailbox = mailbox.as_str();

        let state = cache.mailbox_state(super::backend::CACHE_ACCOUNT, mailbox)?;

        let raw = cache.read_raw_body(super::backend::CACHE_ACCOUNT, mailbox, state.uidvalidity, uid)?;

        Some((raw, chrono::Utc::now()))
    }

    /// Reads a mailbox's page out of the cache alone, no server involved.
    ///
    /// `None` when the account keeps no cache, or the cache holds no state
    /// for the mailbox — a caller then takes the server path, which is
    /// always correct and only slower. What comes back is a snapshot: the
    /// coverage says as of when, and the caller reports that rather than
    /// presenting it as the account's present state.
    #[cfg(backend)]
    pub(crate) fn cached_envelopes(
        &self,
        mailbox: &str,
        page: Option<u32>,
        page_size: Option<u32>,
    ) -> Option<(Vec<crate::email::envelope::Envelope>, chrono::DateTime<chrono::Utc>)> {
        let cache = self.cache.as_ref()?;

        // NOTE: the cache files every account's rows under the empty account
        // key — the file name is what keeps accounts apart — so a read looks
        // the rows up under that, not under `cache_account`. The name is
        // resolved against what the cache filed first: a caller naming the
        // role (`inbox`) would otherwise miss what is stored as `INBOX`.
        let mailbox = cache
            .canonical_mailbox(super::backend::CACHE_ACCOUNT, mailbox)?
            .to_owned();
        let mailbox = mailbox.as_str();

        let state = cache.mailbox_state(super::backend::CACHE_ACCOUNT, mailbox)?;
        // NOTE: the rows are read without their bodies. A listing shows a
        // subject and a date, and the body beside them is tens of kilobytes per
        // message — a mailbox of thousands cost tens of seconds of disk to
        // render three lines, which is what this path spent before it stopped
        // asking for what it did not read.
        let rows = cache.read_envelopes_without_bodies(
            super::backend::CACHE_ACCOUNT,
            mailbox,
            state.uidvalidity,
        );

        let mut envelopes: Vec<_> = rows.into_iter().map(|row| row.envelope).collect();
        envelopes.sort_by(|left, right| right.date.cmp(&left.date));

        let page_size = page_size.unwrap_or(25) as usize;
        let page = page.unwrap_or(1).max(1) as usize;
        let start = (page - 1).saturating_mul(page_size);

        let page: Vec<_> = envelopes.into_iter().skip(start).take(page_size).collect();

        let as_of = chrono::Utc::now();
        Some((page, as_of))
    }

    /// Opens the connection and authenticates, caching the capabilities
    /// the handshake reported.
    pub fn new(config: ImapConfig, search_context: SearchContext) -> Result<Self> {
        let sort_fallback = config.sort.fallback;
        let terms_ceiling = cache_terms_ceiling(&config);
        let cache = open_cache(&config);
        let cache_pull_days = config.cache.pull_days();
        let cache_key = cache_account(&config);
        let cache_file = cache_dir(&config).map(|dir| {
            dir.join(format!("{}.sqlite3", crate::imap::cache::sanitize(&cache_key)))
        });
        let tls = config.tls.into_tls(config.alpn);
        let auto_id = resolve_auto_id_params(&config.id)?;
        let server = parse_imap_server(&config.server)?;
        let mut resolver = SecretResolver::new();
        let sasl: Option<Sasl> = match config.sasl {
            // NOTE: a `unix://` sirup socket greets with PREAUTH, so the
            // session is already authenticated and no SASL is negotiated.
            Some(_) if server.scheme() == "unix" => None,
            Some(cfg) => {
                let host = server
                    .host_str()
                    .ok_or_else(|| anyhow!("Cannot derive host from IMAP server `{server}`"))?;
                // NOTE: url knows no imap default port, so the fallback is
                // the same scheme default io-imap connects with.
                let port = server.port().unwrap_or(default_port(server.scheme()));
                Some(cfg.try_into_sasl(host, port, &mut resolver)?)
            }
            None => None,
        };
        let opts = ImapClientStdConnectOptions {
            tls,
            proxy: ProxyConfig::resolve(config.proxy, &mut resolver)?,
            sasl,
            session: ImapSessionOpenOptions {
                starttls: config.starttls,
                auto_id,
                sasl_ir: config.sasl_ir,
            },
        };
        let (inner, capabilities) = Inner::connect(&server, opts)?;
        Ok(Self {
            inner,
            capabilities,
            sort_fallback,
            terms_ceiling,
            cache,
            cache_account: cache_key,
            cache_file,
            job_id: None,
            sam: None,
            sam_pending: None,
            probes: std::collections::HashMap::new(),
            search_context,
            cache_pull_days,
            last_search: None,
            body_fetch_plan: BodyFetchPlan::default(),
            last_pending: None,
            selected: None,
            last_work: FolderWork::default(),
        })
    }

    /// Consumes the client into a mailbox watcher.
    ///
    /// The watcher holds this connection for the rest of its life: RFC 2177
    /// forbids any other command while an `IDLE` is outstanding, so what a
    /// caller gets back is a stream of events and no way to ask anything else.
    /// A folder watched is a connection spent, which is what the configuration's
    /// `watch` list is counting.
    ///
    /// `poll` is left unset: a server advertising `IDLE` is better asked to
    /// speak first, and io-imap re-reads on its own for one that does not.
    pub fn into_watch(
        self,
        mailbox: &str,
        shutdown_poll: std::time::Duration,
        idle_timeout: Option<std::time::Duration>,
    ) -> Result<ImapMailboxWatchStream> {
        let mbox: io_imap::types::mailbox::Mailbox<'static> =
            mailbox.to_owned().try_into().map_err(|_| {
                anyhow!("Invalid IMAP mailbox `{mailbox}`")
            })?;

        let opts = ImapMailboxWatchStreamOptions {
            shutdown_poll,
            idle_timeout,
            poll: None,
        };

        self.inner
            .watch_mailbox(mbox, &self.capabilities, opts)
            .map_err(|err| anyhow!("cannot watch `{mailbox}`: {err}"))
    }

    /// Hands over what a resident process already learned about these folders.
    ///
    /// The answers are used before any network call and cleared by the next
    /// run: a probe says what a folder held at an instant, so the map is a
    /// shortcut for this call alone, never a standing fact about the account.
    pub fn set_probes(
        &mut self,
        probes: std::collections::HashMap<String, crate::imap::backend::Probe>,
    ) {
        self.probes = probes;
    }

    /// The automaton's budget, whether or not its blocks are loaded.
    ///
    /// Asked before anything is read off disk: a command that only wants to know
    /// whether an account declares an automaton should not pay hundreds of
    /// megabytes to find out.
    pub fn sam_config(&self) -> Option<crate::imap::sam::SamConfig> {
        self.sam
            .as_ref()
            .map(|store| store.config())
            .or_else(|| self.sam_pending.as_ref().map(|(_, config)| config.clone()))
    }

    /// Whether the session still answers.
    ///
    /// One `NOOP`, which is a round-trip and nothing else: a server that has
    /// closed the session refuses it, and a server that has not answers. Sent
    /// only when a cell has gone idle — proving a connection that was just used
    /// would spend on every command the round-trip this exists to save.
    pub fn is_alive(&mut self) -> bool {
        match self.raw(b"a0 NOOP\r\n") {
            Ok(_) => true,
            Err(err) => {
                let mechanism = crate::imap::link::classify(&err);
                crate::diag::cost!(
                    "op=noop alive=false mechanism={} retryable={}",
                    mechanism.as_str(),
                    mechanism.retryable(),
                );
                false
            }
        }
    }

    /// The automaton, read the first time something needs it.
    ///
    /// The blocks hold hundreds of megabytes of indexed text. Reading them when
    /// a client is built makes every command pay for a search it may never run;
    /// reading them here makes only the search pay, and a command that never
    /// matches text pays nothing at all.
    pub fn sam_store(&mut self) -> Option<&mut crate::imap::sam::SamStore> {
        if self.sam.is_none()
            && let Some((dir, config)) = self.sam_pending.take()
        {
            match crate::imap::sam::SamStore::open(&dir, config) {
                Ok(store) => self.sam = Some(store),
                Err(err) => eprintln!("sam: opening {:?} failed: {err:#}", dir),
            }
        }

        self.sam.as_mut()
    }

    /// What the last search answered with, `None` before the first one.
    pub fn search_provenance(&self) -> Option<SearchProvenance> {
        self.last_search.clone()
    }

    /// Sets what the next body search may spend on fetching bodies, and
    /// which pending search it continues. The plan applies to the next
    /// search only: a caller that sets none gets the default budget.
    pub fn set_body_fetch_plan(&mut self, plan: BodyFetchPlan) {
        self.body_fetch_plan = plan;
    }

    /// The account's local cache, `None` when it is not configured.
    ///
    /// Read-only: a search only ever reads it, the populating being the
    /// job of its own command.
    pub fn cache(&self) -> Option<&ImapCache> {
        self.cache.as_ref()
    }

    /// The file this account's cache lives in, `None` when the account has no
    /// cache or the file could not be opened.
    ///
    /// Kept beside the cache it names so a caller that reports on a run — the
    /// progress window `status` reads — needs no configuration pass of its own.
    pub fn cache_path(&self) -> Option<&std::path::Path> {
        self.cache_file.as_deref()
    }

    /// The key the cache files this account's rows under.
    pub fn cache_account(&self) -> &str {
        &self.cache_account
    }

    /// Drops this account's suffix-automaton blocks.
    ///
    /// A block is derived text over the bodies the cache held when it was
    /// written, and carries a date range rather than a per-message proof:
    /// nothing inside it can tell a block that still describes the mail from
    /// one that describes mail the cache no longer holds. A recovery therefore
    /// drops the blocks whole, and the next pull rebuilds the window it covers.
    pub fn clear_sam_blocks(&mut self) -> Result<()> {
        // NOTE: hold no handle while the directory goes, because an open file
        // cannot be removed on Windows.
        self.sam = None;

        let Some(dir) = self
            .cache_path()
            .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
        else {
            return Ok(());
        };

        // NOTE: the claim goes with the blocks. A claim over text no block holds
        // is a count nothing can check, and `status` would print it as if the
        // automaton still answered.
        if let Some(cache) = self.cache.as_ref() {
            cache.drop_claim(
                super::backend::CACHE_ACCOUNT,
                "",
                crate::imap::cache::STRUCTURE_SAM,
            );
        }

        match std::fs::remove_dir_all(crate::imap::sam::sam_dir(&dir, &self.cache_account)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Ties this client to the run whose cursor every batch moves, `None` when
    /// the work is not one a claim tracks.
    pub fn set_job(&mut self, job: Option<i64>) {
        self.job_id = job;
    }

    /// Whether to sort client-side with SEARCH and FETCH rather than
    /// issue a server `SORT`.
    ///
    /// `imap.sort.fallback` decides when it is set, and the absence of
    /// the SORT capability otherwise.
    pub fn sort_fallback(&self) -> bool {
        self.sort_fallback
            .unwrap_or_else(|| !has_imap_capability!(self.capabilities, Sort(_)))
    }

    /// How many messages of a mailbox may hold a token and still make it a
    /// term, the account's `imap.cache.terms-ceiling` or the default it
    /// leaves unset.
    pub fn terms_ceiling(&self) -> u32 {
        self.terms_ceiling
    }

    /// Whether the server advertised RFC 4315 UIDPLUS.
    ///
    /// With it, `COPY` and `MOVE` return an authoritative `COPYUID` whose
    /// absence means nothing was affected, so a count can be trusted.
    /// Without it there is no such feedback.
    pub fn supports_uidplus(&self) -> bool {
        has_imap_capability!(self.capabilities, UidPlus)
    }

    /// Whether the server advertised RFC 6851 MOVE.
    pub fn supports_move(&self) -> bool {
        has_imap_capability!(self.capabilities, Move)
    }
}

/// Parses an IMAP server string into a URL.
///
/// A full `imap://` or `imaps://` URL, a bare authority or host taking
/// `imaps://`, or a `unix://` socket for a local proxy such as sirup.
/// Any other scheme is rejected.
pub fn parse_imap_server(server: &str) -> Result<Url> {
    parse_server(server, "imaps", &["imap", "imaps", "unix"])
}

/// Opens the account's cache when `imap.cache.enabled` is on.
///
/// The file is named after the server **and** the account, because two
/// accounts behind one server are two mailboxes and a server URL alone does
/// not tell them apart. The password is not part of the name: a `Secret`
/// renders as a placeholder, but a file name should not rest on that
/// staying true.
///
/// Returns `None` for an account that does not opt in, and for one whose
/// file cannot be opened. The caller then takes the server path, which is
/// always correct and only slower.
fn open_cache(config: &ImapConfig) -> Option<ImapCache> {
    if !config.cache.enabled {
        return None;
    }

    let cache = ImapCache::open(&cache_dir(config)?, &cache_account(config))?;

    // The body a span left behind is dropped here rather than by a job: the
    // cache is being read, and a cache nobody reads is a cache nobody prunes.
    //
    // NOTE: the pass reports itself into the cost channel — what the scan
    // judged each body by and how many it dropped — so the caller has nothing
    // left to log.
    if let Some(days) = config.cache.retention_days() {
        cache.prune_bodies(&cache_account(config), days, config.cache.pull_days());
    }

    Some(cache)
}

/// The ceiling a token's count in a mailbox may reach and still be a term:
/// [`TERM_CEILING`] unless the account names another.
fn cache_terms_ceiling(config: &ImapConfig) -> u32 {
    config.cache.terms_ceiling.unwrap_or(TERM_CEILING)
}

/// The directory the account's cache lives in.
pub(crate) fn cache_dir(config: &ImapConfig) -> Option<PathBuf> {
    match config.cache.dir.as_deref() {
        Some(dir) => Some(PathBuf::from(dir)),
        None => Some(dirs::cache_dir()?.join("himalaya").join("imap")),
    }
}

/// The key the account's cache and vector files are named after.
pub(crate) fn cache_account(config: &ImapConfig) -> String {
    match config.sasl.as_ref().and_then(|sasl| sasl.username()) {
        Some(username) => format!("{}|{username}", config.server),
        None => config.server.clone(),
    }
}

impl Deref for ImapClient {
    type Target = Inner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for ImapClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// Opens the IMAP session of an already-resolved account, returning it
/// beside the merged [`Account`].
///
/// Bails when the account declares no `[imap]` block.
pub fn build_imap_client(
    config: Config,
    name: String,
    mut account_config: AccountConfig,
) -> Result<(Account, ImapClient)> {
    let imap_config = account_config
        .imap
        .take()
        .ok_or_else(|| anyhow!("IMAP config is missing for account `{name}`"))?;
    let search_context = crate::config::search_context_of(&account_config);
    if let Some(provider) = &search_context.provider {
        crate::diag::cost!(
            "op=provider preset={} surfaces={}: the account's provider expanded to its surfaces",
            crate::diag::quoted(provider),
            search_context.surfaces.len(),
        );
    }
    // NOTE: taken before the account config is consumed, because a store that
    // lives beside the cache needs the directory only the client knows.
    let sam_config = account_config.sam.clone();

    let account = Account::from(config).merge(Account::from(account_config));
    let mut client = ImapClient::new(imap_config, search_context)?;

    // NOTE: a store that will not open is left absent rather than failing the
    // account: the automaton is an accelerator, and the trigram index under it
    // still answers. Zero blocks turns it off outright, which is how an account
    // opts out without touching the code.
    if sam_config.enabled()
        && let Some(dir) = client
            .cache_path()
            .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
    {
        let key = client.cache_account().to_owned();

        // NOTE: the blocks are not read here. A command that never matches text
        // would pay hundreds of megabytes of disk for every socket it opens,
        // which is seconds — more than the connection costs. [`ImapClient::sam_store`]
        // opens them the first time a search asks.
        client.sam_pending = Some((
            crate::imap::sam::sam_dir(&dir, &key),
            sam_config,
        ));
        eprintln!("sam: blocks to open at {:?}", client.sam_pending.as_ref().map(|(d, _)| d));
    } else {
        eprintln!(
            "sam: not armed: enabled={} cache_path={:?}",
            sam_config.enabled(),
            client.cache_path()
        );
    }

    Ok((account, client))
}

/// What building the index did: one report per folder's terms, and the
/// account's conversations.
///
/// A report of the whole rather than of its passes, because the index is one
/// thing to a caller: what it wants to know is how much of the account a
/// search can now answer from, not which two passes got there.
#[derive(Debug, serde::Serialize)]
pub struct IndexReport {
    /// The terms pass, one report per folder it read.
    pub terms: Vec<TermReport>,
    /// The conversations the cached headers form.
    pub threads: ThreadReport,
}

impl std::fmt::Display for IndexReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let read: u32 = self.terms.iter().map(|report| report.indexed).sum();
        let bulk: u32 = self.terms.iter().map(|report| report.bulk_skipped).sum();
        let no_raw: u32 = self.terms.iter().map(|report| report.no_raw).sum();
        let unparsable: u32 = self.terms.iter().map(|report| report.unparsable).sum();
        let terms: u32 = self.terms.iter().map(|report| report.terms).sum();
        let distinct: u32 = self.terms.iter().map(|report| report.distinct_terms).sum();

        write!(
            f,
            "index: {} folder(s), {read} message(s) read, {bulk} skipped bulk, \
             {no_raw} without a body, {unparsable} unreadable, \
             {terms} term(s) over {distinct} distinct, {} message(s) placed in {} thread(s)",
            self.terms.len(),
            self.threads.messages,
            self.threads.threads
        )
    }
}
