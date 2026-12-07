//! # Login
//!
//! The resident client: one process that keeps every account's cache current
//! and tells a consumer what arrived.
//!
//! `login` starts that process and returns once it answers. What it leaves
//! behind holds a connection per watched folder, sweeps the folders no watcher
//! sits on at the account's interval, and records an event for each message that
//! arrives in a folder the configuration asked to be told about.
//!
//! There is no daemon behind this: the process exists because someone ran
//! `login`, it ends through `shutdown`, and with none running there is no port,
//! no file and no process to ask.

use std::{
    fs::File,
    path::PathBuf,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use io_imap::watch::ImapMailboxWatchEvent;
use pimalaya_cli::printer::{Message, Printer};
use pimalaya_config::toml::TomlConfig;

use crate::{
    config::Config,
    diag,
    imap::{
        backend::{CACHE_ACCOUNT, Probe},
        client::{ImapClient, build_imap_client},
    },
    shared::{
        events::{Event, EventStore, MAIL_NEW},
        progress::{self, ProgressServer},
        pool::Pool,
    },
};

/// The task name a login publishes itself under.
pub const TASK: &str = "login";

/// How often a folder no watcher sits on is swept, when the account names no
/// `imap.interval`.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);

/// How long a login waits for the process it started to publish itself.
///
/// Publishing is the first thing `serve` does after opening the event log, so
/// the normal wait is a few hundred milliseconds. The ceiling only covers a
/// start that never gets there, which is reported with the log path.
const READY_TIMEOUT: Duration = Duration::from_secs(20);

/// How long an `IDLE` is held before it is re-issued.
///
/// RFC 2177 advises re-issuing at least every 29 minutes, which is the window a
/// server's inactivity timeout is measured in. One minute short of it leaves the
/// re-issue itself room.
const IDLE_WINDOW: Duration = Duration::from_secs(28 * 60);

/// How long the watcher's worker may sit in a read before it looks at the
/// shutdown flag again.
const WATCH_POLL: Duration = Duration::from_secs(5);

/// How long a sweep waits after being provoked before it sweeps again.
///
/// A watcher that sees a burst of arrivals provokes once per message; without a
/// floor the process would sweep the account once per message.
const PROVOKE_FLOOR: Duration = Duration::from_secs(3);

/// Start the resident client, or report the one already running.
#[derive(Debug, Parser)]
pub struct LoginCommand {
    /// Run the process in the foreground, which `login` does for itself.
    ///
    /// Hidden because it is not a mode a person picks: the command that
    /// detaches is the same binary, and this is the flag it passes to the child
    /// so the child serves instead of starting another.
    #[arg(long, hide = true)]
    pub run: bool,
}

impl LoginCommand {
    pub fn execute(
        self,
        printer: &mut impl Printer,
        config_paths: &[PathBuf],
        account_name: Option<&str>,
    ) -> Result<()> {
        if self.run {
            serve(config_paths)
        } else {
            start(printer, config_paths, account_name)
        }
    }
}

/// Starts the process, waits until it answers, and reports it.
///
/// Idempotent on purpose: a caller may begin every task with `login` instead of
/// asking first, and the second call answers the first process rather than
/// starting a second one.
fn start(
    printer: &mut impl Printer,
    config_paths: &[PathBuf],
    account_name: Option<&str>,
) -> Result<()> {
    if let Some(state) = progress::read_state()
        && state.task == TASK
    {
        printer.out(Message::new(format!(
            "already logged in, pid {} on port {}",
            state.pid, state.port
        )))?;
        return Ok(());
    }

    let exe = std::env::current_exe().context("cannot locate the running binary")?;
    let log = log_path();

    if let Some(dir) = log.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("cannot create the log directory {}", dir.display()))?;
    }

    let output = File::create(&log)
        .with_context(|| format!("cannot open the login log at {}", log.display()))?;
    let errors = output
        .try_clone()
        .with_context(|| format!("cannot duplicate the login log at {}", log.display()))?;

    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("login").arg("--run");
    for path in config_paths {
        cmd.arg("-c").arg(path);
    }
    if let Some(name) = account_name {
        cmd.arg("-a").arg(name);
    }
    // NOTE: stdin 显式置空。子进程别的都重定向了，只有 stdin 会继承父进程 ——
    // 在管道里，一个活着的 daemon 因此能一直握着那条管的读端，让调用方永远等
    // 不到结束。
    cmd.stdin(std::process::Stdio::null())
        .stdout(output)
        .stderr(errors);

    // NOTE: a detached process has no console, so both streams are already a
    // file by the time it starts. On Windows the detach is also what keeps the
    // process alive once this one returns.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    // NOTE: 子进程只该继承我们特意给它的那个日志文件。调用方的 stdout 可能是
    // 一条管道（`himalaya login | tail`），写端此刻在我们手里、默认可继承；要是
    // 被那个活得比我们久的进程继承，管道的读者就永远等不到结束信号。先把我们
    // 自己的标准流标成不可继承，派生完再恢复——子进程不需要它们，它写日志文件。
    #[cfg(windows)]
    let _std_streams = StdStreamsInheritance::suspended();

    let child = cmd
        .spawn()
        .with_context(|| format!("cannot start {} login --run", exe.display()))?;
    drop(child);

    // NOTE: 回答“进程已经把自己发布出来了”，不是“所有连接都建好了”。池在发布
    // 之后才预热：让 `login` 去等每一只手握手，正是它存在的意义（省掉下一条命令
    // 的握手）反过来拖住 `login` 自己。
    let deadline = Instant::now() + READY_TIMEOUT;

    while Instant::now() < deadline {
        if let Some(state) = progress::read_state()
            && state.task == TASK
        {
            printer.out(Message::new(format!(
                "login started, pid {} on port {}",
                state.pid, state.port
            )))?;
            return Ok(());
        }

        thread::sleep(Duration::from_millis(100));
    }

    bail!(
        "the login process did not answer within {}s; see {}",
        READY_TIMEOUT.as_secs(),
        log.display()
    )
}

/// Where a detached login writes what it would have said to a console.
pub fn log_path() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("himalaya")
        .join("login.log")
}

/// Serves every configured account until `shutdown` reaches the port.
fn serve(config_paths: &[PathBuf]) -> Result<()> {
    let config =
        Config::from_paths_or_default(config_paths)?.ok_or_else(|| anyhow!(NO_CONFIG_HINT))?;

    // NOTE: the log is opened before the port, because the port serves it: a
    // subscriber that connects the instant `login` answers must find a log
    // behind the answer rather than a promise that one is coming.
    let events = Arc::new(Mutex::new(
        EventStore::open().context("cannot open the event log")?,
    ));

    // NOTE: the port is published before any account is touched, so `login`
    // answers as soon as the process is alive rather than once a sweep has
    // finished. It also serves the commands that borrow this process's
    // connections, which is the half of `login` a caller notices.
    let pool = Arc::new(Pool::new());
    let rpc_pool = Arc::clone(&pool);
    let rpc_paths = config_paths.to_vec();

    let rpc: crate::shared::progress::RpcHandler = Arc::new(move |body: &str| {
        crate::shared::rpc::handle(body, &rpc_pool, &rpc_paths)
    });

    // NOTE: the subscription reads the same log the sweep writes, by id, so a
    // subscriber that arrives late is served what it missed rather than starting
    // from now.
    let feed_store = Arc::clone(&events);
    let feed: crate::shared::progress::EventFeed =
        Arc::new(move |since: i64, stream: &mut std::net::TcpStream| {
            use std::io::Write;

            let mut last = since;

            loop {
                let events = match feed_store.lock() {
                    Ok(store) => store.since(last, 100).unwrap_or_default(),
                    Err(_) => return Ok(()),
                };

                if events.is_empty() {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }

                for event in events {
                    if writeln!(stream, "{}", event.to_json_line()).is_err() {
                        return Ok(());
                    }
                    last = event.id;
                }

                if stream.flush().is_err() {
                    return Ok(());
                }
            }
        });

    let _published = ProgressServer::start_with(TASK, "", Some(rpc), Some(feed))
        .ok_or_else(|| anyhow!("cannot publish the login process, another one may own the port"))?;

    // NOTE: 池在发布之后预热：`login` 的答案说的是“进程已经发布”，池在它背后
    // 继续建。建 5 条连接是五次握手，放在 `login` 前面等，等于让登录替下一条命令
    // 付这笔钱、还把 `login` 自己拖住。建不成的账号记一条警告：下一次借用会自己开。
    for (name, account) in &config.accounts {
        if !account.enabled || account.imap.is_none() {
            continue;
        }

        if let Err(err) = pool.prewarm(name, config_paths) {
            log::warn!("cannot prewarm the connections of `{name}`: {err:#}");
        }
    }

    // NOTE: delivery runs on its own thread, so a sink that takes a second does
    // not hold the sweep that found the mail. The channel is unbounded because a
    // sweep must never be asked to wait for a consumer.
    let sinks = config.notify.sink.clone();
    let (notify, delivered) = mpsc::channel::<Event>();

    if !sinks.is_empty() {
        thread::Builder::new()
            .name("deliver".to_owned())
            .spawn(move || {
                while let Ok(event) = delivered.recv() {
                    for sink in &sinks {
                        if let Err(err) = sink.deliver(&event) {
                            log::warn!("delivering an event failed: {err:#}");
                        }
                    }
                }
            })
            .context("cannot start the sink thread")?;
    }

    let mut serving = 0usize;

    for (name, account) in &config.accounts {
        if !account.enabled {
            continue;
        }

        let Some(imap) = account.imap.as_ref() else {
            continue;
        };

        // NOTE: a watcher holds its connection for the whole login, and that
        // connection sits outside the pool a command borrows from. What the
        // ceiling bounds is the watchers themselves, so the pool is not
        // consulted here.
        if !imap.watch_fits() {
            bail!(
                "`imap.watch` of `{name}` names {} folder(s), which is more than the {} a login may watch",
                imap.watch.len(),
                crate::config::MAX_WATCH,
            );
        }

        let watched: Vec<String> = imap.watch.clone();
        let (provoke, provoked) = mpsc::channel::<String>();

        let sweep_name = name.clone();
        let sweep_paths = config_paths.to_vec();
        let sweep_events = Arc::clone(&events);
        let sweep_notify = notify.clone();

        thread::Builder::new()
            .name(format!("sweep-{name}"))
            .spawn(move || sweep_forever(sweep_name, sweep_paths, sweep_events, sweep_notify, provoked))
            .with_context(|| format!("cannot start the sweep thread for `{name}`"))?;

        // NOTE: a watcher holds its own connection for its whole life, so the
        // count here is what the account's `pool` has to afford. A folder that
        // cannot get one is still swept, just later.
        for folder in watched {
            let watch_name = name.clone();
            let watch_paths = config_paths.to_vec();
            let watch_provoke = provoke.clone();
            let watch_label = folder.clone();

            thread::Builder::new()
                .name(format!("watch-{name}-{folder}"))
                .spawn(move || watch_forever(watch_name, watch_paths, folder, watch_provoke))
                .with_context(|| {
                    format!("cannot start the watcher for `{name}` `{watch_label}`")
                })?;
        }

        serving += 1;
    }

    if serving == 0 {
        bail!("no enabled IMAP account to serve, so there is nothing to log in to");
    }

    // NOTE: the process ends through the published port, never by falling out
    // of here: `shutdown` removes the state file and exits.
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// Sweeps one account for as long as the process lives, sooner when a watcher
/// says something arrived.
///
/// A sweep that fails is reported and retried on the account's interval: an
/// outage is not a reason to stop keeping the other accounts current, and it is
/// not a reason to stop trying this one either. Failures widen that interval
/// (see [`sweep_backoff`]) so a server that keeps refusing is not hammered.
/// Nothing about a failed sync is persisted and nothing is logged by default:
/// the mechanism goes out on `--debug cost` when a run asks for it.
fn sweep_forever(
    name: String,
    config_paths: Vec<PathBuf>,
    events: Arc<Mutex<EventStore>>,
    notify: mpsc::Sender<Event>,
    provoked: mpsc::Receiver<String>,
) {
    let mut interval = DEFAULT_INTERVAL;
    let mut failed_rounds: u32 = 0;
    let mut priority: Option<String> = None;

    // NOTE: the connection is opened once and kept. Rebuilding it every sweep
    // cost a TLS handshake and an authentication — and, on an account whose
    // password comes from `himalaya-secret`, one spawned process — every five
    // minutes, which made the resident client the busiest caller of the very
    // thing it exists to avoid.
    let mut held: Option<ImapClient> = None;

    loop {
        // NOTE: the first sweep runs at once, not one interval later: a login
        // that waits five minutes before looking is a login whose first answer
        // is five minutes stale, and the account's interval is about staying
        // current, not about starting late.
        match sweep_once(&name, &config_paths, &events, &notify, &mut held, priority.as_deref()) {
            Ok((span, failures)) => {
                interval = span;
                if failures == 0 {
                    failed_rounds = 0;
                } else {
                    failed_rounds = failed_rounds.saturating_add(1);
                }
            }
            Err(err) => {
                diag::cost!(
                    "op=sweep account={} error={}",
                    diag::quoted(name.as_str()),
                    diag::quoted(&format!("{err:#}")),
                );
                // NOTE: the connection is dropped too, because the failure may
                // be its own. A folder the server will not describe is not a
                // failure, so a `Probe::Unreachable` keeps it.
                held = None;
                interval = DEFAULT_INTERVAL;
                failed_rounds = failed_rounds.saturating_add(1);
            }
        }

        let wait = if failed_rounds == 0 {
            interval
        } else {
            sweep_backoff(interval, failed_rounds)
        };

        // NOTE: a watcher's wake and the account's interval are the same
        // decision seen from two ends — sweep now, or sweep when the clock says.
        // A disconnected channel says no watcher will ever wake this sweep:
        // sleeping the wait is what turns the account back into a poll instead
        // of a loop that re-sweeps as fast as the CPU allows.
        priority = match provoked.recv_timeout(wait) {
            Ok(folder) => Some(folder),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                thread::sleep(wait);
                None
            }
        };

        // NOTE: a burst of arrivals provokes once per message; the floor keeps
        // that from becoming one sweep per message. The last arrival names the
        // folder the next sweep works first.
        if let Ok(folder) = provoked.try_recv() {
            thread::sleep(PROVOKE_FLOOR);
            let mut last = folder;
            while let Ok(folder) = provoked.try_recv() {
                last = folder;
            }
            priority = Some(last);
        }
    }
}

/// The wait before the next sweep, widened by how many rounds failed in a row.
///
/// The factor is 1, 2, 4 then 8 times the account's interval, capped at 30
/// minutes: a server that refuses once is asked again on the normal beat, one
/// that keeps refusing backs off instead of being hammered. The caller resets
/// the count on the first clean round.
fn sweep_backoff(interval: Duration, failed_rounds: u32) -> Duration {
    let factor = 1u32 << failed_rounds.min(3);

    interval
        .saturating_mul(factor)
        .min(Duration::from_secs(30 * 60))
}

/// Watches one folder and says when something arrives.
///
/// The watcher does no work of its own: its connection is held by `IDLE`, and
/// RFC 2177 forbids any other command while that is outstanding. What it learns
/// is passed to the sweep, which owns the pulling.
fn watch_forever(
    name: String,
    config_paths: Vec<PathBuf>,
    folder: String,
    provoke: mpsc::Sender<String>,
) {
    loop {
        match watch_once(&name, &config_paths, &folder, &provoke) {
            Ok(()) => {
                log::warn!("the watcher for `{name}` `{folder}` ended; re-arming");
            }
            Err(err) => {
                log::warn!("watching `{name}` `{folder}` failed: {err:#}; re-arming");
            }
        }

        // NOTE: a connection that just failed is not asked again at once. The
        // pause is what keeps a server refusing connections from being hammered.
        thread::sleep(Duration::from_secs(30));
    }
}

/// Watches one folder until the stream ends or fails.
fn watch_once(
    name: &str,
    config_paths: &[PathBuf],
    folder: &str,
    provoke: &mpsc::Sender<String>,
) -> Result<()> {
    let mut config =
        Config::from_paths_or_default(config_paths)?.ok_or_else(|| anyhow!(NO_CONFIG_HINT))?;

    let (account_name, account_config) = config
        .take_account(Some(name))?
        .ok_or_else(|| anyhow!("account `{name}` is not in the configuration"))?;

    let (_, client) = build_imap_client(config, account_name, account_config)?;

    let watch = client.into_watch(folder, WATCH_POLL, Some(IDLE_WINDOW))?;

    loop {
        match watch.recv_timeout(IDLE_WINDOW) {
            Ok(Ok(ImapMailboxWatchEvent::EnvelopeAdded { .. })) => {
                // NOTE: the sweep is what pulls, and what writes the event once
                // the message is in the cache. Announcing it here would name a
                // message a consumer could not yet read.
                let _ = provoke.send(folder.to_owned());
            }
            Ok(Ok(_)) => {
                // A flag change or a removal is not an arrival: what this
                // account's read state means is the cache's, and the cache is
                // not the server's flags.
            }
            Ok(Err(err)) => bail!("the watch stream failed: {err}"),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                bail!("the watch worker stopped")
            }
        }
    }
}

/// Probes every folder of an account, pulls the ones behind, and records what
/// arrived in the folders someone asked to be told about.
///
/// Answers the interval to wait before the next sweep.
fn sweep_once(
    name: &str,
    config_paths: &[PathBuf],
    events: &Arc<Mutex<EventStore>>,
    notify: &mpsc::Sender<Event>,
    held: &mut Option<ImapClient>,
    priority: Option<&str>,
) -> Result<(Duration, usize)> {
    let mut config =
        Config::from_paths_or_default(config_paths)?.ok_or_else(|| anyhow!(NO_CONFIG_HINT))?;

    let (account_name, account_config) = config
        .take_account(Some(name))?
        .ok_or_else(|| anyhow!("account `{name}` is not in the configuration"))?;

    let imap = account_config
        .imap
        .as_ref()
        .ok_or_else(|| anyhow!("account `{account_name}` declares no `imap` block"))?;

    let interval = imap
        .interval
        .as_deref()
        .and_then(parse_interval)
        .unwrap_or(DEFAULT_INTERVAL);

    let watched: Vec<String> = imap
        .watch
        .iter()
        .map(|name| crate::imap::cache::normalize_mailbox(name).to_owned())
        .collect();

    // NOTE: opened on the first sweep and kept by the caller afterwards: only a
    // failure costs the handshake again.
    if held.is_none() {
        let (_, fresh) = build_imap_client(config, account_name.clone(), account_config)?;
        *held = Some(fresh);
    }

    let client = held.as_mut().expect("just opened when absent");

    let folders: Vec<String> = client
        .cache()
        .map(|cache| {
            cache
                .mailbox_states(CACHE_ACCOUNT)
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        })
        .unwrap_or_default();

    if folders.is_empty() {
        return Ok((interval, 0));
    }

    // NOTE: a watcher's arrival names the folder it saw. Working it first keeps
    // a folder that just received mail from waiting behind a full account's
    // worth of folders that have nothing new.
    let mut folders = folders;
    if let Some(priority) = priority
        && let Some(at) = folders
            .iter()
            .position(|folder| folder.eq_ignore_ascii_case(priority))
    {
        let one = folders.remove(at);
        folders.insert(0, one);
    }

    let mut auth_refused = false;
    let mut failures = 0usize;

    for folder in folders {
        // NOTE: the mark is read before the pull, so everything above it after
        // the pull is what arrived. Reading it after would name nothing.
        let before = client
            .cache()
            .and_then(|cache| cache.highest_uid(CACHE_ACCOUNT, &folder))
            .unwrap_or(0);

        let started = std::time::Instant::now();

        match client.probe(&folder)? {
            Probe::Current => continue,
            Probe::Behind(_) => {
                // NOTE: one folder's failed pull is that folder's business. The
                // sweep records the mechanism and carries on, so the folders
                // after it are not left unswept by the one before.
                if let Err(err) = client.catch_up(&folder) {
                    let mechanism = crate::imap::link::classify_anyhow(&err);
                    failures += 1;
                    if mechanism == crate::imap::link::Mechanism::Auth {
                        auth_refused = true;
                    }
                    diag::cost!(
                        "op=sweep mailbox={} mechanism={} retryable={} waited_ms={}",
                        diag::quoted(folder.as_str()),
                        mechanism.as_str(),
                        mechanism.retryable(),
                        started.elapsed().as_millis(),
                    );
                    // NOTE: a connection that is gone cannot carry the folders
                    // after this one, and keeping it would fail every round that
                    // follows. Answering `Err` makes `sweep_forever` drop the
                    // held client so the next round opens a fresh one.
                    if mechanism == crate::imap::link::Mechanism::Closed {
                        return Err(anyhow!(
                            "syncing `{folder}` found the connection closed"
                        ));
                    }
                    continue;
                }
            }
            Probe::Unreachable(mechanism) => {
                failures += 1;
                // NOTE: a refused credential is not going to start working on
                // the next round, so the account is left alone for an hour
                // instead of being asked again every interval.
                if mechanism == crate::imap::link::Mechanism::Auth {
                    auth_refused = true;
                }
                diag::cost!(
                    "op=probe mailbox={} mechanism={} retryable={} waited_ms={}",
                    diag::quoted(folder.as_str()),
                    mechanism.as_str(),
                    mechanism.retryable(),
                    started.elapsed().as_millis(),
                );
                // NOTE: same reason as a failed pull: the client is held across
                // rounds, so a closed connection kept here is never replaced.
                if mechanism == crate::imap::link::Mechanism::Closed {
                    return Err(anyhow!(
                        "probing `{folder}` found the connection closed"
                    ));
                }
                continue;
            }
        }

        let key = crate::imap::cache::normalize_mailbox(&folder).to_owned();
        if !watched.iter().any(|name| name == &key) {
            continue;
        }

        // NOTE: 自己发出去的信不是“新邮件”。已发送目录照常更新缓存，但不写
        // 事件，否则每发一封就会给自己报一次到。
        let lowered = key.to_lowercase();
        if lowered.contains("sent") || key.contains("已发送") || key.contains("已发") {
            continue;
        }

        let arrived = client
            .cache()
            .map(|cache| cache.uids_above(CACHE_ACCOUNT, &folder, before))
            .unwrap_or_default();

        if arrived.is_empty() {
            continue;
        }

        let at = chrono::Local::now().to_rfc3339();
        let store = events
            .lock()
            .map_err(|_| anyhow!("the event log lock was poisoned"))?;

        for uid in arrived {
            let id = store.append(name, &folder, uid, &at)?;

            // NOTE: delivery is offered, never waited on. A consumer that cannot
            // keep up loses nothing — it reads the log by id — and the sweep
            // that found the mail carries on.
            let _ = notify.send(Event {
                id,
                kind: MAIL_NEW.to_owned(),
                account: name.to_owned(),
                mailbox: folder.clone(),
                uid,
                at: at.clone(),
                payload: "{}".to_owned(),
            });
        }
    }

    // NOTE: a refused credential is waited out rather than retried at the
    // account's own pace: nothing changes inside the machine until a person
    // replaces it, so an interval of minutes only spends round-trips.
    if auth_refused {
        return Ok((interval.max(Duration::from_secs(3600)), failures));
    }

    Ok((interval, failures))
}
///
/// Deliberately the small grammar a sweep needs rather than the whole span
/// language retention uses: a sweep is measured against a running process, not
/// against mail, so a unit of days says nothing here.
fn parse_interval(span: &str) -> Option<Duration> {
    let span = span.trim();
    if span.is_empty() {
        return None;
    }

    let (value, unit) = span.split_at(span.len().saturating_sub(1));
    let value: u64 = value.trim().parse().ok()?;

    match unit.to_ascii_lowercase().as_str() {
        "s" => Some(Duration::from_secs(value)),
        "m" => Some(Duration::from_secs(value * 60)),
        "h" => Some(Duration::from_secs(value * 3600)),
        _ => None,
    }
}

/// What a missing configuration is told to run.
const NO_CONFIG_HINT: &str = "run `himalaya account add` first";

/// Clears the inherit flag on this process's own standard streams, restoring it
/// when dropped.
///
/// A child spawned with handle inheritance on — which is what
/// `std::process::Command` does on Windows — inherits every inheritable handle
/// its parent holds, not only the ones passed as its own stdio. When the parent
/// prints into a pipe, `himalaya login | tail`, that pipe's write end would then
/// outlive the command inside the detached process, and the reader would wait
/// for an EOF that never comes. The detached child needs none of it: its streams
/// are the log file it is handed, so the streams of the caller are hidden from it
/// for the length of the spawn.
#[cfg(windows)]
struct StdStreamsInheritance {
    saved: Vec<(windows_sys::Win32::Foundation::HANDLE, u32)>,
}

#[cfg(windows)]
impl StdStreamsInheritance {
    fn suspended() -> Self {
        use windows_sys::Win32::{
            Foundation::{
                GetHandleInformation, HANDLE_FLAG_INHERIT, SetHandleInformation,
            },
            System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE},
        };

        let mut saved = Vec::new();

        for id in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: both calls take a standard handle id or a handle read at
            // startup and an out-parameter owned by this stack frame; neither
            // touches memory this process does not own.
            unsafe {
                let handle = GetStdHandle(id);
                if handle.is_null() {
                    continue;
                }

                let mut flags = 0u32;
                if GetHandleInformation(handle, &mut flags) == 0 {
                    continue;
                }

                if flags & HANDLE_FLAG_INHERIT == 0 {
                    continue;
                }

                if SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0 {
                    saved.push((handle, flags));
                }
            }
        }

        Self { saved }
    }
}

#[cfg(windows)]
impl Drop for StdStreamsInheritance {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

        for (handle, flags) in &self.saved {
            // SAFETY: the handle was read from this process's standard streams
            // and is still open for as long as this process runs; the call only
            // rewrites that handle's flags.
            unsafe {
                SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, flags & HANDLE_FLAG_INHERIT);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interval_names_its_unit() {
        assert_eq!(parse_interval("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_interval("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_interval("2h"), Some(Duration::from_secs(7200)));
        assert_eq!(parse_interval("5"), None);
        assert_eq!(parse_interval("m"), None);
    }

    #[test]
    fn a_failed_round_widens_the_wait_up_to_the_ceiling() {
        let base = Duration::from_secs(300);

        assert_eq!(sweep_backoff(base, 1), Duration::from_secs(600));
        assert_eq!(sweep_backoff(base, 2), Duration::from_secs(1200));
        assert_eq!(sweep_backoff(base, 3), Duration::from_secs(1800));
        assert_eq!(sweep_backoff(base, 9), Duration::from_secs(1800));
    }
}
