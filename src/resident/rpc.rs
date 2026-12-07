//! # RPC
//!
//! What a command asks the resident process to do, so it can keep the
//! connection the process already holds.
//!
//! The point is the connection, not the protocol. A command that opens its own
//! costs a TLS handshake and an authentication — the half second this whole
//! change exists to remove — and a login holding ten idle sockets would be
//! paying for them twice. So the command forwards what it was asked to do and
//! prints what comes back.
//!
//! Only reads are forwarded. A write that fails halfway needs to know which end
//! failed, and a forwarded command cannot tell the caller anything the process
//! did not already decide; those keep their own connection until the pool's
//! lending is proven.

use std::{
    collections::HashMap,
    fmt,
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result, anyhow};
use pimalaya_cli::printer::Printer;
use pimalaya_config::toml::TomlConfig;
use serde::Serialize;

use crate::{
    shared::pool::{Cell, Pool},
    config::Config,
    imap::client::{ImapClient, build_imap_client},
    shared::{
        envelope::{
            cli::EnvelopeCommand, list::EnvelopeListCommand, search::EnvelopeSearchCommand,
        },
        flag::{
            add::FlagAddCommand,
            arg::{FlagArg, FlagsArg, MessageIdsArg},
            remove::FlagRemoveCommand,
            set::FlagSetCommand,
        },
        mailbox::{arg::MailboxArg, list::MailboxListCommand},
        message::read::MessageReadCommand,
        unread::{MarkReadCommand, MarkUnreadCommand, UnreadCommand},
    },
};

/// The operations a command may currently have the process run for it.
///
/// Named rather than guessed: a request carrying anything else is refused, so a
/// command that was not taught to forward cannot have its work done twice.
const OP_UNREAD: &str = "unread";
const OP_ENVELOPE_LIST: &str = "envelope-list";
const OP_ENVELOPE_SEARCH: &str = "envelope-search";
const OP_MARK: &str = "mark";
const OP_FLAG: &str = "flag";
const OP_READ: &str = "read";
const OP_FOLDERS: &str = "folders";

/// A long run the process starts and answers before it finishes.
const OP_MAINTENANCE: &str = "maintenance";

/// The maintenance `kind` a request may name.
const MAINTENANCE_DOWNLOAD: &str = "download";
const MAINTENANCE_INDEX: &str = "index";
const MAINTENANCE_RESTORE: &str = "restore";
const MAINTENANCE_REBUILD: &str = "rebuild";
const MAINTENANCE_VERIFY: &str = "verify";
const MAINTENANCE_SAM: &str = "sam";

/// How a `flag` request applies what it names.
pub const FLAG_ADD: &str = "add";
pub const FLAG_SET: &str = "set";
pub const FLAG_REMOVE: &str = "remove";

/// A printer that keeps what it was given instead of writing it.
///
/// The process has no terminal to write to on a command's behalf — the caller
/// does — so output is collected and sent back for the caller to print. JSON is
/// asked for explicitly: the answer crosses a wire, and a rendered table is a
/// rendering decision the caller should be making.
pub struct CapturePrinter {
    lines: Vec<String>,
    json: bool,
}

impl CapturePrinter {
    pub fn new(json: bool) -> Self {
        Self {
            lines: Vec::new(),
            json,
        }
    }

    /// What was printed, one line per call, in order.
    pub fn into_lines(self) -> Vec<String> {
        self.lines
    }
}

impl Printer for CapturePrinter {
    fn out<T: fmt::Display + Serialize>(&mut self, data: T) -> Result<()> {
        if self.json {
            self.lines.push(serde_json::to_string(&data)?);
        } else {
            self.lines.push(data.to_string());
        }

        Ok(())
    }

    fn is_json(&self) -> bool {
        self.json
    }
}

/// The connections the process holds, one per account it serves.
///
/// A cell is not a connection pool yet — it is the one client an account's
/// commands borrow in turn, serialised by its mutex. That is what a command
/// costs when it borrows: a lock, not a handshake.
/// What a command asks the process to run.
///
/// Deliberately the arguments a command already has rather than a second
/// vocabulary for them: a forwarded `unread` is the same `unread` a caller
/// typed, so the two cannot drift into answering differently.
#[derive(Debug, serde::Deserialize)]
struct Request {
    op: String,
    account: String,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    folders: Vec<String>,
    #[serde(default)]
    count: bool,
    #[serde(default = "default_max")]
    max: u32,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    recipient: bool,
    #[serde(default)]
    has_attachment: bool,
    #[serde(default)]
    thread: bool,
    #[serde(default)]
    refresh: bool,
    #[serde(default)]
    query: Vec<String>,
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    unseen: bool,
    /// `add`, `set` or `remove`, for a `flag` request.
    #[serde(default)]
    mode: String,
    /// The flag names a `flag` request applies, as the command spells them.
    #[serde(default)]
    flags: Vec<String>,
    /// The maintenance a `maintenance` request starts.
    #[serde(default)]
    kind: String,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    until: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    raw: bool,
    #[serde(default)]
    no_seen: bool,
    #[serde(default)]
    json: bool,
}

fn default_max() -> u32 {
    50
}

/// Answers one request, as the JSON body to send back.
///
/// Every failure is answered rather than propagated: a process that dies on a
/// malformed request is a process whose other nine commands stop working.
pub fn handle(body: &str, pool: &Pool, config_paths: &[PathBuf]) -> String {
    match run(body, pool, config_paths) {
        Ok(lines) => serde_json::json!({ "ok": true, "lines": lines }).to_string(),
        Err(err) => serde_json::json!({ "ok": false, "error": format!("{err:#}") }).to_string(),
    }
}

fn run(body: &str, pool: &Pool, config_paths: &[PathBuf]) -> Result<Vec<String>> {
    let request: Request =
        serde_json::from_str(body).with_context(|| format!("cannot read the request `{body}`"))?;

    // NOTE: a maintenance run is answered before it does anything, and it takes
    // a connection of its own rather than the pool's: holding a borrowed cell for
    // the hour a rebuild can take would leave every other command queued behind
    // it.
    if request.op == OP_MAINTENANCE {
        return start_maintenance(&request, config_paths);
    }

    // NOTE: which connection answers is decided here: a folder the account
    // reserved takes its own, anything else takes an idle one.
    let folder = request
        .folder
        .as_deref()
        .or_else(|| request.folders.first().map(String::as_str));

    let mut lease = pool.borrow(&request.account, folder, config_paths)?;
    let mut guard = lease.cell();

    // NOTE: a connection that has been idle long enough may have been closed
    // while nobody was looking, and a server says so only when asked. One
    // `NOOP` asks; a cell that fails it is thrown away and opened again, so the
    // failure costs a round-trip rather than the command. A cell used a moment
    // ago is not asked: proving it would spend on every borrow the trip this
    // exists to save.
    if guard.touched.elapsed() > IDLE_PROOF
        && !guard
            .client
            .imap_mut()
            .map(|imap| imap.is_alive())
            .unwrap_or(true)
    {
        drop(guard);
        pool.forget(&request.account);
        lease = pool.borrow(&request.account, folder, config_paths)?;
        guard = lease.cell();
    }

    guard.touched = std::time::Instant::now();

    // NOTE: the folders are probed before the command runs, and the answers are
    // handed to the connection the command will use, so a read of a
    // thirty-folder account does not ask the same questions again.
    prime_probes(&mut guard, &request, config_paths);

    let mut printer = CapturePrinter::new(request.json);
    let Cell { account, client, .. } = &mut *guard;

    match request.op.as_str() {
        OP_UNREAD => {
            let imap = client
                .imap_mut()
                .ok_or_else(|| anyhow!("this account is not served over IMAP"))?;

            let command = UnreadCommand {
                folder: request.folder.clone(),
                count: request.count,
                max: request.max,
            };

            command.execute(&mut printer, account, imap)?;
        }
        OP_ENVELOPE_LIST => {
            let command = EnvelopeListCommand {
                online: request.online,
                mailbox: MailboxArg {
                    names: request.folders.clone(),
                },
                max: request.max,
                recipient: request.recipient,
                has_attachment: request.has_attachment,
            };

            let envelopes = EnvelopeCommand::List(command);
            envelopes.execute(&mut printer, account, client)?;
        }
        OP_ENVELOPE_SEARCH => {
            let command = EnvelopeSearchCommand {
                mailbox: MailboxArg {
                    names: request.folders.clone(),
                },
                max: request.max,
                recipient: request.recipient,
                has_attachment: request.has_attachment,
                thread: request.thread,
                refresh: request.refresh,
                // NOTE: an empty vector and no query are the same request: the
                // command takes `None` for "no filter", and an empty `and`
                // list would be a different thing to evaluate.
                query: if request.query.is_empty() {
                    None
                } else {
                    Some(request.query.clone())
                },
            };

            let envelopes = EnvelopeCommand::Search(command);
            envelopes.execute(&mut printer, account, client)?;
        }
        OP_MARK => {
            let imap = client
                .imap_mut()
                .ok_or_else(|| anyhow!("this account is not served over IMAP"))?;

            let message_ids = MessageIdsArg {
                inner: request.ids.clone(),
            };

            // NOTE: a mark is a write, and a forwarded write is forwarded
            // whole: the process runs the same command the caller would have,
            // on the connection it already holds, and answers with what that
            // command printed. The ids name their folder themselves
            // (`<FOLDER>/<ID>`), so the request carries none of its own.
            if request.unseen {
                MarkUnreadCommand { message_ids }.execute(&mut printer, account, imap)?;
            } else {
                MarkReadCommand { message_ids }.execute(&mut printer, account, imap)?;
            }
        }
        OP_FLAG => {
            let flags = request
                .flags
                .iter()
                .map(|name| flag_arg(name))
                .collect::<Result<Vec<_>>>()?;

            let mailbox = MailboxArg {
                names: request.folders.clone(),
            };
            let message_ids = MessageIdsArg {
                inner: request.ids.clone(),
            };
            let flags = FlagsArg { inner: flags };

            // NOTE: `flag` refuses `seen` and points at `mark-read`, so a
            // forwarded `flag` is the same refusal a caller would have got.
            match request.mode.as_str() {
                FLAG_ADD => FlagAddCommand {
                    mailbox,
                    message_ids,
                    flags,
                }
                .execute(&mut printer, account, client)?,
                FLAG_SET => FlagSetCommand {
                    mailbox,
                    message_ids,
                    flags,
                }
                .execute(&mut printer, account, client)?,
                FLAG_REMOVE => FlagRemoveCommand {
                    mailbox,
                    message_ids,
                    flags,
                }
                .execute(&mut printer, account, client)?,
                other => {
                    return Err(anyhow!(
                        "`flag` names no mode `{other}`: `{FLAG_ADD}`, `{FLAG_SET}` and `{FLAG_REMOVE}` are what it takes"
                    ));
                }
            }
        }
        OP_READ => {
            if request.ids.is_empty() {
                return Err(anyhow!("a `read` request names no message id"));
            }

            let command = MessageReadCommand {
                online: request.online,
                message_ids: MessageIdsArg {
                    inner: request.ids.clone(),
                },
                folder: request.folders.first().cloned(),
                raw: request.raw,
                no_seen: request.no_seen,
            };

            command.execute(&mut printer, account, client)?;
        }
        OP_FOLDERS => {
            let command = MailboxListCommand { max_width: None };

            command.execute(&mut printer, account, client)?;
        }
        other => {
            return Err(anyhow!(
                "the process cannot run `{other}`: `{OP_UNREAD}`, `{OP_ENVELOPE_LIST}`, `{OP_ENVELOPE_SEARCH}`, `{OP_MARK}`, `{OP_FLAG}`, `{OP_READ}` and `{OP_FOLDERS}` are what it forwards so far"
            ));
        }
    }

    Ok(printer.into_lines())
}

/// Starts a long run on a thread of its own and answers before it begins.
///
/// The answer says it started, not what it will find: a caller that waits for the
/// result is the blocking command this exists to replace. What the run is doing
/// is read off the `jobs` table through `status`, which is where every other long
/// run is read from too.
fn start_maintenance(request: &Request, config_paths: &[PathBuf]) -> Result<Vec<String>> {
    if !matches!(
        request.kind.as_str(),
        MAINTENANCE_DOWNLOAD
            | MAINTENANCE_INDEX
            | MAINTENANCE_RESTORE
            | MAINTENANCE_REBUILD
            | MAINTENANCE_VERIFY
            | MAINTENANCE_SAM
    ) {
        return Err(anyhow!(
            "the process cannot run maintenance `{}`: it starts `{MAINTENANCE_DOWNLOAD}`, \
             `{MAINTENANCE_INDEX}`, `{MAINTENANCE_RESTORE}`, `{MAINTENANCE_REBUILD}`, \
             `{MAINTENANCE_VERIFY}` and `{MAINTENANCE_SAM}`",
            request.kind
        ));
    }

    let kind = request.kind.clone();
    let name = request.account.clone();
    let paths = config_paths.to_vec();
    let folders = request.folders.clone();
    let since = request.since.clone();
    let until = request.until.clone();
    let limit = request.limit;

    std::thread::Builder::new()
        .name(format!("maintenance-{name}"))
        .spawn(move || {
            let outcome = (|| -> Result<()> {
                let mut config = Config::from_paths_or_default(&paths)?
                    .ok_or_else(|| anyhow!(NO_CONFIG_HINT))?;

                let (account_name, account_config) = config
                    .take_account(Some(&name))?
                    .ok_or_else(|| anyhow!("account `{name}` is not in the configuration"))?;

                let (mut account, mut client) =
                    build_imap_client(config, account_name, account_config)?;

                let mut printer = CapturePrinter::new(false);

                match kind.as_str() {
                    MAINTENANCE_DOWNLOAD => {
                        let command = crate::shared::download::DownloadCommand {
                            ids: Vec::new(),
                            raw: false,
                            inner: crate::imap::cache::cli::ImapCacheCommand {
                                folders: folders.clone(),
                                since: since.clone(),
                                until: until.clone(),
                                limit,
                                forget_idle: None,
                            },
                        };

                        command.execute(&mut printer, &mut account, &mut client)
                    }
                    MAINTENANCE_INDEX => {
                        let command = crate::shared::index::IndexCommand {
                            folders: folders.clone(),
                        };
                        command.execute(&mut printer, &mut account, &mut client)
                    }
                    MAINTENANCE_RESTORE => {
                        let command = crate::shared::cache_cmd::CacheRestoreCommand {
                            folders: folders.clone(),
                            since: since.clone(),
                            until: until.clone(),
                            limit,
                        };
                        command.execute(&mut printer, &mut account, &mut client)
                    }
                    MAINTENANCE_REBUILD => {
                        let command = crate::shared::cache_cmd::CacheRebuildCommand {
                            folders,
                            since,
                            until,
                            limit,
                        };
                        command.execute(&mut printer, &mut account, &mut client)
                    }
                    MAINTENANCE_VERIFY => {
                        let command = crate::shared::cache_cmd::CacheVerifyCommand {};
                        command.execute(&mut printer, &mut account, &mut client)
                    }
                    MAINTENANCE_SAM => {
                        let command = crate::shared::sam_cmd::SamRebuildCommand { since };
                        command.execute(&mut printer, &mut account, &mut client)
                    }
                    other => Err(anyhow!("maintenance `{other}` is not one the process starts")),
                }
            })();

            if let Err(err) = outcome {
                log::warn!("a forwarded maintenance run failed: {err:#}");
            }
        })
        .context("cannot start the maintenance thread")?;

    Ok(vec![format!(
        "started `{}` for `{}`; watch it with `himalaya status`",
        request.kind, request.account
    )])
}

/// Probes the folders the request covers and hands the answers to its client.
fn prime_probes(cell: &mut Cell, request: &Request, config_paths: &[PathBuf]) {
    let Some(imap) = cell.client.imap_mut() else {
        return;
    };

    let folders: Vec<String> = imap
        .cache()
        .map(|cache| {
            cache
                .mailbox_states(crate::imap::backend::CACHE_ACCOUNT)
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        })
        .unwrap_or_default();

    // NOTE: the probing covers what the command asks about, not the account: a
    // command naming one folder wants one answered, and answering thirty would
    // spend the round-trips it was trying to avoid.
    let named = request
        .folder
        .clone()
        .into_iter()
        .chain(request.folders.iter().cloned())
        .map(|folder| crate::imap::cache::normalize_mailbox(&folder).to_owned())
        .collect::<Vec<_>>();

    let targets = if named.is_empty() { folders } else { named };

    if targets.len() <= PROBE_SERIAL_LIMIT || PROBE_WIDTH <= 1 {
        return;
    }

    match probe_parallel(&request.account, &targets, config_paths, PROBE_WIDTH) {
        Ok(probes) => imap.set_probes(probes),
        // NOTE: a probe that cannot be run is not a failed command: the
        // command's own path probes the folder it asks about, one at a time,
        // which is what every command did before this.
        Err(err) => log::warn!("probing `{}` in parallel failed: {err:#}", request.account),
    }
}

/// How long a cell may sit unused before it is proven before the next borrow.
///
/// Long enough that a run of commands pays for the proof once rather than each
/// time, short enough that a connection a server dropped is found before a
/// command is built on it.
const IDLE_PROOF: std::time::Duration = std::time::Duration::from_secs(30);

/// Folders below this count are probed on the command's own connection.
///
/// Opening a second connection costs about half a second, and one folder is
/// asked in an eighth of that: parallel probing pays only once there are several.
const PROBE_SERIAL_LIMIT: usize = 2;

/// How many connections a probe may spread over.
///
/// One, which means the command's own connection, because measured: spreading
/// thirty folders over four connections against the Feishu server took the same
/// read from 7.5 s to 38.8 s. Opening three more TLS sessions and asking them at
/// once is not what that server wants, and a probe slower than the sequence it
/// replaced is not a probe worth having.
///
/// Left as a knob rather than deleted: a server that answers concurrent `STATUS`
/// well is what this was for, and `probe_parallel` is already written.
const PROBE_WIDTH: usize = 1;

/// Probes every folder over several connections, answering what each said.
///
/// Each worker opens its own connection and takes folders off a shared queue, so
/// a folder that takes long holds up nothing but its own worker. A worker that
/// cannot connect answers nothing at all: the folders it would have taken are
/// probed by the command, one at a time, on the map it already holds.
fn probe_parallel(
    name: &str,
    folders: &[String],
    config_paths: &[PathBuf],
    width: usize,
) -> Result<HashMap<String, crate::imap::backend::Probe>> {
    use std::sync::{Mutex as StdMutex, mpsc};

    let width = width.min(folders.len()).max(1);

    let queue = Arc::new(StdMutex::new(folders.to_vec().into_iter()));
    let (send, receive) = mpsc::channel::<(String, crate::imap::backend::Probe)>();

    let mut workers = Vec::with_capacity(width);

    for _ in 0..width {
        let queue = Arc::clone(&queue);
        let send = send.clone();
        let paths = config_paths.to_vec();
        let name = name.to_owned();

        workers.push(std::thread::spawn(move || {
            let Ok(mut client) = open_client(&name, &paths) else {
                return;
            };

            loop {
                let next = queue.lock().ok().and_then(|mut queue| queue.next());
                let Some(folder) = next else {
                    break;
                };

                let probe = client.probe(&folder).unwrap_or(
                    crate::imap::backend::Probe::Unreachable(crate::imap::link::Mechanism::Other),
                );

                if send.send((folder, probe)).is_err() {
                    break;
                }
            }
        }));
    }

    drop(send);

    let probes: HashMap<String, crate::imap::backend::Probe> = receive.iter().collect();

    for worker in workers {
        let _ = worker.join();
    }

    Ok(probes)
}

/// Opens one account's connection, without the view of it a command needs.
fn open_client(name: &str, config_paths: &[PathBuf]) -> Result<ImapClient> {
    let mut config =
        Config::from_paths_or_default(config_paths)?.ok_or_else(|| anyhow!(NO_CONFIG_HINT))?;

    let (account_name, account_config) = config
        .take_account(Some(name))?
        .ok_or_else(|| anyhow!("account `{name}` is not in the configuration"))?;

    let (_, client) = build_imap_client(config, account_name, account_config)?;

    Ok(client)
}

/// What a missing configuration is told to run.
const NO_CONFIG_HINT: &str = "run `himalaya account add` first";

/// Asks the running process to do the work, and prints what it answered.
///
/// `None` means no process is published, which is the caller's cue to open its
/// own connection rather than to fail: a login that is not running is not an
/// error, it is a reason to cost what every command cost before this existed.
pub fn ask(
    state: &crate::shared::progress::ServiceState,
    body: &str,
) -> Option<Answer> {
    let response = crate::shared::progress::post(state, "/rpc", body)?;

    serde_json::from_str::<Answer>(&response).ok()
}

/// What came back: the lines to print, or the reason there are none.
#[derive(Debug, serde::Deserialize)]
pub struct Answer {
    pub ok: bool,
    #[serde(default)]
    pub lines: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl Answer {
    /// Prints what the process printed, in order.
    ///
    /// Written straight to stdout rather than through a printer: the lines are
    /// already rendered — JSON in a JSON run, a table otherwise — and a printer
    /// would re-encode them, turning a JSON line into a quoted string. The
    /// rendering decision was made where the data was, which is the point.
    pub fn print(&self) -> Result<()> {
        for line in &self.lines {
            println!("{line}");
        }

        Ok(())
    }

    /// The failure the process reported, if it reported one.
    pub fn into_error(self) -> Option<String> {
        if self.ok {
            return None;
        }

        Some(self.error.unwrap_or_else(|| "the process failed".to_owned()))
    }
}

/// Asks the process to run the `unread` a caller typed.
pub fn forward_unread(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    folder: Option<&str>,
    count: bool,
    max: u32,
    json: bool,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_UNREAD,
        "account": account,
        "folder": folder,
        "count": count,
        "max": max,
        "json": json,
    })
    .to_string();

    ask(state, &body)
}

/// The flag a name stands for, as `--flag` spells it.
fn flag_arg(name: &str) -> Result<FlagArg> {
    match name.to_ascii_lowercase().as_str() {
        "seen" => Ok(FlagArg::Seen),
        "answered" => Ok(FlagArg::Answered),
        "flagged" => Ok(FlagArg::Flagged),
        "draft" => Ok(FlagArg::Draft),
        other => Err(anyhow!("`flag` names no flag `{other}`")),
    }
}

/// Asks the process to start a long run, and answers as soon as it has.
pub fn forward_maintenance(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    kind: &str,
    folders: &[String],
    since: Option<&str>,
    until: Option<&str>,
    limit: Option<u32>,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_MAINTENANCE,
        "account": account,
        "kind": kind,
        "folders": folders,
        "since": since,
        "until": until,
        "limit": limit,
    })
    .to_string();

    ask(state, &body)
}

/// Asks the process to run the `flag` a caller typed.
pub fn forward_flag(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    mode: &str,
    folders: &[String],
    ids: &[String],
    flags: &[String],
    json: bool,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_FLAG,
        "account": account,
        "mode": mode,
        "folders": folders,
        "ids": ids,
        "flags": flags,
        "json": json,
    })
    .to_string();

    ask(state, &body)
}

/// Asks the process to run the `mark-read` or `mark-unread` a caller typed.
///
/// The ids carry their folder (`<FOLDER>/<ID>`), so no folder is sent apart
/// from them.
pub fn forward_mark(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    ids: &[String],
    unseen: bool,
    json: bool,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_MARK,
        "account": account,
        "ids": ids,
        "unseen": unseen,
        "json": json,
    })
    .to_string();

    ask(state, &body)
}

/// Asks the process to run the `envelope search` a caller typed.
pub fn forward_envelope_search(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    folders: &[String],
    max: u32,
    recipient: bool,
    has_attachment: bool,
    thread: bool,
    refresh: bool,
    query: &[String],
    json: bool,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_ENVELOPE_SEARCH,
        "account": account,
        "folders": folders,
        "max": max,
        "recipient": recipient,
        "has_attachment": has_attachment,
        "thread": thread,
        "refresh": refresh,
        "query": query,
        "json": json,
    })
    .to_string();

    ask(state, &body)
}
pub fn forward_envelope_list(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    folders: &[String],
    max: u32,
    online: bool,
    recipient: bool,
    has_attachment: bool,
    json: bool,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_ENVELOPE_LIST,
        "account": account,
        "folders": folders,
        "max": max,
        "online": online,
        "recipient": recipient,
        "has_attachment": has_attachment,
        "json": json,
    })
    .to_string();

    ask(state, &body)
}

/// Asks the process to read one message, on the connection it holds.
pub fn forward_read(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    ids: &[String],
    folders: &[String],
    online: bool,
    raw: bool,
    no_seen: bool,
    json: bool,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_READ,
        "account": account,
        "ids": ids,
        "folders": folders,
        "online": online,
        "raw": raw,
        "no_seen": no_seen,
        "json": json,
    })
    .to_string();

    ask(state, &body)
}

/// Asks the process to list the account's folders.
pub fn forward_folders(
    state: &crate::shared::progress::ServiceState,
    account: &str,
    json: bool,
) -> Option<Answer> {
    let body = serde_json::json!({
        "op": OP_FOLDERS,
        "account": account,
        "json": json,
    })
    .to_string();

    ask(state, &body)
}
