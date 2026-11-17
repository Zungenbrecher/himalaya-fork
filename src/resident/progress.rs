//! # Progress
//!
//! The local port a long run opens for the length of that run, and no longer:
//! `download` and `index` bind `127.0.0.1`, publish `{port, token, pid, task}`
//! in `service.json`, and answer `shutdown` until they finish.
//!
//! There is no daemon behind this. A run that is not happening has no port, no
//! state file and no process; a port that answers is a run that is happening.
//! That is what makes `status` and `shutdown` worth having without making every
//! command pay for a server: those two read the file, and every other command
//! opens its client as it always did.
//!
//! Nothing is reported but the task's name and whether it is alive. What a run
//! has done is what the cache holds, and asking the cache is a `download` or a
//! `status` written by hand, not a counter threaded through a fetch loop.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// What a running task publishes so another process can find it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ServiceState {
    pub port: u16,
    pub token: String,
    pub pid: u32,
    /// The command that is running: `download`, `index`.
    pub task: String,
    pub account: String,
    /// Unix seconds at start.
    pub started: u64,
}

/// The file every run publishes itself in, and the only thing `status` and
/// `shutdown` read before they have a port to talk to.
pub fn state_file() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("himalaya")
        .join("service.json")
}

/// A bound port answering `shutdown` for one run.
///
/// Dropping it closes the port and removes the state file, so a run that ends —
/// by finishing, by failing, or by being shut down — leaves nothing another
/// `status` would mistake for a live task.
pub struct ProgressServer {
    state: Arc<ServiceState>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

/// What the port answers a forwarded command with.
///
/// Shared rather than owned because the serving thread outlives the call that
/// started it, and takes the request's body, answering with the JSON to send
/// back. A handler that panics takes the process down with it, which is why
/// every one written here answers failures instead of raising them.
pub type RpcHandler = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// What the port writes to a subscriber of the event log.
///
/// Given the last id the subscriber handled and the stream to write to, it
/// answers when the subscriber goes away — a write that fails is a subscriber
/// that left — and never before. The port hands the stream over rather than the
/// bytes, so a subscription stays open and events arrive as they are recorded,
/// which is the difference between a push and a poll.
pub type EventFeed = Arc<dyn Fn(i64, &mut TcpStream) -> std::io::Result<()> + Send + Sync>;

impl ProgressServer {
    /// Binds a port and publishes it, or returns `None` when that is not
    /// possible.
    ///
    /// A run that cannot publish is still a run: the port is only how another
    /// command asks it to stop, so every failure here is silence rather than an
    /// error that would abort the work it was meant to serve.
    pub fn start(task: &str, account: &str) -> Option<Self> {
        Self::start_with(task, account, None, None)
    }

    /// Binds a port that also runs commands on the connections the process
    /// already holds, and streams its event log to a subscriber.
    pub fn start_with(
        task: &str,
        account: &str,
        rpc: Option<RpcHandler>,
        feed: Option<EventFeed>,
    ) -> Option<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
        let port = listener.local_addr().ok()?.port();

        let state = ServiceState {
            port,
            token: hex_token(),
            pid: std::process::id(),
            task: task.to_owned(),
            account: account.to_owned(),
            started: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };

        // NOTE: written before the thread starts, so a `status` racing the
        // start finds a port that is already listening rather than one that is
        // not bound yet.
        let path = state_file();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).ok()?;
        }
        std::fs::write(&path, serde_json::to_vec_pretty(&state).ok()?).ok()?;

        listener.set_nonblocking(true).ok()?;

        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let shared = Arc::new(state.clone());
            let stop = Arc::clone(&stop);
            thread::spawn(move || serve(listener, shared, stop, rpc, feed))
        };

        Some(Self {
            state: Arc::new(state),
            stop,
            handle: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.state.port
    }
}

impl Drop for ProgressServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);

        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }

        // NOTE: the file goes last, after the port is closed, so a `status`
        // reaching for a published port never finds one already gone.
        let _ = std::fs::remove_file(state_file());
    }
}

fn serve(
    listener: TcpListener,
    state: Arc<ServiceState>,
    stop: Arc<AtomicBool>,
    rpc: Option<RpcHandler>,
    feed: Option<EventFeed>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            // NOTE: one thread per connection, because a subscription holds its
            // connection open for as long as the subscriber stays. Serving it on
            // the accepting thread would leave the port unable to answer
            // anything — `shutdown` included — for as long as one subscriber
            // listened.
            Ok((stream, _)) => {
                let state = Arc::clone(&state);
                let rpc = rpc.clone();
                let feed = feed.clone();

                thread::spawn(move || handle(stream, &state, rpc.as_ref(), feed.as_ref()));
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn handle(
    mut stream: TcpStream,
    state: &ServiceState,
    rpc: Option<&RpcHandler>,
    feed: Option<&EventFeed>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));

    // NOTE: a request arrives in as many pieces as the writer's format call made,
    // so one read is not a request: the headers are read until the blank line
    // that ends them, which is the only thing that says the request is whole.
    let mut request = String::new();
    let mut buf = [0u8; 4096];

    loop {
        let Ok(read) = stream.read(&mut buf) else {
            return;
        };
        if read == 0 {
            return;
        }

        request.push_str(&String::from_utf8_lossy(&buf[..read]));

        if request.contains("\r\n\r\n") || request.len() > 64 * 1024 {
            break;
        }
    }

    let Some(first) = request.lines().next() else {
        return;
    };

    let target = first.split_whitespace().nth(1).unwrap_or("");

    // NOTE: a subscription names where it is in the query string, so the route
    // and its arguments are split before either is used.
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };

    let authorized = request.lines().any(|line| {
        line.to_ascii_lowercase()
            .strip_prefix("authorization: bearer ")
            .map(|token| token.trim() == state.token)
            .unwrap_or(false)
    });
    if !authorized {
        return respond(&mut stream, "401 Unauthorized", "{\"error\":\"unauthorized\"}");
    }

    let Some(header_end) = request.find("\r\n\r\n").map(|at| at + 4) else {
        return respond(&mut stream, "400 Bad Request", "{\"error\":\"no header end\"}");
    };

    // NOTE: a body arrives after the headers, and its length is the only thing
    // that says when it is whole: a forwarded command sends its arguments this
    // way, and a truncated body would be read as a smaller request.
    let wanted = request
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|value| value.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);

    let mut body = request[header_end..].to_owned();

    while body.len() < wanted {
        let Ok(read) = stream.read(&mut buf) else {
            break;
        };
        if read == 0 {
            break;
        }

        body.push_str(&String::from_utf8_lossy(&buf[..read]));
    }

    match path {
        // NOTE: the answer a `login` waits for before it reports success. It
        // says the process is alive and serving, which is the whole claim
        // `login` makes; anything about what it has swept belongs in `status`,
        // read off the cache rather than pushed by the process.
        "/ping" => respond(&mut stream, "200 OK", &ping_body(state)),
        // NOTE: a command asking the process to do its work on a connection
        // already open. The answer is always 200 with an `ok` field: a failed
        // command is that command's failure, not this port's.
        "/rpc" => match rpc {
            Some(rpc) => respond(&mut stream, "200 OK", &rpc(&body)),
            None => respond(
                &mut stream,
                "404 Not Found",
                "{\"ok\":false,\"error\":\"this process runs no commands\"}",
            ),
        },
        // NOTE: a subscription, as opposed to a question: the headers go first —
        // content-length is unknown because the stream ends when the subscriber
        // leaves — and the feed writes one JSON object per line until a write
        // fails.
        "/events" => {
            let Some(feed) = feed else {
                return respond(
                    &mut stream,
                    "404 Not Found",
                    "{\"error\":\"this process streams no events\"}",
                );
            };

            let since = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("since="))
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(0);

            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\nconnection: close\r\n\r\n"
            );
            let _ = stream.flush();
            let _ = feed(since, &mut stream);
        }
        "/shutdown" => {
            respond(&mut stream, "200 OK", "{\"stopping\":true}");
            let _ = stream.flush();
            // NOTE: the caller still has to read this response, and ending the
            // process at once resets the connection under its feet — the
            // caller then reports a failure for a shutdown that worked. A short
            // wait is the whole of the grace this needs.
            thread::sleep(Duration::from_millis(150));
            shutdown();
        }
        _ => respond(&mut stream, "404 Not Found", "{\"error\":\"not found\"}"),
    }
}

/// The body `/ping` answers with: what the process is, and that it is alive.
///
/// Nothing about progress, which is read off the cache by `status` rather than
/// pushed by the process.
fn ping_body(state: &ServiceState) -> String {
    format!(
        "{{\"task\":\"{}\",\"pid\":{},\"port\":{}}}",
        state.task, state.pid, state.port
    )
}

fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

/// Ends the run now.
///
/// Nothing is unwound on purpose: every write this run makes is inside a
/// transaction, so ending the process leaves the cache at its last commit — the
/// same place a crash would, which is the place the next run resumes from.
fn shutdown() -> ! {
    let _ = std::fs::remove_file(state_file());
    std::process::exit(0)
}

fn hex_token() -> String {
    let mut bytes = [0u8; 32];
    let _ = getrandom::fill(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Reads the published state of a run, `None` when nothing is running.
pub fn read_state() -> Option<ServiceState> {
    let path = state_file();
    let raw = std::fs::read(&path).ok()?;
    let state: ServiceState = serde_json::from_slice(&raw).ok()?;

    // A file left behind by a killed process names a port nothing answers on;
    // the pid tells them apart without waiting for a connect timeout.
    if !alive(state.pid) {
        let _ = std::fs::remove_file(&path);
        return None;
    }

    Some(state)
}

fn alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output();
        match out {
            Ok(out) => String::from_utf8_lossy(&out.stdout).contains(&pid.to_string()),
            // NOTE: a check that cannot run is not evidence of death, so an
            // unanswerable tasklist leaves the file alone.
            Err(_) => true,
        }
    }

    #[cfg(not(windows))]
    {
        std::path::Path::new("/proc").join(pid.to_string()).exists()
    }
}

/// Asks the running task something, `None` when it does not answer.
pub fn request(state: &ServiceState, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", state.port)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    write!(
        stream,
        "GET {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
        state.token
    )
    .ok()?;
    let _ = stream.flush();

    // NOTE: one read covers every answer this port gives, and it does not wait
    // for a close the server may never make: a run that exits straight after
    // answering resets the connection under a reader waiting for end-of-file,
    // and a `shutdown` that worked would read as silence.
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf[..n]).to_string();

    Some(text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned())
}

/// Asks the running task something with a body, `None` when it does not answer.
///
/// The body is small by construction — a command's arguments, not its results —
/// so one write and one read are the whole of it.
pub fn post(state: &ServiceState, path: &str, body: &str) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", state.port)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    write!(
        stream,
        "POST {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nauthorization: Bearer {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        state.token,
        body.len(),
        body
    )
    .ok()?;
    let _ = stream.flush();

    // NOTE: read to the end here rather than once: a forwarded command answers
    // with as many lines as it printed, and the process answers before it lets
    // the connection go. A single read would cut a listing at 64 KiB.
    let mut buf = Vec::new();
    if stream.read_to_end(&mut buf).is_err() {
        // NOTE: a reset after the body but before the close is still an answer
        // the caller can use; what matters is whether anything arrived.
        if buf.is_empty() {
            return None;
        }
    }

    let text = String::from_utf8_lossy(&buf).to_string();

    Some(text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned())
}
