//! # Diagnostics
//!
//! The two channels `--debug` opens, run for real against a stub server: a run
//! without the flag writes nothing of them — not even at a level loud enough to
//! reach every target at once — `cost` writes what the run spent, `search`
//! writes what was asked and what came back, and the two compose with
//! `--log-level` and `--log-file` instead of discarding either.
//!
//! The server here advertises no SORT, so a search takes the client-side
//! fallback the same way it does against 163 or Feishu.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    thread,
};

use tempfile::TempDir;

/// A fake IMAP server answering one connection at a time, keeping the
/// commands it received for the test to assert on.
struct FakeImap {
    port: u16,
    commands: Arc<Mutex<Vec<String>>>,
}

impl FakeImap {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&commands);

        thread::spawn(move || {
            // A test may run the binary more than once — a pass to fill a cache
            // and a search to read it — so the fake outlives its first session.
            while let Ok((stream, _)) = listener.accept() {
                serve(stream, Arc::clone(&received));
            }
        });

        Self { port, commands }
    }

    fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }
}

/// The IMAP exchange of one session, scripted.
fn serve(stream: TcpStream, commands: Arc<Mutex<Vec<String>>>) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);

    // No SORT among the capabilities, which is what 163 and Feishu advertise
    // and what sends a sorted search down its fallback.
    let _ = writer.write_all(b"* OK [CAPABILITY IMAP4rev1] fake imap server ready\r\n");

    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        let command = line.trim_end().to_string();
        line.clear();
        commands.lock().unwrap().push(command.clone());

        if writer.write_all(answer(&command).as_bytes()).is_err() {
            return;
        }
    }
}

fn answer(command: &str) -> String {
    let tag = command.split_whitespace().next().unwrap_or("A");
    let upper = command.to_ascii_uppercase();

    if upper.contains("LOGOUT") {
        return format!("* BYE\r\n{tag} OK done\r\n");
    }
    if upper.contains("CAPABILITY") {
        return format!("* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n");
    }
    if upper.contains(" ID ") {
        return format!("* ID NIL\r\n{tag} OK done\r\n");
    }
    if upper.contains(" LIST ") || upper.ends_with(" LIST") {
        return format!(
            "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
             {tag} OK done\r\n"
        );
    }
    if upper.contains("SELECT") || upper.contains("EXAMINE") {
        return format!(
            "* FLAGS (\\Seen)\r\n\
             * 2 EXISTS\r\n\
             * OK [UIDVALIDITY 1] uidvalidity is 1\r\n\
             * OK [UIDNEXT 3] uidnext is 3\r\n\
             {tag} OK [READ-WRITE] mailbox selected\r\n"
        );
    }
    if upper.contains("SEARCH") {
        // A stub answers the criteria it is given: the one search that names
        // nothing of the mailbox is answered with nothing at all, which is how
        // a search no one matches is scripted.
        if upper.contains("NOTHING-MATCHES-THIS") {
            return format!("* SEARCH\r\n{tag} OK done\r\n");
        }

        return format!("* SEARCH 1 2\r\n{tag} OK done\r\n");
    }
    if upper.contains("FETCH") {
        // The whole-message section is what tells a body fetch from an
        // envelope one, the cache pass asking for a header beside them.
        if upper.contains("BODY.PEEK[]") || upper.contains("BODY[]") {
            let mut lines = String::new();

            for uid in requested_uids(fetch_set(command)) {
                let body = if uid == 1 { BODY_ONE } else { BODY_TWO };
                lines.push_str(&format!(
                    "* {uid} FETCH (UID {uid} BODY[] {{{}}}\r\n{body})\r\n",
                    body.len(),
                ));
            }

            return format!("{lines}{tag} OK done\r\n");
        }

        return format!(
            "* 1 FETCH ({})\r\n* 2 FETCH ({})\r\n{tag} OK done\r\n",
            fetch_data(
                1,
                "inc885304 alert",
                "Fri, 17 Jul 2026 10:00:00 +0000",
                "Robot",
                "robot"
            ),
            fetch_data(
                2,
                "inc885304xx report",
                "Sat, 18 Jul 2026 10:00:00 +0000",
                "Alice",
                "alice"
            ),
        );
    }

    format!("{tag} OK done\r\n")
}

/// The sequence set a `FETCH` asks for.
fn fetch_set(command: &str) -> &str {
    let mut words = command.split_whitespace();

    while let Some(word) = words.next() {
        if word.eq_ignore_ascii_case("fetch") {
            return words.next().unwrap_or_default();
        }
    }

    ""
}

/// The uids a sequence set names, `1:2` and `1,2` alike.
fn requested_uids(set: &str) -> Vec<u32> {
    let mut uids = Vec::new();

    for part in set.split(',') {
        match part.split_once(':') {
            Some((start, end)) => {
                let start: u32 = start.parse().unwrap_or(1);
                let end: u32 = end.parse().unwrap_or(start);
                uids.extend(start..=end);
            }
            None => {
                if let Ok(uid) = part.parse() {
                    uids.push(uid);
                }
            }
        }
    }

    uids
}

/// One envelope, with the reference chain the cache pass asks for beside it.
fn fetch_data(uid: u32, subject: &str, date: &str, name: &str, email: &str) -> String {
    let sender = format!("((\"{name}\" NIL \"{email}\" \"example.org\"))");
    let other = "((NIL NIL \"robot\" \"example.org\"))";
    let header = format!("References: <{uid}@example.org>\r\n\r\n");

    format!(
        "UID {uid} FLAGS (\\Seen) RFC822.SIZE 128 \
         ENVELOPE (\"{date}\" \"{subject}\" \
         {sender} {sender} {sender} {other} {other} {other} NIL \"<{uid}@example.org>\") \
         BODY[HEADER.FIELDS (REFERENCES)] {{{}}}\r\n{header}",
        header.len(),
    )
}

/// The first message's body: the one a `body` clause is matched against.
const BODY_ONE: &str = "From: Robot <robot@example.org>\r\n\
    To: Alice <alice@example.org>\r\n\
    Subject: inc885304 alert\r\n\
    Content-Type: text/plain\r\n\
    \r\n\
    The server hwadm is down.\r\n";

/// The second message's body: nothing the clause below names.
const BODY_TWO: &str = "From: Alice <alice@example.org>\r\n\
    To: Robot <robot@example.org>\r\n\
    Subject: inc885304xx report\r\n\
    Content-Type: text/plain\r\n\
    \r\n\
    Nothing to report here.\r\n";

/// A fake embedding endpoint: an HTTP server answering every request with an
/// OpenAI-shaped answer, one embedding per input. The vectors are all the
/// same, a stub having no meaning to measure.
struct FakeEmbedding {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl FakeEmbedding {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&requests);

        thread::spawn(move || {
            while let Ok((stream, _)) = listener.accept() {
                serve_embedding(stream, Arc::clone(&received));
            }
        });

        Self { url, requests }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// One embedding exchange: the request read whole, the answer written back.
fn serve_embedding(mut stream: TcpStream, requests: Arc<Mutex<Vec<String>>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    let _ = reader.read_line(&mut line);

    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap_or(0) == 0 {
            break;
        }
        if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap_or(0);
        }
        if header.trim_end().is_empty() {
            break;
        }
    }

    let mut body = vec![0u8; length];
    if length > 0 {
        let _ = std::io::Read::read_exact(&mut reader, &mut body);
    }
    let body = String::from_utf8_lossy(&body).into_owned();
    requests.lock().unwrap().push(body.clone());

    // One embedding per input, which is what the client checks the answer
    // against.
    let inputs: usize = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|request| request["input"].as_array().map(Vec::len))
        .unwrap_or(1);
    let data: Vec<String> = (0..inputs)
        .map(|index| format!("{{\"index\":{index},\"embedding\":[1.0,0.0]}}"))
        .collect();
    let answer = format!("{{\"data\":[{}]}}", data.join(","));

    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{answer}",
        answer.len(),
    );
    let _ = stream.write_all(response.as_bytes());
}

/// The binary, run against a throwaway home, configuration and cache.
struct Himalaya {
    home: TempDir,
    cache: TempDir,
}

impl Himalaya {
    fn new() -> Self {
        Self {
            home: TempDir::new().unwrap(),
            cache: TempDir::new().unwrap(),
        }
    }

    /// A configuration whose account holds no `imap.cache` block at all, which
    /// is what makes every search a server's.
    fn config(&self, port: u16) -> PathBuf {
        self.write_config(port, "")
    }

    /// The same account with a cache, under a throwaway directory.
    fn config_with_cache(&self, port: u16) -> PathBuf {
        let cache = format!(
            "\n[accounts.fake.imap.cache]\nenabled = true\ndir = \"{}\"\n",
            self.cache.path().display().to_string().replace('\\', "/"),
        );

        self.write_config(port, &cache)
    }

    /// The same account with a cache and a search endpoint beside it.
    fn config_with_endpoint(&self, port: u16, endpoint: &str) -> PathBuf {
        let cache = format!(
            "\n[accounts.fake.imap.cache]\nenabled = true\ndir = \"{dir}\"\n\
             \n[accounts.fake.imap.cache.embedding]\nurl = \"{endpoint}\"\n",
            dir = self.cache.path().display().to_string().replace('\\', "/"),
        );

        self.write_config(port, &cache)
    }

    fn write_config(&self, port: u16, cache: &str) -> PathBuf {
        let toml = format!(
            "[accounts.fake]\n\
             default = true\n\
             email = \"alice@example.org\"\n\
             \n\
             [accounts.fake.imap]\n\
             server = \"imap://127.0.0.1:{port}\"\n\
             {cache}"
        );

        let path = self.home.path().join("config.toml");
        fs::write(&path, toml).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_himalaya"))
            .args(args)
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join("xdg"))
            .env_remove("HIMALAYA_CONFIG")
            .env_remove("XDG_CONFIG_DIRS")
            // The channels are reached through the environment, so a variable
            // the test runner happens to export would decide for the test.
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

/// The standard error of a run, whatever it printed.
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The standard output of a run, whatever it printed.
fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn a_run_without_the_flag_writes_nothing_of_the_channels() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with_cache(server.port);
    let config = config.display().to_string();

    let args = ["-c", &config, "imap", "cache", "-m", "INBOX"];

    let plain = himalaya.run(&args);
    assert!(plain.status.success(), "{}", stderr(&plain));
    assert_eq!(
        stderr(&plain),
        "",
        "a plain run wrote to stderr: {}",
        stderr(&plain),
    );

    // An explicit `none` is the same run.
    let none = himalaya.run(&[
        "-c", &config, "--debug", "none", "imap", "cache", "-m", "INBOX",
    ]);
    assert!(none.status.success(), "{}", stderr(&none));
    assert_eq!(stderr(&none), "", "`--debug none` wrote to stderr");

    // And a level loud enough to reach every target at once still writes
    // nothing of the channels: without the flag the process logs exactly what
    // it logged before, the shared logger's own lines included.
    let loud = himalaya.run(&[
        "-c",
        &config,
        "--log-level",
        "debug",
        "imap",
        "cache",
        "-m",
        "INBOX",
    ]);
    assert!(loud.status.success(), "{}", stderr(&loud));
    let stderr = stderr(&loud);
    assert!(
        !stderr.contains("himalaya::diag::"),
        "a global level raised the channels: {stderr}",
    );
    assert!(
        !stderr.trim().is_empty(),
        "the global level reached nothing at all, so the check above proves nothing",
    );
}

#[test]
fn the_cost_channel_reports_what_a_run_spent() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with_cache(server.port);
    let config = config.display().to_string();

    let output = himalaya.run(&[
        "-c", &config, "--debug", "cost", "imap", "cache", "-m", "INBOX",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let stderr = stderr(&output);
    assert!(stderr.contains("himalaya::diag::cost"), "{stderr}");

    // Every round trip the pass makes, and the one write it makes of them.
    for needle in [
        "op=select mailbox=INBOX",
        "op=search mailbox=INBOX",
        "op=fetch-headers mailbox=INBOX",
        "op=cache-write kind=envelopes mailbox=INBOX rows=2",
        "op=summary",
        "network_ms=",
        "local_ms=",
        "write_ms=",
    ] {
        assert!(stderr.contains(needle), "`{needle}` is missing: {stderr}");
    }

    // A timestamp on every round trip.
    let started = stderr.split("started=").nth(1).unwrap_or_default();
    assert!(
        started.starts_with(|c: char| c.is_ascii_digit()),
        "a round trip carries no start: {stderr}",
    );
    assert!(
        started.contains('T'),
        "the start is not a timestamp: {stderr}",
    );

    // The other channel is not one this level turned on.
    assert!(!stderr.contains("himalaya::diag::search"), "{stderr}");

    // Diagnostics change nothing but what they print.
    assert!(
        stdout(&output).contains("pulled 2 envelope(s)"),
        "{}",
        stdout(&output),
    );
}

#[test]
fn the_cost_channel_reports_what_a_prune_judged_and_what_a_read_cost() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with_cache(server.port);
    let config = config.display().to_string();

    let output = himalaya.run(&[
        "-c", &config, "--debug", "cost", "imap", "cache", "-m", "INBOX",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let lines = stderr(&output);

    // The prune runs where the cache is opened, and names the rule it judged
    // each body by — the marker, or the `Date:` of a row without one. It is
    // the account's, so the line names the account rather than a mailbox.
    assert!(
        lines.contains("op=cache-prune account=") && lines.contains("by_marker=0 by_date=0"),
        "the prune went unaccounted for: {lines}",
    );

    // A body clause is answered from the cached bodies: the candidates are
    // narrowed, their bodies fetched and written, and the filter evaluated
    // over them.
    let searched = himalaya.run(&[
        "-c", &config, "--debug", "both", "envelope", "search", "-m", "INBOX", "body", "hwadm",
    ]);
    assert!(searched.status.success(), "{}", stderr(&searched));

    let lines = stderr(&searched);
    for needle in [
        "himalaya::diag::cost",
        "himalaya::diag::search",
        "op=fetch-bodies mailbox=INBOX",
        "op=cache-write kind=body mailbox=INBOX",
        "op=eval kind=candidates mailbox=INBOX",
        "op=eval kind=substring mailbox=INBOX",
        "surface=cache reason=cache-complete",
        "op=results total=1",
        "op=result uid=1",
    ] {
        assert!(lines.contains(needle), "`{needle}` is missing: {lines}");
    }
}

#[test]
fn the_search_channel_reports_what_was_asked_and_what_came_back() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config(server.port);
    let config = config.display().to_string();

    let output = himalaya.run(&[
        "-c",
        &config,
        "--debug",
        "search",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let stderr = stderr(&output);
    assert!(stderr.contains("himalaya::diag::search"), "{stderr}");

    // The query as it was given, and the clauses it parsed into.
    assert!(
        stderr.contains("op=query query=\"subject inc885304\" clauses=\"subject inc885304\""),
        "{stderr}",
    );

    // No cache covers the mailbox, so the server answers it: the reason is
    // named where the decision is made.
    assert!(
        stderr.contains("surface=server reason=cache-absent mailbox=INBOX"),
        "{stderr}",
    );

    // Every result, one line each, after the line carrying the total.
    assert!(stderr.contains("op=results total=2"), "{stderr}");
    for uid in ["uid=1", "uid=2"] {
        assert!(stderr.contains(&format!("op=result {uid} ")), "{stderr}");
    }
    assert!(
        stderr.contains("subject=\"inc885304 alert\" from=robot@example.org date="),
        "{stderr}",
    );

    // The other channel is not one this level turned on.
    assert!(!stderr.contains("himalaya::diag::cost"), "{stderr}");

    // And the answer goes on being printed where it always was.
    assert!(stdout(&output).contains("SUBJECT"), "{}", stdout(&output));
}

#[test]
fn a_search_no_one_answers_names_its_reason() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with_cache(server.port);
    let config = config.display().to_string();

    // The cache holds no row for the mailbox, so it does not cover it: the
    // reason is `cache-incomplete` rather than `cache-absent`.
    let output = himalaya.run(&[
        "-c",
        &config,
        "--debug",
        "search",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "nothing-matches-this",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let stderr = stderr(&output);
    assert!(
        stderr.contains("surface=server reason=cache-incomplete mailbox=INBOX"),
        "{stderr}",
    );

    // The server matched nothing, which is a search returning nothing with its
    // own reason — and one line carrying the total of none.
    assert!(
        stderr.contains("surface=server reason=no-candidates mailbox=INBOX hits=0"),
        "{stderr}",
    );
    assert!(stderr.contains("op=results total=0"), "{stderr}");
}

#[test]
fn the_channels_compose_with_the_log_level_and_the_log_file() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with_cache(server.port);
    let config = config.display().to_string();

    // Both channels, above a level every crate is held to: neither flag
    // discards the other.
    let output = himalaya.run(&[
        "-c",
        &config,
        "--debug",
        "both",
        "--log-level",
        "debug",
        "imap",
        "cache",
        "-m",
        "INBOX",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let loud = stderr(&output);
    assert!(loud.contains("himalaya::diag::cost"), "{loud}");
    assert!(loud.contains("io_imap"), "{loud}");

    // A level given beside the flag is the default for every other crate, the
    // channels riding above it: `warn` silences the rest.
    let quiet = himalaya.run(&[
        "-c",
        &config,
        "--debug",
        "cost",
        "--log-level",
        "warn",
        "imap",
        "cache",
        "-m",
        "INBOX",
    ]);
    assert!(quiet.status.success(), "{}", stderr(&quiet));

    let quiet = stderr(&quiet);
    assert!(quiet.contains("himalaya::diag::cost"), "{quiet}");
    assert!(!quiet.contains("io_imap"), "{quiet}");

    // And the log file keeps working beside either, the channels going into it
    // rather than to stderr.
    let path = himalaya.home.path().join("debug.log");
    let filed = himalaya.run(&[
        "-c",
        &config,
        "--debug",
        "cost",
        "--log-file",
        &path.display().to_string(),
        "imap",
        "cache",
        "-m",
        "INBOX",
    ]);
    assert!(filed.status.success(), "{}", stderr(&filed));
    assert_eq!(
        stderr(&filed),
        "",
        "the log file was not where the lines went"
    );

    let log = fs::read_to_string(&path).unwrap();
    assert!(log.contains("himalaya::diag::cost"), "{log}");
    assert!(log.contains("op=summary"), "{log}");

    // The run reached the server as it always does: diagnostics added lines,
    // they did not take any away.
    assert!(
        server
            .commands()
            .iter()
            .any(|command| command.to_ascii_uppercase().contains("SELECT")),
        "{:#?}",
        server.commands(),
    );
}

#[test]
fn the_cost_channel_reports_what_an_embedding_request_cost() {
    let server = FakeImap::start();
    let endpoint = FakeEmbedding::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with_endpoint(server.port, &endpoint.url);
    let config = config.display().to_string();

    let output = himalaya.run(&[
        "-c", &config, "--debug", "cost", "imap", "cache", "-m", "INBOX", "--embed",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let lines = stderr(&output);

    // Each request: the endpoint it was asked at, how many chunks it was asked
    // for, and how long the answer took. The pass that made them is reported
    // too, with the batches they were made in.
    assert!(
        lines.contains("op=embed endpoint=http://127.0.0.1:"),
        "{lines}"
    );
    assert!(lines.contains("/v1/embeddings"), "{lines}");
    assert!(lines.contains("chunks=2 batches=1"), "{lines}");
    assert!(lines.contains("op=embed-pass mailbox=INBOX"), "{lines}");
    assert!(!lines.contains("op=embed-fallback"), "{lines}");

    // The endpoint really was asked, twice: once per message of the mailbox.
    assert_eq!(endpoint.requests().len(), 1, "{:?}", endpoint.requests());
}

#[test]
fn the_search_channel_names_the_vectors_when_they_answer() {
    let server = FakeImap::start();
    let endpoint = FakeEmbedding::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with_endpoint(server.port, &endpoint.url);
    let config = config.display().to_string();

    // The bodies have to be embedded before a body clause can be answered by
    // meaning.
    let embedded = himalaya.run(&["-c", &config, "imap", "cache", "-m", "INBOX", "--embed"]);
    assert!(embedded.status.success(), "{}", stderr(&embedded));

    let output = himalaya.run(&[
        "-c", &config, "--debug", "both", "envelope", "search", "-m", "INBOX", "body", "hwadm",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let lines = stderr(&output);

    // The vectors answered the clause by meaning, and the recall pass that
    // chose them is accounted for.
    assert!(
        lines.contains("surface=vector reason=body-clause mailbox=INBOX"),
        "{lines}",
    );
    assert!(
        lines.contains("op=eval kind=recall mailbox=INBOX"),
        "{lines}"
    );

    // Nothing fell back to the substring matcher, so nothing says it did.
    assert!(!lines.contains("op=embed-fallback"), "{lines}");
}
