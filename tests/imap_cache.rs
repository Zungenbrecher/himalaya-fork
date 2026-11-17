//! # IMAP cache
//!
//! A cache pass lists the uids a mailbox holds, and lists them by search:
//! the set is what it wants, its order being nobody's business. Asking for
//! them through SORT instead — as the default `REVERSE DATE` criteria made
//! it do — costs a server without the extension a fallback pass over the
//! whole mailbox, which is what made `imap cache` unusable against 163 and
//! Feishu.
//!
//! The server here advertises no SORT, the shape of both of those, and the
//! test asserts on what it received: one SEARCH, one FETCH, no SORT.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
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
        Self::serving(false)
    }

    /// A server whose mailbox is mostly a machine's: ten copies of one alert
    /// from one sender, and one message from a person.
    fn start_bulk() -> Self {
        Self::serving(true)
    }

    fn serving(bulk: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::clone(&commands);

        thread::spawn(move || {
            // A test may run the binary more than once — a pass to repeat is
            // a pass to compare — so the fake outlives its first session.
            while let Ok((stream, _)) = listener.accept() {
                serve(stream, Arc::clone(&received), bulk);
            }
        });

        Self { port, commands }
    }

    fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }
}

/// The IMAP exchange of one cache pass, scripted.
fn serve(stream: TcpStream, commands: Arc<Mutex<Vec<String>>>, bulk: bool) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);

    // No SORT among the capabilities, which is what 163 and Feishu
    // advertise and what sends a sorted search down its fallback.
    let _ = writer.write_all(b"* OK [CAPABILITY IMAP4rev1] fake imap server ready\r\n");

    // The mailbox a `SELECT` left selected, which is what the answers to the
    // commands after it are the answers of.
    let mut selected = String::from("INBOX");

    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        let command = line.trim_end().to_string();
        line.clear();
        commands.lock().unwrap().push(command.clone());

        if writer
            .write_all(answer(&command, bulk, &mut selected).as_bytes())
            .is_err()
        {
            return;
        }
    }
}

fn answer(command: &str, bulk: bool, selected: &mut String) -> String {
    let tag = command.split_whitespace().next().unwrap_or("A").to_string();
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
             * LIST (\\HasNoChildren) \"/\" \"Archive\"\r\n\
             {tag} OK done\r\n"
        );
    }
    if upper.contains("SELECT") || upper.contains("EXAMINE") {
        *selected = named_mailbox(command);
        let exists = if selected.eq_ignore_ascii_case("Archive") {
            1
        } else if bulk {
            11
        } else {
            2
        };
        let uidnext = exists + 1;
        return format!(
            "* FLAGS (\\Seen)\r\n\
             * {exists} EXISTS\r\n\
             * OK [UIDVALIDITY 1] uidvalidity is 1\r\n\
             * OK [UIDNEXT {uidnext}] uidnext is {uidnext}\r\n\
             {tag} OK [READ-WRITE] mailbox selected\r\n"
        );
    }
    if upper.contains("SEARCH") {
        let uids: Vec<String> = if selected.eq_ignore_ascii_case("Archive") {
            vec!["3".to_string()]
        } else {
            (1..=if bulk { 11 } else { 2 })
                .map(|uid| uid.to_string())
                .collect()
        };
        return format!("* SEARCH {}\r\n{tag} OK done\r\n", uids.join(" "));
    }
    if upper.contains("FETCH") {
        // The terms pass asks for the bodies, the cache pass for the
        // envelopes: the whole-message section `BODY.PEEK[]` is what tells
        // the two apart, the cache pass asking for one header beside them.
        if upper.contains("BODY.PEEK[]") {
            return if bulk {
                bulk_bodies(command, &tag)
            } else {
                format!(
                    "* 1 FETCH (UID 1 BODY[] {{{}}}\r\n{})\r\n\
                     * 2 FETCH (UID 2 BODY[] {{{}}}\r\n{})\r\n\
                     {tag} OK done\r\n",
                    BODY_ONE.len(),
                    BODY_ONE,
                    BODY_TWO.len(),
                    BODY_TWO,
                )
            };
        }

        // NOTE: every uid the pass searched for is answered, so a fixture
        // is the mailbox it says it is.
        if selected.eq_ignore_ascii_case("Archive") {
            // The one message of the mailbox, answering the first message of
            // the inbox: a conversation crossing folders is what the tree is
            // for, and what no listing of one mailbox can draw.
            return format!(
                "* 3 FETCH ({})\r\n{tag} OK done\r\n",
                fetch_data_answering(
                    3,
                    "Re: inc885304 alert",
                    "Sun, 19 Jul 2026 10:00:00 +0000",
                    ("Alice", "alice"),
                    "<1@example.org>",
                ),
            );
        }

        return if bulk {
            bulk_envelopes(&tag)
        } else {
            format!(
                "* 1 FETCH ({})\r\n* 2 FETCH ({})\r\n{tag} OK done\r\n",
                fetch_data(
                    1,
                    "inc885304 alert",
                    "Fri, 17 Jul 2026 10:00:00 +0000",
                    ("Robot", "robot")
                ),
                fetch_data(
                    2,
                    "inc885304xx report",
                    "Sat, 18 Jul 2026 10:00:00 +0000",
                    ("Robot", "robot")
                ),
            )
        };
    }

    format!("{tag} OK done\r\n")
}

/// The mailbox a `SELECT` or `EXAMINE` command names.
fn named_mailbox(command: &str) -> String {
    let mut words = command.split_whitespace();

    while let Some(word) = words.next() {
        if word.eq_ignore_ascii_case("select") || word.eq_ignore_ascii_case("examine") {
            return words
                .next()
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
        }
    }

    String::new()
}

/// The eleven envelopes of the bulk fixture: ten copies of one alert from
/// `robot@example.org`, and one message from a person.
fn bulk_envelopes(tag: &str) -> String {
    let mut lines = String::new();

    for uid in 1..=10 {
        lines.push_str(&format!(
            "* {uid} FETCH ({})\r\n",
            fetch_data(
                uid,
                &format!("Lock alert - batch qvaryfaldb{}", uid + 12),
                "Fri, 17 Jul 2026 10:00:00 +0000",
                ("Robot", "robot"),
            )
        ));
    }

    lines.push_str(&format!(
        "* 11 FETCH ({})\r\n{tag} OK done\r\n",
        fetch_data(
            11,
            "Question about the invoice",
            "Sat, 18 Jul 2026 10:00:00 +0000",
            ("Alice", "alice"),
        )
    ));

    lines
}

/// The bodies of the bulk fixture, answered for exactly the uids asked for:
/// what a pass that reads a machine's mail would have received, and the
/// person's alone when it leaves it unread.
fn bulk_bodies(command: &str, tag: &str) -> String {
    let mut lines = String::new();

    for uid in requested_uids(fetch_set(command)) {
        let body = if uid == 11 {
            BODY_PERSON.to_string()
        } else {
            format!("Content-Type: text/plain\r\n\r\nAlert {uid}: the server hwadm is down.\r\n")
        };

        lines.push_str(&format!(
            "* {uid} FETCH (UID {uid} BODY[] {{{}}}\r\n{body})\r\n",
            body.len()
        ));
    }

    lines.push_str(&format!("{tag} OK done\r\n"));
    lines
}

/// The set a `FETCH` command asks for.
fn fetch_set(command: &str) -> &str {
    let mut words = command.split_whitespace();

    while let Some(word) = words.next() {
        if word.eq_ignore_ascii_case("fetch") {
            return words.next().unwrap_or_default();
        }
    }

    ""
}

/// The uids a sequence set names: `11`, `1:3`, `1:3,7`.
fn requested_uids(set: &str) -> Vec<u32> {
    let mut uids = Vec::new();

    for part in set.split(',') {
        match part.split_once(':') {
            Some((first, last)) => {
                if let (Ok(first), Ok(last)) = (first.parse::<u32>(), last.parse::<u32>()) {
                    uids.extend(first..=last);
                }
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

fn fetch_data(uid: u32, subject: &str, date: &str, from: (&str, &str)) -> String {
    // The chain the fixture derives: the first message answers an ancestor
    // the mailbox does not hold, and so does every other, an untouched
    // ancestor leaving each of them the root of its own conversation.
    let references = match uid {
        1 => "<0@example.org>".to_string(),
        uid => format!("<gone-{uid}@example.org> <0@example.org>"),
    };

    fetch_data_answering(uid, subject, date, from, &references)
}

/// The same answer, its chain given rather than derived.
fn fetch_data_answering(
    uid: u32,
    subject: &str,
    date: &str,
    from: (&str, &str),
    references: &str,
) -> String {
    // NOTE: an ENVELOPE carries exactly ten fields — date, subject, from,
    // sender, reply-to, to, cc, bcc, in-reply-to and message-id — and a
    // response with one too many is dropped whole.
    let sender = format!("((\"{}\" NIL \"{}\" \"example.org\"))", from.0, from.1);
    let alice = "((NIL NIL \"alice\" \"example.org\"))";

    // The one header the envelope cannot carry, asked for in the same
    // fetch.
    let header = format!("References: {references}\r\n\r\n");

    format!(
        "UID {uid} FLAGS (\\Seen) RFC822.SIZE 128 \
         ENVELOPE (\"{date}\" \"{subject}\" \
         {sender} {sender} {sender} {alice} {alice} {alice} NIL \"<{uid}@example.org>\") \
         BODY[HEADER.FIELDS (REFERENCES)] {{{}}}\r\n{header}",
        header.len(),
    )
}

/// The first cached message's body: a text part naming a server and a
/// ticket, a signature below the delimiter, and a file attached.
///
/// NOTE: the body parts and the recipient are what the envelope the cache
/// holds does not carry — only the sender and the subject are read from
/// it.
const BODY_ONE: &str = "From: Robot <robot@example.org>\r\n\
    To: Alice <alice@example.org>\r\n\
    Subject: Lock alert - batch qvaryfaldb13\r\n\
    Content-Type: multipart/mixed; boundary=\"m\"\r\n\
    \r\n\
    --m\r\n\
    Content-Type: text/plain\r\n\
    \r\n\
    The server hwadm is down, see REQ1258982 and inc885304.\r\n\
    \r\n\
    -- \r\n\
    Jean Dupont, QAD Support\r\n\
    --m\r\n\
    Content-Type: application/vnd.ms-excel; name=\"Checking-1107.xlsx\"\r\n\
    Content-Disposition: attachment\r\n\
    \r\n\
    XLSX\r\n\
    --m--\r\n";

/// The second message: the same sender, another run number, and no file.
const BODY_TWO: &str = "From: Robot <robot@example.org>\r\n\
    To: Alice <alice@example.org>\r\n\
    Subject: Lock alert - batch qvaryfaldb14\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    \r\n\
    The server hwadm is down again.\r\n";

/// The one message the bulk fixture's mailbox holds from a person: the only
/// body a terms pass has any business fetching.
const BODY_PERSON: &str = "From: Alice <alice@example.org>\r\n\
    To: Robot <robot@example.org>\r\n\
    Subject: Question about the invoice\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    \r\n\
    Could you check REQ1258982 for me?\r\n";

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

    fn config_for(&self, port: u16) -> std::path::PathBuf {
        self.config_with(port, "")
    }

    /// The same configuration, with the lines an account adds under
    /// `imap.cache`.
    fn config_with(&self, port: u16, cache: &str) -> std::path::PathBuf {
        let toml = format!(
            "[accounts.fake]\n\
             default = true\n\
             email = \"alice@example.org\"\n\
             \n\
             [accounts.fake.imap]\n\
             server = \"imap://127.0.0.1:{port}\"\n\
             \n\
             [accounts.fake.imap.cache]\n\
             enabled = true\n\
             dir = \"{}\"\n\
             {cache}",
            self.cache.path().display().to_string().replace('\\', "/"),
        );

        let path = self.home.path().join("config.toml");
        fs::write(&path, toml).unwrap();
        path
    }

    /// A configuration with declared search surfaces: `account` carries the
    /// account-level lines, `surfaces` the `[[accounts.fake.search]]` blocks.
    fn config_routed(&self, port: u16, account: &str, surfaces: &str) -> std::path::PathBuf {
        let toml = format!(
            "[accounts.fake]\n\
             default = true\n\
             email = \"alice@example.org\"\n\
             {account}\n\
             \n\
             [accounts.fake.imap]\n\
             server = \"imap://127.0.0.1:{port}\"\n\
             \n\
             [accounts.fake.imap.cache]\n\
             enabled = true\n\
             dir = \"{}\"\n\
             \n\
             {surfaces}",
            self.cache.path().display().to_string().replace('\\', "/"),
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
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

#[test]
fn a_cache_pass_lists_uids_without_a_sort() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);

    let output = himalaya.run(&[
        "-c",
        &config.display().to_string(),
        "imap",
        "cache",
        "-m",
        "INBOX",
    ]);

    let commands = server.commands();
    assert!(
        output.status.success(),
        "`imap cache` failed with {:?}\nstdout: {}\nstderr: {}\n{commands:#?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("SEARCH")),
        "the cache pass listed no uids: {commands:#?}",
    );

    assert!(
        String::from_utf8_lossy(&output.stdout).contains("pulled 2 envelope(s)"),
        "the uids cached are not the mailbox's own: {}",
        String::from_utf8_lossy(&output.stdout),
    );

    assert!(
        !commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains(" SORT")),
        "the cache pass sorted its uids: {commands:#?}",
    );

    let fetches = commands
        .iter()
        .filter(|c| c.to_ascii_uppercase().contains(" FETCH"))
        .count();
    assert_eq!(
        fetches, 1,
        "the uids were fetched more than once, so an order was asked for first: {commands:#?}",
    );
}

/// The terms the cache holds for one UID, read straight out of its file.
fn cached_terms(cache_dir: &std::path::Path, uid: u32) -> Vec<String> {
    let conn = cache_connection(cache_dir);
    let mut stmt = conn
        .prepare("SELECT term FROM terms WHERE uid = ?1 ORDER BY term")
        .unwrap();
    let rows = stmt
        .query_map([uid], |row| row.get::<_, String>(0))
        .unwrap();

    rows.filter_map(|row| row.ok()).collect()
}

/// The `References` chain the cache holds for one UID, read straight out of
/// its file.
fn cached_refs(cache_dir: &std::path::Path, uid: u32) -> Vec<String> {
    let conn = cache_connection(cache_dir);
    let mut stmt = conn
        .prepare("SELECT reference FROM message_refs WHERE uid = ?1 ORDER BY rowid")
        .unwrap();
    let rows = stmt
        .query_map([uid], |row| row.get::<_, String>(0))
        .unwrap();

    rows.filter_map(|row| row.ok()).collect()
}

/// The cache's own SQLite file, opened read-only to the test.
fn cache_connection(cache_dir: &std::path::Path) -> rusqlite::Connection {
    let path = fs::read_dir(cache_dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "sqlite3"))
        .expect("the cache file");

    rusqlite::Connection::open(path).unwrap()
}

/// The UIDs the cache holds a body for: what a pass actually downloaded.
fn cached_bodies(cache_dir: &std::path::Path) -> Vec<u32> {
    let conn = cache_connection(cache_dir);
    let mut stmt = conn
        .prepare("SELECT uid FROM messages WHERE raw IS NOT NULL ORDER BY uid")
        .unwrap();
    let rows = stmt.query_map([], |row| row.get::<_, i64>(0)).unwrap();

    rows.filter_map(|row| row.ok())
        .map(|uid| uid as u32)
        .collect()
}

/// Forgets every reference the cache recorded, which is the state a file
/// written before the marker existed is in.
fn unmark_references(cache_dir: &std::path::Path) {
    let conn = cache_connection(cache_dir);
    conn.execute("UPDATE messages SET referenced_at = NULL", [])
        .unwrap();
}

/// How many messages the cache holds, bodies or not.
fn cached_messages(cache_dir: &std::path::Path) -> u32 {
    let conn = cache_connection(cache_dir);
    conn.query_row("SELECT COUNT(*) FROM messages", [], |row| {
        row.get::<_, i64>(0)
    })
    .unwrap() as u32
}

/// The `kept N term(s) over M distinct` a report printed.
fn kept(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    stdout
        .split("kept ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap_or_default()
        .to_string()
}

#[test]
fn a_terms_pass_keeps_the_names_a_body_says() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);
    let args = [
        "-c",
        &config.display().to_string(),
        "imap",
        "cache",
        "-m",
        "INBOX",
        "--terms",
    ];

    let output = himalaya.run(&args);
    let commands = server.commands();
    assert!(
        output.status.success(),
        "`imap cache --terms` failed with {:?}\nstdout: {}\nstderr: {}\n{commands:#?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("indexed 2 message(s)"),
        "the pass read no bodies: {}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("BODY.PEEK[]")),
        "the bodies were never asked for: {commands:#?}",
    );

    // The names the body says, the person it addresses and the file it
    // carries, read back out of the cache's own file.
    let terms = cached_terms(himalaya.cache.path(), 1);
    for term in [
        "hwadm",
        "req1258982",
        "Checking-1107.xlsx",
        "robot",
        "alice",
    ] {
        assert!(terms.contains(&term.to_string()), "{term}: {terms:?}");
    }

    // The signature below the delimiter is not what the message says.
    assert!(
        !terms
            .iter()
            .any(|term| term.contains("dupont") || term == "qad"),
        "{terms:?}",
    );

    // A term is derived state: the second pass derives the same ones.
    let again = himalaya.run(&args);
    assert!(again.status.success());
    assert_eq!(kept(&output), kept(&again), "indexing is not idempotent");
}

#[test]
fn a_search_ranks_and_shows_the_names_a_message_says() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);
    let config = config.display().to_string();

    let indexed = himalaya.run(&["-c", &config, "imap", "cache", "-m", "INBOX", "--terms"]);
    assert!(
        indexed.status.success(),
        "indexing failed: {}",
        String::from_utf8_lossy(&indexed.stderr),
    );

    // NOTE: both subjects carry `inc885304` — one as the name, the other
    // inside a longer word — so the substring matcher matches both and only
    // the terms tell which of them says it.
    let output = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    assert!(
        output.status.success(),
        "searching failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let hits = view["envelopes"].as_array().unwrap();
    let ids: Vec<&str> = hits
        .iter()
        .map(|envelope| envelope["id"].as_str().unwrap())
        .collect();

    // Non-API searches default to absolute `Date:` descending, whether the
    // answer comes from the cache or the server; terms stay decorations.
    assert_eq!(ids, ["2", "1"], "{view}");

    // And it wears the names it says, not the book it addresses.
    let shown: Vec<&str> = view["terms"]["1"]
        .as_array()
        .unwrap()
        .iter()
        .map(|term| term.as_str().unwrap())
        .collect();
    assert!(shown.contains(&"inc885304"), "{shown:?}");
    assert!(
        !shown.iter().any(|term| term.contains("robot")
            || term.contains("example")
            || term.contains("alice")),
        "{shown:?}",
    );

    // What it addresses is indexed either way: a search for the sender
    // finds it.
    let indexed = cached_terms(himalaya.cache.path(), 1);
    assert!(
        indexed.iter().any(|term| term.contains("robot")),
        "{indexed:?}",
    );

    // The message that only carries the letters says no term of its own.
    let other: Vec<&str> = view["terms"]["2"]
        .as_array()
        .map(|terms| terms.iter().map(|t| t.as_str().unwrap()).collect())
        .unwrap_or_default();
    assert!(!other.contains(&"inc885304"), "{other:?}");

    // An order the caller asked for is the caller's: the terms decorate a
    // listing, they do not overrule a question.
    let ordered = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
        "order",
        "by",
        "date",
        "desc",
    ]);
    let view: serde_json::Value = serde_json::from_slice(&ordered.stdout).unwrap();
    let ids: Vec<&str> = view["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|envelope| envelope["id"].as_str().unwrap())
        .collect();

    assert_eq!(ids, ["2", "1"], "{view}");

    // A search draws the column; a listing shows it not.
    let listed = himalaya.run(&["-c", &config, "envelope", "list", "-m", "INBOX"]);
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    assert!(!listed.contains("TERMS"), "{listed}");
    assert!(!listed.contains("THREAD"), "{listed}");

    let searched = himalaya.run(&[
        "-c",
        &config,
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    let searched = String::from_utf8_lossy(&searched.stdout).into_owned();
    assert!(searched.contains("TERMS"), "{searched}");
    assert!(searched.contains("inc885304"), "{searched}");
}

#[test]
fn a_terms_pass_leaves_a_machines_mail_unread() {
    let server = FakeImap::start_bulk();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);
    let config = config.display().to_string();

    let output = himalaya.run(&["-c", &config, "imap", "cache", "-m", "INBOX", "--terms"]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr),
    );

    // Ten copies of one alert from one sender is a machine, and the pass says
    // so: only the person's message was read.
    assert!(stdout.contains("indexed 1 message(s)"), "{stdout}");
    assert!(stdout.contains("skipped 10 bulk"), "{stdout}");

    // The machine's bodies are not in the cache at all — the fetch left them
    // where they were — while its envelopes are, so its mail stays findable.
    assert_eq!(cached_bodies(himalaya.cache.path()), [11]);
    assert_eq!(cached_messages(himalaya.cache.path()), 11);

    // And it is not indexed: the machine's mail carries no terms, where the
    // person's carries the name they asked about.
    assert!(cached_terms(himalaya.cache.path(), 1).is_empty());
    assert!(
        cached_terms(himalaya.cache.path(), 11).contains(&"req1258982".to_string()),
        "{:?}",
        cached_terms(himalaya.cache.path(), 11),
    );

    // The bodies it never asked for are exactly the ones it skipped.
    let commands = server.commands();
    let fetches: Vec<&String> = commands
        .iter()
        .filter(|command| command.to_ascii_uppercase().contains("BODY"))
        .collect();
    assert!(
        fetches.iter().all(|command| command.contains("11")),
        "a machine's body was asked for: {fetches:?}",
    );
}

#[test]
fn a_terms_pass_reads_the_ceiling_the_account_names() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with(server.port, "terms-ceiling = 1\n");

    let output = himalaya.run(&[
        "-c",
        &config.display().to_string(),
        "imap",
        "cache",
        "--terms",
    ]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let terms = cached_terms(himalaya.cache.path(), 1);

    // A word both messages say is above a ceiling of one; an identifier one
    // message says is below it, and a person the message names is a term
    // whatever the ceiling is.
    assert!(!terms.contains(&"hwadm".to_string()), "{terms:?}");
    assert!(!terms.contains(&"the".to_string()), "{terms:?}");
    assert!(terms.contains(&"req1258982".to_string()), "{terms:?}");
    assert!(terms.contains(&"robot".to_string()), "{terms:?}");
}

#[test]
fn a_run_asked_for_both_terms_and_vectors_answers_both() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);

    let output = himalaya.run(&[
        "-c",
        &config.display().to_string(),
        "imap",
        "cache",
        "--terms",
        "--embed",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    // The terms are done first and reported; the embedding then refuses for
    // want of an endpoint. A flag given is a flag answered — the run fails
    // rather than quietly dropping the half it could not do.
    assert!(stdout.contains("indexed 2 message(s)"), "{stdout}");
    assert!(!output.status.success(), "{stdout}{stderr}");
    assert!(
        format!("{stdout}{stderr}").contains("embedding"),
        "{stdout}{stderr}",
    );
}

#[test]
fn a_cache_pass_keeps_the_chain_a_message_carries() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);

    let output = himalaya.run(&[
        "-c",
        &config.display().to_string(),
        "imap",
        "cache",
        "-m",
        "INBOX",
    ]);
    let commands = server.commands();
    assert!(
        output.status.success(),
        "`imap cache` failed with {:?}\nstdout: {}\nstderr: {}\n{commands:#?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // The chain rode the same fetch as the envelope: one `FETCH` per batch,
    // the header asked for beside it and no round trip of its own.
    assert!(
        commands.iter().any(|c| c
            .to_ascii_uppercase()
            .contains("HEADER.FIELDS (REFERENCES)")),
        "the chain was never asked for: {commands:#?}",
    );
    assert_eq!(
        commands
            .iter()
            .filter(|c| c.to_ascii_uppercase().contains(" FETCH"))
            .count(),
        1,
        "the chain cost a fetch of its own: {commands:#?}",
    );

    // The ancestor the mailbox does not hold is kept as it is: what a reader
    // does with an absent one is the reader's business.
    assert_eq!(cached_refs(himalaya.cache.path(), 1), ["0@example.org"]);
    assert_eq!(
        cached_refs(himalaya.cache.path(), 2),
        ["gone-2@example.org", "0@example.org"],
        "the chain is kept in the order the header lists it",
    );
}

#[test]
fn a_search_covers_the_account_rather_than_a_mailbox() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);
    let config = config.display().to_string();

    // One mailbox is cached, terms and all, and covers itself; the account
    // holds another the cache never saw.
    let cached = himalaya.run(&["-c", &config, "imap", "cache", "-m", "INBOX", "--terms"]);
    assert!(
        cached.status.success(),
        "caching failed: {}",
        String::from_utf8_lossy(&cached.stderr),
    );
    let before = server.commands().len();

    // No `-m`: the search is the account's, so the message filed away in
    // `Archive` is found too — from the server, the cache not holding it.
    let output = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "subject",
        "inc885304",
    ]);
    assert!(
        output.status.success(),
        "searching failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let ids: Vec<&str> = view["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|envelope| envelope["id"].as_str().unwrap())
        .collect();

    // Account-wide cache and server answers share one absolute date order;
    // the mailbox that answered a hit does not change that order.
    assert_eq!(ids, ["3", "2", "1"], "{view}");

    // The cached mailbox was answered without being selected again, and the
    // one the cache does not hold was asked of the server.
    let asked: Vec<String> = server.commands()[before..].to_vec();
    let upper: Vec<String> = asked.iter().map(|c| c.to_ascii_uppercase()).collect();
    assert!(
        upper.iter().any(|c| c.contains("SELECT ARCHIVE")),
        "the mailbox the cache does not hold was never asked: {asked:#?}",
    );
    assert!(
        !upper.iter().any(|c| c.contains("SELECT INBOX")),
        "the cache answered for `INBOX`, which was selected anyway: {asked:#?}",
    );

    // An account-wide result carries no mailbox, and a UID is one mailbox's
    // number: two mailboxes holding the same one cannot be told apart by the
    // id a result wears, so no terms are shown rather than another
    // message's.
    assert_eq!(
        view.get("terms"),
        None,
        "an unnamed search showed terms: {view}"
    );

    // Naming the mailbox is the narrower question, and keeps the terms.
    let named = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    let view: serde_json::Value = serde_json::from_slice(&named.stdout).unwrap();
    let shown: Vec<&str> = view["terms"]["1"]
        .as_array()
        .expect("a named search shows the terms of the mailbox it named")
        .iter()
        .map(|term| term.as_str().unwrap())
        .collect();
    assert!(shown.contains(&"inc885304"), "{shown:?}");
}

#[test]
fn a_body_clause_is_answered_from_the_cached_bodies() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);
    let config = config.display().to_string();

    // The bodies come in with the terms, and those are what a body clause
    // reads.
    let cached = himalaya.run(&["-c", &config, "imap", "cache", "-m", "INBOX", "--terms"]);
    assert!(
        cached.status.success(),
        "caching failed: {}",
        String::from_utf8_lossy(&cached.stderr),
    );
    let before = server.commands().len();

    // A word only the first body says: the cache decides it, so the search
    // is not the server's.
    let output = himalaya.run(&[
        "-c",
        &config,
        "envelope",
        "search",
        "-m",
        "INBOX",
        "body",
        "req1258982",
    ]);
    assert!(
        output.status.success(),
        "searching failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let searched = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        searched.contains("alert"),
        "the message whose body says it is missing: {searched}",
    );
    assert!(
        !searched.contains("report"),
        "a message whose body does not say it was returned: {searched}",
    );

    // The clause was decided here: the server was never asked to search.
    let after: Vec<String> = server.commands().into_iter().skip(before).collect();
    assert!(
        !after.iter().any(|command| {
            let command = command.to_ascii_uppercase();
            command.contains("SEARCH") || command.contains("SORT")
        }),
        "the body clause was sent to the server: {after:#?}",
    );
}

#[test]
fn a_thread_pass_draws_the_conversations_of_every_mailbox() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);
    let config = config.display().to_string();

    for mailbox in ["INBOX", "Archive"] {
        let cached = himalaya.run(&["-c", &config, "imap", "cache", "-m", mailbox]);
        assert!(
            cached.status.success(),
            "caching `{mailbox}` failed: {}",
            String::from_utf8_lossy(&cached.stderr),
        );
    }

    let output = himalaya.run(&["-c", &config, "imap", "cache", "--threads"]);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr),
    );

    // Two conversations over three messages: the reply filed in `Archive`
    // answers the first message of `INBOX`, and the second message of
    // `INBOX` stands alone.
    assert!(
        stdout.contains("3 message(s) placed in 2 thread(s)"),
        "{stdout}",
    );

    assert_eq!(
        cached_thread(himalaya.cache.path(), 1),
        thread_of("1@example.org", None, 0)
    );
    assert_eq!(
        cached_thread(himalaya.cache.path(), 2),
        thread_of("2@example.org", None, 0)
    );
    assert_eq!(
        cached_thread(himalaya.cache.path(), 3),
        thread_of("1@example.org", Some("1@example.org"), 1),
        "a reply filed in another mailbox is drawn under what it answers",
    );

    // The column draws beside the terms, a search showing the conversation
    // each of its results belongs to.
    let plain = himalaya.run(&["-c", &config, "envelope", "search", "subject", "inc885304"]);
    let plain = String::from_utf8_lossy(&plain.stdout).into_owned();
    assert!(plain.contains("THREAD"), "{plain}");
    assert!(plain.contains("1@example.org"), "{plain}");

    // A result names the conversation it belongs to, wherever its mailbox
    // is: the identity rides the result, a UID being one mailbox's number.
    let searched = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "subject",
        "inc885304",
    ]);
    assert!(
        searched.status.success(),
        "searching failed: {}",
        String::from_utf8_lossy(&searched.stderr),
    );

    let view: serde_json::Value = serde_json::from_slice(&searched.stdout).unwrap();
    let shown: Vec<(&str, Option<&str>, Option<u64>)> = view["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|envelope| {
            (
                envelope["id"].as_str().unwrap(),
                envelope["thread"]["id"].as_str(),
                envelope["thread"]["depth"].as_u64(),
            )
        })
        .collect();

    // By date, each result wearing its conversation and how deep into it it
    // sits.
    assert_eq!(
        shown,
        [
            ("3", Some("1@example.org"), Some(1)),
            ("2", Some("2@example.org"), Some(0)),
            ("1", Some("1@example.org"), Some(0)),
        ],
        "{view}",
    );

    // Asked for by conversation, the reply is drawn beside what it answers
    // rather than where its own date would have put it.
    let threaded = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "--thread",
        "subject",
        "inc885304",
    ]);
    let view: serde_json::Value = serde_json::from_slice(&threaded.stdout).unwrap();
    let ids: Vec<&str> = view["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|envelope| envelope["id"].as_str().unwrap())
        .collect();

    assert_eq!(ids, ["3", "1", "2"], "{view}");
}

/// The conversation the cache holds for one UID: its thread, its parent and
/// its depth.
fn cached_thread(cache_dir: &std::path::Path, uid: u32) -> (String, Option<String>, u32) {
    let conn = cache_connection(cache_dir);
    conn.query_row(
        "SELECT thread_id, parent_id, depth FROM threads WHERE uid = ?1",
        [uid],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .unwrap()
}

fn thread_of(id: &str, parent: Option<&str>, depth: u32) -> (String, Option<String>, u32) {
    (id.to_string(), parent.map(str::to_string), depth)
}

#[test]
fn a_listing_asks_for_neither_the_chain_nor_a_body() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);

    let output = himalaya.run(&[
        "-c",
        &config.display().to_string(),
        "envelope",
        "list",
        "-m",
        "INBOX",
    ]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // What a listing costs is what it cost before the cache asked for the
    // chain: the chain rides the cache pass, not a page.
    let commands = server.commands();
    assert!(
        commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains(" FETCH")),
        "the listing fetched nothing: {commands:#?}",
    );
    assert!(
        !commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("REFERENCES")),
        "the listing asked for the chain: {commands:#?}",
    );
    assert!(
        !commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("BODY")),
        "the listing asked for a body: {commands:#?}",
    );
}

#[test]
fn a_forget_drops_the_bodies_nothing_referenced() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_for(server.port);
    let config = config.display().to_string();
    let cache_dir = himalaya.cache.path();

    // The bodies come in with the terms, which is the pass that downloads
    // them and so the pass that references them.
    let cached = himalaya.run(&["-c", &config, "imap", "cache", "-m", "INBOX", "--terms"]);
    assert!(
        cached.status.success(),
        "caching failed: {}",
        String::from_utf8_lossy(&cached.stderr),
    );
    assert_eq!(cached_bodies(cache_dir), vec![1, 2]);

    // The mail is three months old and the span is thirty days, but the
    // reference to it is the instant of the download: a body something has
    // just read is not one to forget.
    let before = server.commands().len();
    let kept = himalaya.run(&["-c", &config, "imap", "cache", "--forget-idle", "30d"]);
    assert!(
        kept.status.success(),
        "forgetting failed: {}",
        String::from_utf8_lossy(&kept.stderr),
    );
    assert!(
        String::from_utf8_lossy(&kept.stdout).contains("forgot 0 body(ies)"),
        "a body something referenced was forgotten: {}",
        String::from_utf8_lossy(&kept.stdout),
    );
    assert_eq!(cached_bodies(cache_dir), vec![1, 2]);

    // Forgetting is not caching: no mailbox was selected and no body was
    // asked for on the way.
    let during: Vec<String> = server.commands().into_iter().skip(before).collect();
    assert!(
        !during.iter().any(|command| {
            let command = command.to_ascii_uppercase();
            ["SELECT", "EXAMINE", "FETCH", "SEARCH"]
                .iter()
                .any(|word| command.contains(word))
        }),
        "forgetting pulled the mailbox: {during:#?}",
    );

    // `forever` is no age to forget past: it keeps every body, the same
    // answer the word leaves in `imap.cache.retention`...
    let forever = himalaya.run(&["-c", &config, "imap", "cache", "--forget-idle", "forever"]);
    assert!(
        forever.status.success(),
        "forgetting failed: {}",
        String::from_utf8_lossy(&forever.stderr),
    );
    assert!(
        String::from_utf8_lossy(&forever.stdout).contains("forgot no body"),
        "`forever` forgot something: {}",
        String::from_utf8_lossy(&forever.stdout),
    );

    // ... and a spelling that is no span at all is refused rather than
    // guessed at, so a run never drops bodies on a word nobody meant.
    let nonsense = himalaya.run(&["-c", &config, "imap", "cache", "--forget-idle", "30x"]);
    assert!(
        !nonsense.status.success(),
        "a span that is no span was accepted: {}",
        String::from_utf8_lossy(&nonsense.stdout),
    );
    assert!(
        String::from_utf8_lossy(&nonsense.stdout).contains("is no span to forget bodies by"),
        "the refusal names no reason: stdout {} stderr {}",
        String::from_utf8_lossy(&nonsense.stdout),
        String::from_utf8_lossy(&nonsense.stderr),
    );
    assert_eq!(cached_bodies(cache_dir), vec![1, 2]);

    // The same cache as a build before the marker left it: the bodies are
    // there and nothing recorded a reference to them, so their `Date:` is
    // what the span is applied to — and the mail is past it.
    unmark_references(cache_dir);

    let forgotten = himalaya.run(&["-c", &config, "imap", "cache", "--forget-idle", "30d"]);
    assert!(
        forgotten.status.success(),
        "forgetting failed: {}",
        String::from_utf8_lossy(&forgotten.stderr),
    );
    assert!(
        String::from_utf8_lossy(&forgotten.stdout).contains("forgot 2 body(ies)"),
        "the bodies past the span were kept: {}",
        String::from_utf8_lossy(&forgotten.stdout),
    );

    // The bodies go and nothing else does: the messages are still cached,
    // which is what a search still covering them means.
    assert!(
        cached_bodies(cache_dir).is_empty(),
        "a body past the span is still in the cache",
    );
    assert_eq!(
        cached_messages(cache_dir),
        2,
        "the envelopes went with the bodies",
    );
}

/// The Feishu declaration every routed test shares: one IMAP surface that
/// lists and reads but answers a keyword clause with an empty set.
const FEISHU_SURFACE: &str = "[[accounts.fake.search]]\n\
                              name = \"feishu-imap\"\n\
                              kind = \"imap\"\n\
                              endpoint = \"imaps://imap.feishu.cn:993\"\n\
                              auth = \"password\"\n\
                              full-text = false\n\
                              fields = [\"date\", \"flag\"]\n\
                              date = true\n\
                              timeout-ms = 5000\n";

/// The Gmail declaration: an IMAP surface that answers a keyword clause.
const GMAIL_SURFACE: &str = "[[accounts.fake.search]]\n\
                             name = \"gmail-imap\"\n\
                             kind = \"imap\"\n\
                             endpoint = \"imaps://imap.gmail.com:993\"\n\
                             auth = \"oauth2-user\"\n\
                             full-text = true\n\
                             fields = [\"subject\", \"from\", \"to\", \"date\"]\n\
                             date = true\n\
                             timeout-ms = 5000\n";

/// Fills the cache of the config's INBOX, the state every routed search
/// below starts from.
fn fill_cache(himalaya: &Himalaya, config: &str) {
    let pulled = himalaya.run(&["-c", config, "imap", "cache", "-m", "INBOX"]);
    assert!(
        pulled.status.success(),
        "caching failed: {}",
        String::from_utf8_lossy(&pulled.stderr),
    );
}

/// The commands the server saw since `before`, upper-cased: a search that
/// asks no server sends none of these words.
fn commands_since(server: &FakeImap, before: usize) -> Vec<String> {
    server.commands()[before..]
        .iter()
        .map(|command| command.to_ascii_uppercase())
        .collect()
}

#[test]
fn a_search_a_surface_cannot_take_asks_no_server_and_says_what_it_covers() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_routed(server.port, "", FEISHU_SURFACE);
    let config = config.display().to_string();

    fill_cache(&himalaya, &config);
    let before = server.commands().len();

    let output = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    assert!(
        output.status.success(),
        "searching failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();

    // The cache answered: both messages carry the letters, and no server
    // was asked — the Feishu surface cannot take a keyword clause, so it is
    // never offered one.
    assert_eq!(view["envelopes"].as_array().unwrap().len(), 2, "{view}");

    let provenance = &view["search"];
    assert_eq!(provenance["answeredBy"], "local", "{view}");
    assert_eq!(provenance["serverAsked"], false, "{view}");
    assert_eq!(provenance["cacheConsulted"], true, "{view}");
    assert_eq!(provenance["left"][0]["name"], "feishu-imap", "{view}");
    assert_eq!(provenance["left"][0]["reason"], "unsupported", "{view}");

    // What it covers is said with the answer: the fixture's two days, and
    // when the pull last knew.
    let coverage = &provenance["coverage"];
    assert!(
        coverage["since"]
            .as_str()
            .unwrap()
            .starts_with("2026-07-17"),
        "{view}"
    );
    assert!(
        coverage["until"]
            .as_str()
            .unwrap()
            .starts_with("2026-07-18"),
        "{view}"
    );
    assert!(coverage["at"].is_string(), "{view}");

    // And no server round trip happened at all: the search is answered
    // from what the cache holds, so there was nothing to SELECT, SEARCH
    // or FETCH.
    let sent = commands_since(&server, before);
    assert!(
        !sent
            .iter()
            .any(|c| c.contains("SELECT") || c.contains("SEARCH") || c.contains("FETCH")),
        "a local-first search asked the server: {sent:#?}",
    );
}

#[test]
fn a_search_falls_back_to_the_cache_naming_why() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_routed(server.port, "", FEISHU_SURFACE);
    let config = config.display().to_string();

    fill_cache(&himalaya, &config);
    let before = server.commands().len();

    let output = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    assert!(output.status.success(), "{:?}", output.status.code());

    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(view["envelopes"].as_array().unwrap().len(), 2, "{view}");

    // The keyword clause is one the Feishu surface does not declare, so it
    // is never offered: the fallback names `unsupported`, and the server
    // was never asked — an empty set posing as no match is what the
    // declaration exists to prevent.
    let provenance = &view["search"];
    assert_eq!(provenance["answeredBy"], "local", "{view}");
    assert_eq!(provenance["serverAsked"], false, "{view}");
    assert_eq!(provenance["cacheConsulted"], true, "{view}");
    assert_eq!(provenance["left"][0]["reason"], "unsupported", "{view}");

    let sent = commands_since(&server, before);
    assert!(
        !sent.iter().any(|c| c.contains("SEARCH")),
        "a clause the surface does not declare was offered to it: {sent:#?}",
    );
}

#[test]
fn a_search_is_answered_by_the_surface_that_can() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_routed(server.port, "", GMAIL_SURFACE);
    let config = config.display().to_string();

    // NOTE: the cache is filled, and the surface answers anyway — a surface
    // that declares the clause is asked before the cache is reached.
    fill_cache(&himalaya, &config);
    let before = server.commands().len();

    let output = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    assert!(output.status.success(), "{:?}", output.status.code());

    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(view["envelopes"].as_array().unwrap().len(), 2, "{view}");

    let provenance = &view["search"];
    assert_eq!(provenance["answeredBy"], "gmail-imap", "{view}");
    assert_eq!(provenance["serverAsked"], true, "{view}");
    assert_eq!(provenance["cacheConsulted"], false, "{view}");
    assert!(
        provenance["left"]
            .as_array()
            .map(Vec::is_empty)
            .unwrap_or(true),
        "{view}"
    );
    assert!(provenance.get("coverage").is_none(), "{view}");

    let sent = commands_since(&server, before);
    assert!(
        sent.iter().any(|c| c.contains("SEARCH")),
        "a surface that declares the clause was never asked: {sent:#?}",
    );
}

#[test]
fn a_search_a_surface_cannot_take_is_answered_by_the_cache() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_routed(server.port, "", FEISHU_SURFACE);
    let config = config.display().to_string();

    fill_cache(&himalaya, &config);

    let output = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    assert!(output.status.success(), "{:?}", output.status.code());

    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();

    // The one surface cannot take a keyword clause, so the cache answers and
    // the surface is left with its reason — the fallback is never silent.
    let provenance = &view["search"];
    assert_eq!(provenance["answeredBy"], "local", "{view}");
    assert_eq!(provenance["cacheConsulted"], true, "{view}");
    assert_eq!(provenance["left"][0]["reason"], "unsupported", "{view}");
    assert!(provenance["cache"]["hot"].is_object(), "{view}");
    assert!(provenance["cache"]["cold"].is_object(), "{view}");
}

#[test]
fn a_pull_is_bounded_by_the_window_the_cache_keeps() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with(server.port, "keep = \"30d\"\n");
    let config = config.display().to_string();

    let pulled = himalaya.run(&["-c", &config, "imap", "cache", "-m", "INBOX"]);
    assert!(
        pulled.status.success(),
        "caching failed: {}",
        String::from_utf8_lossy(&pulled.stderr),
    );

    // The listing the pull starts from is bounded the way a `since` clause
    // would bound it: what the window leaves out is never asked for.
    let commands = server.commands();
    assert!(
        commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("SENTSINCE")),
        "the pull listed the whole mailbox, its window unbounded: {commands:#?}",
    );

    assert!(
        String::from_utf8_lossy(&pulled.stdout).contains("pulled 2 envelope(s)"),
        "the uids cached are not the mailbox's own: {}",
        String::from_utf8_lossy(&pulled.stdout),
    );

    // And the pull counts as complete — what the window excludes does not
    // turn it partial — so a search is answered from the cache.
    let output = himalaya.run(&[
        "-c",
        &config,
        "--json",
        "envelope",
        "search",
        "-m",
        "INBOX",
        "subject",
        "inc885304",
    ]);
    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(view["envelopes"].as_array().unwrap().len(), 2, "{view}");
    assert_eq!(view["search"]["answeredBy"], "local", "{view}");
}

#[test]
fn a_pull_is_bounded_by_the_date_the_run_names() {
    let server = FakeImap::start();
    let himalaya = Himalaya::new();
    let config = himalaya.config_with(server.port, "");
    let config = config.display().to_string();

    let pulled = himalaya.run(&[
        "-c",
        &config,
        "imap",
        "cache",
        "-m",
        "INBOX",
        "--since",
        "2026-07-17",
    ]);
    assert!(
        pulled.status.success(),
        "caching failed: {}",
        String::from_utf8_lossy(&pulled.stderr),
    );

    // The run's own bound is the listing's: the server is asked for it, not
    // for the whole mailbox.
    let commands = server.commands();
    assert!(
        commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("SENTSINCE")),
        "the run's bound was not applied: {commands:#?}",
    );

    // And the report names the window it applied, so a caller can tell what
    // the run covered.
    let stdout = String::from_utf8_lossy(&pulled.stdout);
    assert!(
        stdout.contains("since 2026-07-17"),
        "the report does not name the window: {stdout}",
    );
}
