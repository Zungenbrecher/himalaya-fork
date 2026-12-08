//! # himalaya-secret
//!
//! The credentials, kept apart from the configuration.
//!
//! A configuration names a credential instead of carrying it:
//!
//! ```toml
//! imap.sasl.plain.password.command = ["himalaya-secret", "get", "yanfeng"]
//! ```
//!
//! The store keeps one entry per account, the IMAP and SMTP blocks of an
//! account sharing the authorization code its provider issued. The value never
//! sits in clear on disk: the key belongs to the operating system, scoped to
//! the user, and the blob is filed in the platform's own safe place.
//!
//! `set` and `delete` need a terminal, a credential being a person's answer.
//! `get` asks nothing, which is what lets the mail client run unattended.

use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

#[cfg(unix)]
/// The service name the store is filed under on macOS and Linux.
const SERVICE: &str = "himalaya";
#[cfg(unix)]
/// The account name the single store blob is filed under.
const ACCOUNT: &str = "store";

/// Releases the console Windows gives this program when a shell captures it.
///
/// A console subsystem binary started by a hidden shell — `PP="$(himalaya-secret
/// get …)"` in a script — is handed a console of its own, because the parent's
/// was hidden rather than shared. The window shows for the length of one
/// credential lookup and disappears, which reads as a flicker several times a
/// second when a caller asks often.
///
/// Detached only when nothing is watching: a console attached by a person is
/// theirs, and `set` asks for a masked password on it.
#[cfg(windows)]
fn detach_console_when_captured() {
    use std::io::IsTerminal;

    if std::io::stdout().is_terminal() {
        return;
    }

    // SAFETY: `FreeConsole` takes no arguments and has no preconditions beyond a
    // process; it fails harmlessly on one that owns no console. The streams are
    // already a pipe, so nothing this program prints is lost by releasing it.
    unsafe {
        windows_sys::Win32::System::Console::FreeConsole();
    }
}

#[cfg(not(windows))]
fn detach_console_when_captured() {}

fn main() -> Result<()> {
    detach_console_when_captured();

    let args: Vec<String> = std::env::args().skip(1).collect();

    let mut rewrite = false;
    let mut oauth = false;
    let mut client_id = None;
    let mut tenant = None;
    let mut rest: Vec<&str> = Vec::new();

    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--rewrite" => {
                rewrite = true;
                index += 1;
            }
            "--oauth" => {
                oauth = true;
                index += 1;
            }
            "--client-id" => {
                client_id = args.get(index + 1).cloned();
                index += 2;
            }
            "--tenant" => {
                tenant = args.get(index + 1).cloned();
                index += 2;
            }
            other => {
                rest.push(other);
                index += 1;
            }
        }
    }

    match rest.first().copied() {
        Some("set") => set(
            rest.get(1).map(|id| id.to_string()),
            oauth,
            client_id,
            tenant,
        ),
        Some("get") => get(rest.get(1).map(|id| id.to_string())),
        Some("list" | "ls") => list(),
        Some("delete" | "rm") => delete(rest.get(1).map(|id| id.to_string())),
        Some("import") => import(rest.get(1).map(|path| path.to_string()), rewrite),
        Some("-h" | "--help" | "help") | None => {
            usage();
            Ok(())
        }
        Some(other) => bail!(
            "unknown command `{other}`: expected set, get, list, delete or import"
        ),
    }
}

/// Sets an entry: a masked literal, or, for an `--oauth` account, the grant
/// an authorization returns.
///
/// One command covers both because, to a caller, a password and an access
/// token are the same thing: a secret it gets and hands to a server.
fn set(
    id: Option<String>,
    oauth: bool,
    client_id: Option<String>,
    tenant: Option<String>,
) -> Result<()> {
    let id = id.context("`set` needs an entry name, such as `yanfeng`")?;

    if oauth {
        return authorize(&id, client_id, tenant);
    }

    let value = prompt_secret(&format!("Authorization code for {id}"))?;

    if value.is_empty() {
        bail!("nothing typed, the store is left unchanged");
    }

    let mut store = Store::load()?;
    store.0.insert(id.clone(), Entry::Password(value));
    store.save()?;

    println!("Stored `{id}`, {} entry(ies) held.", store.0.len());

    Ok(())
}

/// Prints a credential, for `password.command`.
///
/// An OAuth entry is refreshed first when its cached token has expired, the
/// new one written back before it is printed, so a caller never sees a stale
/// token and never has to think about expiry.
fn get(id: Option<String>) -> Result<()> {
    let id = id.context("`get` needs an entry name")?;

    let mut store = Store::load()?;

    let Some(entry) = store.0.get(&id).cloned() else {
        bail!("no entry named `{id}`, add one with `himalaya-secret set {id}`");
    };

    let value = match entry {
        Entry::Password(value) => value,
        Entry::OAuth(grant) => oauth::access_token(&mut store, &id, grant)?,
    };

    println!("{value}");

    Ok(())
}

/// Lists the entry names, never the values.
fn list() -> Result<()> {
    let store = Store::load()?;

    if store.0.is_empty() {
        println!("The store holds no entry.");
        return Ok(());
    }

    for id in store.0.keys() {
        println!("{id}");
    }

    Ok(())
}

/// Removes an entry.
fn delete(id: Option<String>) -> Result<()> {
    let id = id.context("`delete` needs an entry name")?;

    let mut store = Store::load()?;

    if store.0.remove(&id).is_none() {
        bail!("no entry named `{id}`");
    }

    store.save()?;
    println!("Deleted `{id}`.");

    Ok(())
}

/// Asks the terminal for a masked secret.
///
/// A credential is a person's answer, so a run without a terminal fails at
/// once rather than waiting for one nobody will type.
fn prompt_secret(prompt: &str) -> Result<String> {
    use std::io::IsTerminal;

    if !std::io::stdin().is_terminal() {
        bail!(
            "no terminal to ask for the credential on: \
             run this yourself in a terminal"
        );
    }

    pimalaya_cli::prompt::secret(prompt).map_err(|err| anyhow!("Prompt secret error: {err}"))
}

/// Moves the credentials a configuration carries in clear into the store.
///
/// The value never reaches the terminal: it goes from the file being read to
/// the encrypted blob, which is what makes a forgotten credential recoverable
/// without printing it. `--rewrite` then leaves the configuration naming the
/// store instead of carrying the value.
fn import(path: Option<String>, rewrite: bool) -> Result<()> {
    let path = path
        .map(PathBuf::from)
        .or_else(default_config_path)
        .context("no configuration path: name one, or write `~/.config/himalaya/config.toml`")?;

    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))?;

    let config: toml::Value =
        toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;

    let accounts = config
        .get("accounts")
        .and_then(toml::Value::as_table)
        .with_context(|| format!("no [accounts] table in {}", path.display()))?;

    let mut imported: BTreeMap<String, String> = BTreeMap::new();

    for (name, account) in accounts {
        let mut found = Vec::new();
        walk_raw_secrets(account, &mut Vec::new(), &mut found);

        for (field, value) in found {
            match imported.get(name) {
                Some(held) if held != &value => eprintln!(
                    "note: `{name}` holds more than one credential ({field}); keeping the first"
                ),
                _ => {
                    imported.insert(name.clone(), value);
                }
            }
        }
    }

    if imported.is_empty() {
        println!("No `*.raw` credential found in {}.", path.display());
        return Ok(());
    }

    let mut store = Store::load()?;

    for (name, value) in &imported {
        store.0.insert(name.clone(), Entry::Password(value.clone()));
    }

    store.save()?;

    let names: Vec<&str> = imported.keys().map(String::as_str).collect();
    println!(
        "Imported {} account(s): {}",
        names.len(),
        names.join(", ")
    );

    if rewrite {
        rewrite_config(&path, &text, &names)?;
    }

    Ok(())
}

/// The configuration `import` reads when none is named.
fn default_config_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("HIMALAYA_CONFIG") {
        return Some(PathBuf::from(path));
    }

    let dir = dirs::config_dir()?.join("himalaya").join("config.toml");
    if dir.exists() {
        return Some(dir);
    }

    let home = dirs::home_dir()?.join(".himalayarc");
    if home.exists() {
        return Some(home);
    }

    None
}

/// Collects every `*.raw` credential an account table holds, with its field.
fn walk_raw_secrets(value: &toml::Value, path: &mut Vec<String>, out: &mut Vec<(String, String)>) {
    match value {
        toml::Value::Table(table) => {
            for (key, value) in table {
                path.push(key.clone());
                walk_raw_secrets(value, path, out);
                path.pop();
            }
        }
        toml::Value::String(secret) => {
            let holder = path.iter().rev().nth(1).map(String::as_str);
            let is_raw = path.last().map(String::as_str) == Some("raw");
            // NOTE: only a SASL block carries the credential the mail client
            // authenticates with; an embedding or proxy key is not one.
            let in_sasl = path.iter().any(|segment| segment == "sasl");

            if is_raw
                && in_sasl
                && matches!(holder, Some("password" | "passwd" | "token"))
                && !secret.is_empty()
            {
                out.push((path.join("."), secret.clone()));
            }
        }
        _ => {}
    }
}

/// Points the configuration at the store, dropping the literal it carried.
fn rewrite_config(path: &std::path::Path, text: &str, names: &[&str]) -> Result<()> {
    use toml_edit::{Array, DocumentMut, Item, Value};

    let mut doc: DocumentMut = text
        .parse()
        .with_context(|| format!("parse {} for rewriting", path.display()))?;

    let accounts = doc
        .get_mut("accounts")
        .and_then(Item::as_table_mut)
        .with_context(|| format!("no [accounts] table in {}", path.display()))?;

    let mut rewritten = 0;

    for (name, account) in accounts.iter_mut() {
        let name = name.get().to_string();

        if !names.contains(&name.as_str()) {
            continue;
        }

        let Some(account) = account.as_table_mut() else {
            continue;
        };

        for backend in ["imap", "smtp", "sieve"] {
            let Some(backend) = account.get_mut(backend).and_then(Item::as_table_mut) else {
                continue;
            };
            let Some(sasl) = backend.get_mut("sasl").and_then(Item::as_table_mut) else {
                continue;
            };

            for (mechanism, config) in sasl.iter_mut() {
                // NOTE: `passwd` is the PLAIN field and `password` its
                // documented alias, so a configuration may spell either.
                let fields: &[&str] = match mechanism.get() {
                    "plain" => &["passwd", "password"],
                    "login" | "scram-sha-256" => &["password"],
                    "oauthbearer" | "xoauth2" => &["token"],
                    _ => continue,
                };

                let Some(config) = config.as_table_mut() else {
                    continue;
                };
                let Some(secret) = config
                    .iter_mut()
                    .find(|(key, _)| fields.contains(&key.get()))
                    .map(|(_, secret)| secret)
                else {
                    continue;
                };

                // NOTE: a dotted key parses as a table, an inline one as an
                // inline table; both spellings name the same secret.
                let carries_raw = secret
                    .as_table()
                    .map(|table| table.contains_key("raw"))
                    .or_else(|| {
                        secret
                            .as_inline_table()
                            .map(|table| table.contains_key("raw"))
                    });

                if carries_raw != Some(true) {
                    continue;
                }

                let mut command = Array::new();
                command.push("himalaya-secret");
                command.push("get");
                command.push(name.clone());

                let mut replacement = toml_edit::InlineTable::new();
                replacement.insert("command", Value::Array(command));

                *secret = Item::Value(Value::InlineTable(replacement));
                rewritten += 1;
            }
        }
    }

    std::fs::write(path, doc.to_string())
        .with_context(|| format!("write {}", path.display()))?;

    println!(
        "Rewrote {} line(s) in {} to name the store instead of carrying the value.",
        rewritten,
        path.display()
    );

    Ok(())
}

fn usage() {
    println!(
        "\
himalaya-secret — the credentials behind the configuration

Usage: himalaya-secret <COMMAND> [ENTRY]

Commands:
  set <ENTRY>     Store a credential: a masked literal, or with --oauth the
                  grant an authorization returns (opens the browser)
  get <ENTRY>     Print the credential, for `password.command`; an OAuth grant
                  is refreshed first when its token has expired
  list            List the entry names, never the values
  delete <ENTRY>  Remove an entry
  import [PATH]   Move the `*.raw` credentials a configuration carries into
                  the store, without printing them; `--rewrite` then leaves
                  the configuration naming the store

Options:
  --oauth             Authorize instead of asking for a literal
  --client-id <ID>    The application registered in Azure, for --oauth
  --tenant <TENANT>   Its directory, `consumers` by default
  --rewrite           Rewrite the configuration `import` read

The configuration names an entry, not the value:

  imap.sasl.plain.password.command = [\"himalaya-secret\", \"get\", \"yanfeng\"]
  msgraph.auth.token.command = [\"himalaya-secret\", \"get\", \"hot\"]

One entry per account, and one command for both kinds: to a caller a password
and an access token are the same thing."
    );
}

/// One entry: a literal password, or an OAuth grant kept alive by refresh.
///
/// Untagged so a store written before OAuth existed — a plain string per
/// entry — still reads as `Password` with no migration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum Entry {
    Password(String),
    OAuth(OAuthEntry),
}

/// An OAuth grant: the refresh token is the durable part, the access token
/// a cached value that expires.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct OAuthEntry {
    /// Distinguishes the entry from a literal password.
    kind: String,
    /// The provider the grant came from, `microsoft` today.
    provider: String,
    /// The application the user registered with the provider.
    client_id: String,
    /// The directory the grant was issued in, `consumers` for a personal one.
    tenant: String,
    /// The long-lived credential, used to mint access tokens.
    refresh_token: String,
    /// The cached access token, refreshed when it has expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_token: Option<String>,
    /// Unix seconds when the cached access token stops being usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
}

/// The store: one credential per entry name, held as one blob.
struct Store(BTreeMap<String, Entry>);

impl Store {
    /// Reads the store, an absent one reading as empty.
    fn load() -> Result<Self> {
        let Some(bytes) = backend::load()? else {
            return Ok(Self(BTreeMap::new()));
        };

        let entries = serde_json::from_slice(&bytes).context("read the credential store")?;

        Ok(Self(entries))
    }

    /// Writes the store, the whole blob replacing what was held.
    fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.0).context("write the credential store")?;
        backend::save(&bytes)
    }
}

/// Windows: DPAPI, the key held by the system for the current user.
#[cfg(target_os = "windows")]
mod backend {
    use std::path::PathBuf;

    use anyhow::{Context, Result};
    use windows_sys::Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };

    /// The blob's path, `HIMALAYA_SECRET_DIR` overriding the config directory.
    fn store_path() -> Result<PathBuf> {
        let dir = match std::env::var_os("HIMALAYA_SECRET_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => dirs::config_dir()
                .context("no configuration directory")?
                .join("himalaya"),
        };

        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;

        Ok(dir.join("secrets.enc"))
    }

    pub fn load() -> Result<Option<Vec<u8>>> {
        let path = store_path()?;

        let encrypted = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
        };

        let input = CRYPT_INTEGER_BLOB {
            cbData: encrypted.len() as u32,
            pbData: encrypted.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: both blobs describe live buffers, and the output is freed
        // below whatever the call answers.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };

        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("decrypt the credential store");
        }

        let plain = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
        let plain = plain.to_vec();

        unsafe { LocalFree(output.pbData as HLOCAL) };

        Ok(Some(plain))
    }

    pub fn save(bytes: &[u8]) -> Result<()> {
        let path = store_path()?;

        let input = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: as above, the input outliving the call and the output being
        // freed once copied.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };

        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("encrypt the credential store");
        }

        let encrypted = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
        let encrypted = encrypted.to_vec();

        unsafe { LocalFree(output.pbData as HLOCAL) };

        std::fs::write(&path, &encrypted).with_context(|| format!("write {}", path.display()))?;

        Ok(())
    }
}

/// macOS: a Keychain generic password, the session unlocking it.
#[cfg(target_os = "macos")]
mod backend {
    use anyhow::{Context, Result};
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    /// The Keychain answer for "no such item", which reads as an empty store.
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    pub fn load() -> Result<Option<Vec<u8>>> {
        match get_generic_password(super::SERVICE, super::ACCOUNT) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(err) => Err(err).context("read the Keychain item"),
        }
    }

    pub fn save(bytes: &[u8]) -> Result<()> {
        // NOTE: the whole blob replaces what was held, so a stale item goes
        // first; the delete failing means there was none to delete.
        let _ = delete_generic_password(super::SERVICE, super::ACCOUNT);

        set_generic_password(super::SERVICE, super::ACCOUNT, bytes)
            .context("write the Keychain item")
    }
}

/// Linux and the other unices: Secret Service, through `secret-tool`.
#[cfg(all(unix, not(target_os = "macos")))]
mod backend {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    use anyhow::{Context, Result, bail};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    pub fn load() -> Result<Option<Vec<u8>>> {
        let output = Command::new("secret-tool")
            .args(["lookup", "service", super::SERVICE, "account", super::ACCOUNT])
            .output();

        let output = match output {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => bail!(
                "`secret-tool` is missing: install libsecret-tools, \
                 or name a `password.raw` in the configuration"
            ),
            Err(err) => return Err(err).context("run secret-tool"),
        };

        // NOTE: a non-zero status is how an absent entry reads.
        if !output.status.success() {
            return Ok(None);
        }

        let encoded = String::from_utf8(output.stdout).context("decode secret-tool output")?;
        let bytes = STANDARD
            .decode(encoded.trim())
            .context("decode the credential store")?;

        Ok(Some(bytes))
    }

    pub fn save(bytes: &[u8]) -> Result<()> {
        let encoded = STANDARD.encode(bytes);

        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                "himalaya credentials",
                "service",
                super::SERVICE,
                "account",
                super::ACCOUNT,
            ])
            .stdin(Stdio::piped())
            .spawn()
            .context("run secret-tool: is libsecret-tools installed?")?;

        child
            .stdin
            .as_mut()
            .context("secret-tool stdin")?
            .write_all(encoded.as_bytes())
            .context("feed secret-tool")?;

        let status = child.wait().context("wait for secret-tool")?;

        if !status.success() {
            bail!("secret-tool store failed: {status}");
        }

        Ok(())
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    /// A dotted `password.raw` is replaced by the store reference.
    #[test]
    fn a_dotted_credential_is_rewritten() {
        let dir = isolate("rewrite");
        let path = dir.join("config.toml");

        let text = "\
[accounts.x]
imap.sasl.plain.username = \"u\"
imap.sasl.plain.password.raw = \"v\"
";
        std::fs::write(&path, text).unwrap();

        rewrite_config(&path, text, &["x"]).unwrap();

        let rewritten = std::fs::read_to_string(&path).unwrap();

        assert!(rewritten.contains("command"), "the store is named: {rewritten}");
        assert!(rewritten.contains("himalaya-secret"), "{rewritten}");
        assert!(!rewritten.contains("raw"), "the literal is gone: {rewritten}");
        assert!(rewritten.contains("username"), "siblings are kept: {rewritten}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An isolated directory, so a test never touches the real store.
    fn isolate(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("himalaya-secret-test-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: the tests run one at a time, each naming its own directory.
        unsafe { std::env::set_var("HIMALAYA_SECRET_DIR", &dir) };
        dir
    }

    #[test]
    fn the_blob_round_trips_through_dpapi() {
        let dir = isolate("roundtrip");

        let stored = Store(BTreeMap::from([(
            "yanfeng".to_string(),
            Entry::Password("code-1".to_string()),
        )]));
        stored.save().unwrap();

        let blob = std::fs::read(dir.join("secrets.enc")).unwrap();
        assert!(
            !blob.windows(5).any(|w| w == b"code-"),
            "the ciphertext must not hold the value"
        );

        let read = Store::load().unwrap();

        assert!(matches!(
            read.0.get("yanfeng"),
            Some(Entry::Password(value)) if value == "code-1"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_absent_store_reads_as_empty() {
        let dir = isolate("absent");

        let read = Store::load().unwrap();

        assert!(read.0.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Authorizes an entry with Microsoft through PKCE and a loopback redirect.
///
/// This is the flow Thunderbird uses. A device code is not an option against
/// the application it registers: that application does not allow public
/// client flows, so the code it hands out is refused at the device-login
/// page. PKCE needs no such permission, only a browser and a local socket.
fn authorize(id: &str, client_id: Option<String>, tenant: Option<String>) -> Result<()> {
    let client_id = client_id.context(
        "`set --oauth` needs --client-id, the application you registered in Azure \
         (Entra → App registrations)",
    )?;
    // NOTE: `common` covers personal, work and school accounts; `consumers`
    // would lock the grant to personal ones only.
    let tenant = tenant.unwrap_or_else(|| "common".to_owned());

    pkce::authorize(id, &client_id, &tenant)
}

/// Microsoft OAuth 2.0, device code grant and refresh grant.
mod oauth {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use anyhow::{Context, Result, bail};
    use serde_json::Value;

    use super::{Entry, OAuthEntry, Store};

    /// The Graph mailbox only, plus offline access. A token request cannot
    /// mix Graph and Outlook IMAP/SMTP scopes: they belong to two different
    /// resources, and Microsoft answers `AADSTS70011` when one request names
    /// both.
    pub(super) const SCOPE: &str = "https://graph.microsoft.com/User.Read \
                         https://graph.microsoft.com/Mail.ReadWrite \
                         https://graph.microsoft.com/Mail.Send \
                         https://graph.microsoft.com/MailboxFolder.ReadWrite \
                         offline_access";

    /// Seconds before the deadline a token is already treated as expired.
    const REFRESH_MARGIN: i64 = 60;

    pub fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    /// An agent that does not turn a 4xx into an error: `authorization_pending`
    /// is the expected answer while the person is still at the browser.
    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent()
    }

    fn post_form(url: &str, form: &[(&str, &str)]) -> Result<Value> {
        let mut response = agent().post(url).send_form(form.iter().copied())?;
        let body = response.body_mut().read_to_string()?;
        serde_json::from_str(&body).context("read the OAuth response as JSON")
    }

    pub struct DeviceCode {
        pub verification_uri: String,
        pub user_code: String,
        pub device_code: String,
        pub interval: u64,
    }

    pub struct Tokens {
        pub access_token: String,
        pub refresh_token: String,
        pub expires_in: i64,
    }

    /// Asks Microsoft for a code the person can approve in a browser.
    pub fn device_code(client_id: &str, tenant: &str) -> Result<DeviceCode> {
        let url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/devicecode");

        let json = post_form(&url, &[("client_id", client_id), ("scope", SCOPE)])?;

        if let Some(error) = json.get("error") {
            bail!(
                "device code request failed: {error}: {}",
                json.get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            );
        }

        Ok(DeviceCode {
            verification_uri: json
                .get("verification_uri")
                .and_then(Value::as_str)
                .context("no verification_uri in the response")?
                .to_owned(),
            user_code: json
                .get("user_code")
                .and_then(Value::as_str)
                .context("no user_code in the response")?
                .to_owned(),
            device_code: json
                .get("device_code")
                .and_then(Value::as_str)
                .context("no device_code in the response")?
                .to_owned(),
            interval: json.get("interval").and_then(Value::as_u64).unwrap_or(5),
        })
    }

    /// Polls the token endpoint until the person approves, or gives up.
    pub fn await_tokens(client_id: &str, tenant: &str, grant: &DeviceCode) -> Result<Tokens> {
        let url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");

        let deadline = std::time::Instant::now() + Duration::from_secs(900);

        loop {
            if std::time::Instant::now() > deadline {
                bail!("authorization timed out: run `login` again");
            }

            let json = post_form(
                &url,
                &[
                    ("client_id", client_id),
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", &grant.device_code),
                ],
            )?;

            if let Some(tokens) = tokens_of(&json) {
                return Ok(tokens);
            }

            match json.get("error").and_then(Value::as_str).unwrap_or("") {
                "authorization_pending" => {
                    std::thread::sleep(Duration::from_secs(grant.interval));
                }
                "slow_down" => {
                    std::thread::sleep(Duration::from_secs(grant.interval + 5));
                }
                other => bail!(
                    "authorization failed: {other}: {}",
                    json.get("error_description")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                ),
            }
        }
    }

    /// Mints a fresh access token from a refresh token.
    pub fn refresh(client_id: &str, tenant: &str, refresh_token: &str) -> Result<Tokens> {
        let url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");

        let json = post_form(
            &url,
            &[
                ("client_id", client_id),
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("scope", SCOPE),
            ],
        )?;

        tokens_of(&json).with_context(|| format!("refresh failed: {json}"))
    }

    /// Answers the token an entry should hand out, refreshing when expired.
    ///
    /// The refreshed grant is written back before the value is returned, so
    /// the next caller starts from the new expiry rather than the old one.
    pub fn access_token(store: &mut Store, id: &str, grant: OAuthEntry) -> Result<String> {
        let valid = match (&grant.access_token, grant.expires_at) {
            (Some(_), Some(expires_at)) => now() + REFRESH_MARGIN < expires_at,
            _ => false,
        };

        if valid {
            return Ok(grant.access_token.expect("checked above"));
        }

        let tokens = refresh(&grant.client_id, &grant.tenant, &grant.refresh_token).with_context(|| {
            format!(
                "the authorization for `{id}` can no longer be refreshed: \
                 run `himalaya account password {id}` again"
            )
        })?;

        // NOTE: a refresh response may omit the refresh token, in which case
        // the one held is still the valid one.
        let refresh_token = if tokens.refresh_token.is_empty() {
            grant.refresh_token.clone()
        } else {
            tokens.refresh_token
        };

        store.0.insert(
            id.to_owned(),
            Entry::OAuth(OAuthEntry {
                access_token: Some(tokens.access_token.clone()),
                expires_at: Some(now() + tokens.expires_in),
                refresh_token,
                ..grant
            }),
        );
        store.save()?;

        Ok(tokens.access_token)
    }

    fn tokens_of(json: &Value) -> Option<Tokens> {
        Some(Tokens {
            access_token: json.get("access_token")?.as_str()?.to_owned(),
            refresh_token: json
                .get("refresh_token")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            expires_in: json.get("expires_in").and_then(Value::as_i64).unwrap_or(3600),
        })
    }

    /// Exchanges the code the loopback redirect carried for tokens.
    pub fn exchange_code(
        client_id: &str,
        tenant: &str,
        code: &str,
        verifier: &str,
        redirect: &str,
    ) -> Result<Tokens> {
        let url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");

        let json = post_form(
            &url,
            &[
                ("client_id", client_id),
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect),
                ("code_verifier", verifier),
                ("scope", SCOPE),
            ],
        )?;

        if let Some(error) = json.get("error") {
            bail!(
                "token request failed: {error}: {}",
                json.get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            );
        }

        tokens_of(&json).context("no tokens in the response")
    }
}


/// Microsoft OAuth 2.0 with PKCE and a loopback redirect.
///
/// This is the flow Thunderbird uses, and the one a device code cannot
/// replace: the application Thunderbird registers does not allow public
/// client flows, so the code it hands out is refused at the device-login
/// page. PKCE asks for no such permission, only a browser and a socket on
/// the loopback.
mod pkce {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    use anyhow::{Context, Result, bail};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};

    use super::{Entry, OAuthEntry, Store, oauth};

    pub fn authorize(id: &str, client_id: &str, tenant: &str) -> Result<()> {
        let verifier = verifier();
        let challenge = challenge(&verifier);

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let redirect = format!("http://localhost:{port}");

        let scope = oauth::SCOPE.replace(' ', "%20");
        let url = format!(
            "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize\
             ?client_id={client_id}&response_type=code&redirect_uri={redirect}\
             &response_mode=query&scope={scope}\
             &code_challenge={challenge}&code_challenge_method=S256"
        );

        println!("Opening the browser to sign in and approve.");
        if open::that(&url).is_err() {
            println!("Open this yourself:\n{url}");
        }

        let (mut stream, _) = listener.accept()?;
        let mut buf = [0u8; 8192];
        let read = stream.read(&mut buf)?;
        let request = String::from_utf8_lossy(&buf[..read]);
        let code = redirect_code(&request)?;

        let body = "<html><body>Authorized. You may close this window.</body></html>";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());

        let tokens = oauth::exchange_code(client_id, tenant, &code, &verifier, &redirect)?;

        let mut store = Store::load()?;
        store.0.insert(
            id.to_owned(),
            Entry::OAuth(OAuthEntry {
                kind: "oauth".to_owned(),
                provider: "microsoft".to_owned(),
                client_id: client_id.to_owned(),
                tenant: tenant.to_owned(),
                refresh_token: tokens.refresh_token,
                access_token: Some(tokens.access_token),
                expires_at: Some(oauth::now() + tokens.expires_in),
            }),
        );
        store.save()?;

        println!(
            "Authorized `{id}`. From now on `himalaya-secret get {id}` \
             refreshes the token by itself."
        );
        Ok(())
    }

    fn verifier() -> String {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("the system randomness");
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn challenge(verifier: &str) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
    }

    fn redirect_code(request: &str) -> Result<String> {
        let target = request
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .context("no request target in the redirect")?;
        let query = target.split_once('?').map(|(_, query)| query).unwrap_or("");

        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_encoding::percent_decode_str(value)
                .decode_utf8()
                .context("the redirect carries a non-UTF-8 value")?;
            match key {
                "code" => return Ok(value.into_owned()),
                "error" => bail!("authorization refused: {value}"),
                _ => {}
            }
        }

        bail!("the redirect carried no code")
    }
}
