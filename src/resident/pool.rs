//! # Pool
//!
//! The connections a login holds, and who borrows which.
//!
//! A connection holds one folder at a time — IMAP gives a session one `SELECT` —
//! so which connection a command gets is a decision, not a detail. An account's
//! `imap.pool` is the budget; `imap.watch` spends one per watched folder on
//! listening; `imap.link` reserves connections for the folders that ask for them;
//! what is left is idle and answers any folder that asks.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, anyhow};
use pimalaya_config::toml::TomlConfig;

use crate::{
    account::context::Account,
    backend::Backend,
    config::Config,
    shared::client::EmailClient,
};

/// Every account's connections, by account name.
pub struct Pool {
    accounts: Mutex<HashMap<String, Arc<AccountPool>>>,
}

/// One account's connections, split by what they are for.
pub struct AccountPool {
    /// Connections reserved for a folder, by that folder's canonical spelling.
    pub reserved: HashMap<String, Vec<Arc<Slot>>>,
    /// Connections belonging to no folder, answering any that asks.
    pub idle: Vec<Arc<Slot>>,
}

/// One lendable connection.
///
/// The flag is what makes borrowing a choice rather than a race: a command claims
/// a slot whose flag is clear before it touches the mutex, so two commands never
/// both think they got the same connection.
pub struct Slot {
    pub cell: Mutex<Cell>,
    busy: AtomicBool,
    /// The folder this connection was opened for, absent for an idle one.
    pub reserved_for: Option<String>,
}

/// A borrowed connection, released when it is dropped.
pub struct Lease {
    slot: Arc<Slot>,
}

impl Lease {
    /// The connection itself, locked for the length of the borrow.
    pub fn cell(&self) -> MutexGuard<'_, Cell> {
        self.slot
            .cell
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.slot.busy.store(false, Ordering::Release);
    }
}

/// One account's client and the view of it a command needs.
pub struct Cell {
    pub account: Account,
    pub client: EmailClient,
    /// When this cell last answered something, which is what decides whether it
    /// is worth proving before the next borrow.
    pub touched: std::time::Instant,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    pub fn new() -> Self {
        Self {
            accounts: Mutex::new(HashMap::new()),
        }
    }

    /// Borrows the connection a command should use for this folder.
    ///
    /// A folder the account reserved takes one of its own; anything else takes an
    /// idle one. When every candidate is already lent, the borrow waits for the
    /// one it would have preferred — a busy pool is a queue, not an error.
    pub fn borrow(
        &self,
        name: &str,
        folder: Option<&str>,
        config_paths: &[PathBuf],
    ) -> Result<Lease> {
        let pool = self.account_pool(name, config_paths, None)?;

        let reserved = folder.and_then(|folder| {
            pool.reserved
                .get(crate::imap::cache::normalize_mailbox(folder))
        });

        if let Some(slots) = reserved
            && let Some(lease) = try_take(slots)
        {
            return Ok(lease);
        }

        if let Some(lease) = try_take(&pool.idle) {
            return Ok(lease);
        }

        let waiter = reserved
            .and_then(|slots| slots.first())
            .or_else(|| pool.idle.first())
            .ok_or_else(|| {
                anyhow!("account `{name}` holds no connection to borrow: `imap.pool` says none")
            })?;

        wait_for(waiter)
    }

    /// How long to wait between opening one connection and the next, when a
    /// login is warming a pool.
    ///
    /// 飞书 对单账号的建连速度有限制：一次开九条，服务器关掉五条，留下的还是
    /// `CLOSE_WAIT` —— 借出去的命令就卡在僵死连接上等超时。隔一秒一条建，九条
    /// 也就九秒，而 `login` 本来就要等它停当。
    const PREWARM_GAP: Duration = Duration::from_millis(900);

    /// Opens an account's connections before anything asks for them.
    ///
    /// What `login` calls before it answers. A pool built on first borrow makes
    /// that first command pay for every handshake at once — measured at 8.7 s
    /// for five connections against Feishu — which is the cost this exists to
    /// move off the caller.
    ///
    /// The connections are opened at a measured pace rather than at once: ask
    /// for nine in one breath and the server closes five of them, which is worse
    /// than not prewarming at all. A failure is not fatal: the next borrow opens
    /// what it needs.
    pub fn prewarm(&self, name: &str, config_paths: &[PathBuf]) -> Result<()> {
        self.account_pool(name, config_paths, Some(Self::PREWARM_GAP))
            .map(|_| ())
    }

    /// One account's connections, opened on first ask.
    fn account_pool(
        &self,
        name: &str,
        config_paths: &[PathBuf],
        gap: Option<Duration>,
    ) -> Result<Arc<AccountPool>> {
        let mut accounts = self
            .accounts
            .lock()
            .map_err(|_| anyhow!("the connection pool lock was poisoned"))?;

        if let Some(pool) = accounts.get(name) {
            return Ok(Arc::clone(pool));
        }

        let mut config =
            Config::from_paths_or_default(config_paths)?.ok_or_else(|| anyhow!(NO_CONFIG_HINT))?;

        let (account_name, account_config) = config
            .take_account(Some(name))?
            .ok_or_else(|| anyhow!("account `{name}` is not in the configuration"))?;

        let imap = account_config
            .imap
            .as_ref()
            .ok_or_else(|| anyhow!("account `{account_name}` declares no `imap` block"))?;

        let budget = imap.pool_size().unwrap_or(crate::config::DEFAULT_POOL);
        let link = imap.link.clone();

        // NOTE: 两层，彼此独立。
        //
        // `imap.pool` 是**临时**连接：命令借走一条用完还回来，池里始终有这么多
        // 条可借。
        //
        // `imap.link` 命名的文件夹各有**常驻**连接，盯着它们、已经 `SELECT` 好，
        // 不占 `imap.pool` 的额度。watcher 和扫描也一样在池外。
        //
        // 所以一个账号最多持有 `pool + link + watch + 1` 条。曾经这里从 pool 里
        // 扣掉 link，等于拿临时额度去养常驻连接 —— 那样写 5 条的账号实际只剩 3
        // 条可借，与配置说的不是一回事。
        let mut reserved: HashMap<String, Vec<Arc<Slot>>> = HashMap::new();

        // NOTE: 常驻连接先开，按文档里的顺序，让命令依赖的那些先存在。
        for (folder, count) in link {
            let key = crate::imap::cache::normalize_mailbox(&folder).to_owned();

            for _ in 0..count {
                let slot = open_slot(&account_name, config_paths, Some(key.clone()))?;
                reserved.entry(key.clone()).or_default().push(slot);
                pace(gap);
            }
        }

        let mut idle = Vec::new();

        for _ in 0..budget.max(1) {
            idle.push(open_slot(&account_name, config_paths, None)?);
            pace(gap);
        }

        let pool = Arc::new(AccountPool { reserved, idle });
        accounts.insert(name.to_owned(), Arc::clone(&pool));

        Ok(pool)
    }

    /// Forgets one account's connections, so the next borrow opens new ones.
    ///
    /// What a connection that failed its proof leaves behind: one that no longer
    /// answers is not worth lending again.
    pub fn forget(&self, name: &str) {
        if let Ok(mut accounts) = self.accounts.lock() {
            accounts.remove(name);
        }
    }

    /// Drops every connection, which is what a `shutdown` leaves behind.
    pub fn clear(&self) {
        if let Ok(mut accounts) = self.accounts.lock() {
            accounts.clear();
        }
    }
}

/// Holds a moment between two connections, when a caller asked for a pace.
fn pace(gap: Option<Duration>) {
    if let Some(gap) = gap {
        std::thread::sleep(gap);
    }
}

/// Takes the first free slot, if any is free.
fn try_take(slots: &[Arc<Slot>]) -> Option<Lease> {
    for slot in slots {
        if slot
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Some(Lease {
                slot: Arc::clone(slot),
            });
        }
    }

    None
}

/// Waits for one particular slot to come free.
fn wait_for(slot: &Arc<Slot>) -> Result<Lease> {
    loop {
        if slot
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(Lease {
                slot: Arc::clone(slot),
            });
        }

        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Opens one connection, for a folder or for whatever asks.
fn open_slot(
    name: &str,
    config_paths: &[PathBuf],
    reserved_for: Option<String>,
) -> Result<Arc<Slot>> {
    let mut config =
        Config::from_paths_or_default(config_paths)?.ok_or_else(|| anyhow!(NO_CONFIG_HINT))?;

    let (account_name, account_config) = config
        .take_account(Some(name))?
        .ok_or_else(|| anyhow!("account `{name}` is not in the configuration"))?;

    let (account, client) = EmailClient::new(config, &account_name, account_config, Backend::Auto)?;

    Ok(Arc::new(Slot {
        cell: Mutex::new(Cell {
            account,
            client,
            touched: std::time::Instant::now(),
        }),
        busy: AtomicBool::new(false),
        reserved_for,
    }))
}

/// What a missing configuration is told to run.
const NO_CONFIG_HINT: &str = "run `himalaya account add` first";
