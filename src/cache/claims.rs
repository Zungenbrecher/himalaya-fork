//! # Claims and jobs
//!
//! What each stored structure claims to cover, and what the run in flight is
//! doing.
//!
//! A claim is a statement about a range of mail, kept beside the structure it
//! describes rather than derived on every read: the envelopes' claim, the
//! bodies' claim and the index's claim are three rows of one table, each
//! answered separately because they disagree — a folder can hold every
//! envelope and a twentieth of its bodies.
//!
//! The rule every writer here keeps: **a claim may lag its rows, never lead
//! them**. `claimed_through_uid` is read off the rows that were committed, not
//! off what the server offered, so a run killed mid-way leaves a claim that
//! understates coverage. Understating is recoverable — the next pull refetches
//! — while overstating is a hole no later run reports.
//!
//! A job is the same idea for a run: which phase it reached, which folder, how
//! far into it. Written by the run at every batch boundary, in the same
//! transaction as the rows, so the two can never disagree.

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::params;

use super::ImapCache;

/// The three things a cache holds that can be claimed over.
pub const STRUCTURE_ENVELOPES: &str = "envelopes";
pub const STRUCTURE_BODIES: &str = "bodies";
pub const STRUCTURE_INDEX: &str = "index";
/// The suffix-automaton blocks, which are the one structure that is not per
/// folder: a fixed budget of blocks over the newest bodies, whichever folder
/// they came from.
pub const STRUCTURE_SAM: &str = "sam";

/// What one structure of one folder claims to cover.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Claim {
    pub account: String,
    pub folder: String,
    pub structure: String,
    /// How many rows of this structure the folder holds.
    pub covered: u32,
    /// How many messages the folder holds, the denominator of `covered`.
    pub total: u32,
    pub bytes: u64,
    pub from_uid: Option<u32>,
    pub to_uid: Option<u32>,
    /// The earliest and latest `Date:` of the covered rows.
    pub date_from: Option<String>,
    pub date_to: Option<String>,
    /// The highest UID a pull recorded, which may never exceed `to_uid`.
    pub claimed_through_uid: Option<u32>,
    /// The tokenizer the index was built with, `None` for the other two.
    pub tokenizer: Option<String>,
    /// Rows the index cannot answer for, whatever the cause.
    pub unparsable: u32,
    /// Whether `claimed_through_uid` was found not to exceed the rows.
    pub consistent: bool,
    /// When the claim was last counted from the rows, `None` when it has only
    /// ever been incremented.
    pub verified_at: Option<i64>,
}

/// One month of one claim, which is how a gap that is not a range is shown.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ClaimMonth {
    pub month: String,
    pub covered: u32,
    pub total: u32,
}

/// The run in flight.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Job {
    pub id: i64,
    pub account: String,
    pub kind: String,
    pub phase: String,
    pub state: String,
    /// The parameters the run was started with, carried so a resume repeats it
    /// rather than guessing.
    pub params: String,
    pub current_folder: Option<String>,
    pub cursor_uid: Option<u32>,
    pub done_count: u32,
    pub total_count: u32,
    pub bytes: u64,
    pub pid: u32,
    pub updated_at: i64,
    pub error: Option<String>,
}

/// The SQL condition selecting the rows a structure holds, empty for envelopes
/// which hold every message.
fn held_condition(structure: &str) -> &'static str {
    match structure {
        STRUCTURE_BODIES => "raw IS NOT NULL",
        STRUCTURE_INDEX => "rowid IN (SELECT rowid FROM messages_fts)",
        _ => "1 = 1",
    }
}

/// One place a claim and the rows it describes disagree.
#[derive(Clone, Debug)]
pub struct ClaimMismatch {
    pub folder: String,
    pub structure: String,
    pub field: &'static str,
    pub claimed: String,
    pub actual: String,
}

impl ImapCache {
    /// Compares every claim with the rows it describes, and reports the
    /// differences. Read-only: nothing is corrected here.
    ///
    /// What a claim is for is being believed: a search reads it to decide what it
    /// may answer from without asking. A claim that overstates is a search that
    /// answers short without saying so, and this is the check that finds one.
    pub fn verify_claims(&self, account: &str) -> Vec<ClaimMismatch> {
        let mut out = Vec::new();

        for claim in self.claims(account) {
            // NOTE: the automaton is not per folder and holds no rows: its blocks
            // live in files, and `sam verify` reads those.
            if claim.structure == STRUCTURE_SAM {
                continue;
            }

            let held = held_condition(&claim.structure);
            let sql = format!(
                "SELECT sum(CASE WHEN {held} THEN 1 ELSE 0 END),
                        count(*),
                        min(CASE WHEN {held} THEN uid END),
                        max(CASE WHEN {held} THEN uid END),
                        min(CASE WHEN {held} THEN substr(json_extract(envelope,'$.date'),1,10) END),
                        max(CASE WHEN {held} THEN substr(json_extract(envelope,'$.date'),1,10) END),
                        sum(CASE WHEN {held} THEN COALESCE(length(raw), 0) ELSE 0 END)
                   FROM messages
                  WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE"
            );

            let Ok(actual) = self.conn.query_row(&sql, params![account, claim.folder], |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?.unwrap_or(0) as u32,
                    row.get::<_, i64>(1)? as u32,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?.unwrap_or(0) as u64,
                ))
            }) else {
                continue;
            };

            let (covered, total, from_uid, to_uid, date_from, date_to, bytes) = actual;

            let mut compare = |field: &'static str, claimed: String, actual: String| {
                if claimed != actual {
                    out.push(ClaimMismatch {
                        folder: claim.folder.clone(),
                        structure: claim.structure.clone(),
                        field,
                        claimed,
                        actual,
                    });
                }
            };

            compare("covered", claim.covered.to_string(), covered.to_string());
            compare("total", claim.total.to_string(), total.to_string());
            compare(
                "from_uid",
                claim.from_uid.map(|v| v.to_string()).unwrap_or_default(),
                from_uid.map(|v| v.to_string()).unwrap_or_default(),
            );
            compare(
                "to_uid",
                claim.to_uid.map(|v| v.to_string()).unwrap_or_default(),
                to_uid.map(|v| v.to_string()).unwrap_or_default(),
            );
            compare(
                "date_from",
                claim.date_from.clone().unwrap_or_default(),
                date_from.unwrap_or_default(),
            );
            compare(
                "date_to",
                claim.date_to.clone().unwrap_or_default(),
                date_to.unwrap_or_default(),
            );
            compare("bytes", claim.bytes.to_string(), bytes.to_string());
        }

        out
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl ImapCache {
    /// Adds `delta` to what a structure claims, and moves its tail forward,
    /// never backward.
    ///
    /// Called once per batch, inside the transaction that wrote the batch, so
    /// the claim and the rows commit together or not at all.
    pub fn bump_claim(
        &self,
        account: &str,
        folder: &str,
        structure: &str,
        delta: u32,
        to_uid: Option<u32>,
        date_to: Option<&str>,
    ) -> Option<()> {
        let at = now();

        if self
            .conn
            .execute(
                "INSERT INTO claims (account, folder, structure, covered, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account, folder, structure) DO UPDATE SET
                     covered = covered + excluded.covered,
                     to_uid  = max(COALESCE(to_uid, 0), COALESCE(excluded.to_uid, 0)),
                     date_to = max(COALESCE(date_to, ''), COALESCE(excluded.date_to, '')),
                     updated_at = excluded.updated_at",
                params![account, folder, structure, delta, at],
            )
            .ok()?
            == 0
        {
            return None;
        }

        // The tail is moved in its own statement so the parameters name the
        // values this batch actually wrote, rather than an expression of them.
        if to_uid.is_some() || date_to.is_some() {
            self.conn
                .execute(
                    "UPDATE claims
                        SET to_uid  = max(COALESCE(to_uid, 0), COALESCE(?4, 0)),
                            date_to = max(COALESCE(date_to, ''), COALESCE(?5, ''))
                      WHERE account = ?1 AND folder = ?2 AND structure = ?3",
                    params![account, folder, structure, to_uid, date_to],
                )
                .ok()?;
        }

        Some(())
    }

    /// Rewrites a claim from the rows themselves.
    ///
    /// Run at the close of a folder, which is where an incremental count can be
    /// made exact again: a batch that was refused, a body dropped by retention
    /// or a row deleted by hand all leave the increment short, and nothing but
    /// counting fixes it.
    pub fn correct_claim(&self, account: &str, folder: &str, structure: &str) -> Option<()> {
        let held = held_condition(structure);
        let at = now();

        self.conn
            .execute(
                &format!(
                    "INSERT INTO claims (account, folder, structure, covered, total, bytes,
                                         from_uid, to_uid, date_from, date_to,
                                         claimed_through_uid, tokenizer, consistent,
                                         updated_at, verified_at)
                     SELECT ?1, ?2, ?3,
                            (SELECT count(*) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND {held}),
                            (SELECT count(*) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE),
                            (SELECT COALESCE(sum(length(raw)), 0) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND {held}),
                            (SELECT min(uid) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND {held}),
                            (SELECT max(uid) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND {held}),
                            (SELECT min(substr(json_extract(envelope,'$.date'),1,10)) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND {held}),
                            (SELECT max(substr(json_extract(envelope,'$.date'),1,10)) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE AND {held}),
                            (SELECT max(uid) FROM messages
                              WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE),
                            CASE WHEN ?3 = 'index' THEN 'trigram' ELSE NULL END,
                            1, ?4, ?4
                     ON CONFLICT(account, folder, structure) DO UPDATE SET
                         covered = excluded.covered,
                         total = excluded.total,
                         bytes = excluded.bytes,
                         from_uid = excluded.from_uid,
                         to_uid = excluded.to_uid,
                         date_from = excluded.date_from,
                         date_to = excluded.date_to,
                         claimed_through_uid = excluded.claimed_through_uid,
                         consistent = excluded.consistent,
                         updated_at = excluded.updated_at,
                         verified_at = excluded.verified_at"
                ),
                params![account, folder, structure, at],
            )
            .ok()?;

        Some(())
    }

    /// Records what the suffix-automaton blocks cover.
    ///
    /// Unlike the other three structures this one is not per folder, and its
    /// covered set is a sliding window: the blocks hold the newest bodies and
    /// drop the oldest, so the numbers here move backward as well as forward.
    /// That is why `total` stays zero — there is nothing for it to be a
    /// fraction of.
    #[allow(clippy::too_many_arguments)]
    pub fn write_sam_claim(
        &self,
        account: &str,
        from_date: &str,
        to_date: &str,
        docs: u32,
        bytes: u64,
    ) -> Option<()> {
        let at = now();

        self.conn
            .execute(
                "INSERT INTO claims (account, folder, structure, covered, total, bytes,
                                     from_uid, to_uid, date_from, date_to,
                                     consistent, updated_at, verified_at)
                 VALUES (?1, '', ?2, ?3, 0, ?4, NULL, NULL, ?5, ?6, 1, ?7, ?7)
                 ON CONFLICT(account, folder, structure) DO UPDATE SET
                     covered = excluded.covered,
                     bytes = excluded.bytes,
                     from_uid = excluded.from_uid,
                     to_uid = excluded.to_uid,
                     date_from = excluded.date_from,
                     date_to = excluded.date_to,
                     updated_at = excluded.updated_at,
                     verified_at = excluded.verified_at",
                params![account, STRUCTURE_SAM, docs as i64, bytes as i64, from_date, to_date, at],
            )
            .ok()?;

        Some(())
    }

    /// Rewrites every folder's claim of one structure in a single pass.
    ///
    /// Counting per folder costs a table scan each, and an account with thirty
    /// folders pays thirty of them for the same rows. This pays one: the groups
    /// come from `GROUP BY mailbox` rather than from a loop.
    pub fn correct_claims_all(&self, account: &str, structure: &str) -> Option<()> {
        let held = held_condition(structure);
        let at = now();

        let sql = format!(
            "INSERT INTO claims (account, folder, structure, covered, total, bytes,
                                 from_uid, to_uid, date_from, date_to,
                                 claimed_through_uid, tokenizer, consistent,
                                 updated_at, verified_at)
             SELECT ?1, m.mailbox, ?2,
                    sum(CASE WHEN {held} THEN 1 ELSE 0 END),
                    count(*),
                    sum(CASE WHEN {held} THEN COALESCE(length(m.raw), 0) ELSE 0 END),
                    min(CASE WHEN {held} THEN m.uid END),
                    max(CASE WHEN {held} THEN m.uid END),
                    min(CASE WHEN {held} THEN substr(json_extract(m.envelope,'$.date'),1,10) END),
                    max(CASE WHEN {held} THEN substr(json_extract(m.envelope,'$.date'),1,10) END),
                    max(m.uid),
                    CASE WHEN ?2 = 'index' THEN 'trigram' ELSE NULL END,
                    1, ?3, ?3
               FROM messages m
              WHERE m.account = ?1
              GROUP BY m.mailbox
             ON CONFLICT(account, folder, structure) DO UPDATE SET
                 covered = excluded.covered,
                 total = excluded.total,
                 bytes = excluded.bytes,
                 from_uid = excluded.from_uid,
                 to_uid = excluded.to_uid,
                 date_from = excluded.date_from,
                 date_to = excluded.date_to,
                 claimed_through_uid = excluded.claimed_through_uid,
                 consistent = excluded.consistent,
                 updated_at = excluded.updated_at,
                 verified_at = excluded.verified_at"
        );

        // NOTE: a claim that cannot be written is reported rather than
        // swallowed. Silently keeping the old numbers is how a claim comes to
        // disagree with its rows without anyone noticing.
        if let Err(err) = self.conn.execute(&sql, params![account, structure, at]) {
            log::warn!("cannot write the `{structure}` claims: {err}");
            return None;
        }

        Some(())
    }

    /// Rewrites the month-by-month shape of one structure across every folder.
    pub fn recalc_claim_months_all(&self, account: &str, structure: &str) -> Option<()> {
        let held = held_condition(structure);

        self.conn
            .execute(
                "DELETE FROM claim_months WHERE account = ?1 AND structure = ?2",
                params![account, structure],
            )
            .ok()?;

        self.conn
            .execute(
                &format!(
                    "INSERT INTO claim_months (account, folder, structure, month, covered, total)
                     SELECT ?1, mailbox, ?2,
                            substr(json_extract(envelope,'$.date'),1,7),
                            sum(CASE WHEN {held} THEN 1 ELSE 0 END),
                            count(*)
                       FROM messages
                      WHERE account = ?1
                        AND json_extract(envelope,'$.date') IS NOT NULL
                      GROUP BY mailbox, 4"
                ),
                params![account, structure],
            )
            .ok()?;

        Some(())
    }

    /// Rewrites the month-by-month shape of a claim from the rows.
    ///
    /// One pass over the folder rather than one per batch: a batch of five
    /// hundred envelopes can span several months, and counting them per batch
    /// would cost a table scan each time.
    pub fn recalc_claim_months(
        &self,
        account: &str,
        folder: &str,
        structure: &str,
    ) -> Option<()> {
        let held = held_condition(structure);

        self.conn
            .execute(
                "DELETE FROM claim_months
                  WHERE account = ?1 AND folder = ?2 AND structure = ?3",
                params![account, folder, structure],
            )
            .ok()?;

        self.conn
            .execute(
                &format!(
                    "INSERT INTO claim_months (account, folder, structure, month, covered, total)
                     SELECT ?1, ?2, ?3,
                            substr(json_extract(envelope,'$.date'),1,7),
                            sum(CASE WHEN {held} THEN 1 ELSE 0 END),
                            count(*)
                       FROM messages
                      WHERE account = ?1 AND mailbox = ?2 COLLATE NOCASE
                        AND json_extract(envelope,'$.date') IS NOT NULL
                      GROUP BY 4"
                ),
                params![account, folder, structure],
            )
            .ok()?;

        Some(())
    }

    /// Every claim the account holds, for a caller that reports on it.
    pub fn claims(&self, account: &str) -> Vec<Claim> {        let Ok(mut stmt) = self.conn.prepare(
            "SELECT account, folder, structure, covered, total, bytes,
                    from_uid, to_uid, date_from, date_to, claimed_through_uid,
                    tokenizer, unparsable, consistent, verified_at
               FROM claims WHERE account = ?1
              ORDER BY folder, structure",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account], |r| {
            Ok(Claim {
                account: r.get(0)?,
                folder: r.get(1)?,
                structure: r.get(2)?,
                covered: r.get::<_, i64>(3)? as u32,
                total: r.get::<_, i64>(4)? as u32,
                bytes: r.get::<_, i64>(5)? as u64,
                from_uid: r.get::<_, Option<i64>>(6)?.map(|v| v as u32),
                to_uid: r.get::<_, Option<i64>>(7)?.map(|v| v as u32),
                date_from: r.get(8)?,
                date_to: r.get(9)?,
                claimed_through_uid: r.get::<_, Option<i64>>(10)?.map(|v| v as u32),
                tokenizer: r.get(11)?,
                unparsable: r.get::<_, i64>(12)? as u32,
                consistent: r.get::<_, i64>(13)? != 0,
                verified_at: r.get(14)?,
            })
        }) else {
            return Vec::new();
        };

        rows.filter_map(Result::ok).collect()
    }

    /// The claim one structure of an account states, `None` when it states none.
    pub fn claim_of(&self, account: &str, structure: &str) -> Option<Claim> {
        self.claims(account)
            .into_iter()
            .find(|claim| claim.structure == structure)
    }

    /// The months of one claim.
    pub fn claim_months(&self, account: &str, folder: &str, structure: &str) -> Vec<ClaimMonth> {
        let Ok(mut stmt) = self.conn.prepare(
            "SELECT month, covered, total FROM claim_months
              WHERE account = ?1 AND folder = ?2 AND structure = ?3
              ORDER BY month",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![account, folder, structure], |r| {
            Ok(ClaimMonth {
                month: r.get(0)?,
                covered: r.get::<_, i64>(1)? as u32,
                total: r.get::<_, i64>(2)? as u32,
            })
        }) else {
            return Vec::new();
        };

        rows.filter_map(Result::ok).collect()
    }

    /// Records a run as started, returning the id the batches update.
    pub fn start_job(
        &self,
        account: &str,
        kind: &str,
        phase: &str,
        params_json: &str,
        pending_folders_json: &str,
    ) -> Option<i64> {
        let at = now();

        self.conn
            .execute(
                "INSERT INTO jobs (account, kind, phase, state, params,
                                   pending_folders, pid, started_at, updated_at)
                 VALUES (?1, ?2, ?3, 'running', ?4, ?5, ?6, ?7, ?7)",
                params![
                    account,
                    kind,
                    phase,
                    params_json,
                    pending_folders_json,
                    std::process::id() as i64,
                    at
                ],
            )
            .ok()?;

        Some(self.conn.last_insert_rowid())
    }

    /// Moves a run forward at a batch boundary.
    ///
    /// Committed beside the rows it describes: a resumed run reads this back
    /// and continues from it, so a cursor ahead of the rows would skip mail.
    pub fn touch_job(
        &self,
        id: i64,
        phase: &str,
        folder: Option<&str>,
        cursor_uid: Option<u32>,
        done_delta: u32,
        bytes_delta: u64,
    ) -> Option<()> {
        self.conn
            .execute(
                "UPDATE jobs
                    SET phase = ?2,
                        current_folder = COALESCE(?3, current_folder),
                        cursor_uid = COALESCE(?4, cursor_uid),
                        done_count = done_count + ?5,
                        bytes = bytes + ?6,
                        updated_at = ?7
                  WHERE id = ?1",
                params![
                    id,
                    phase,
                    folder,
                    cursor_uid,
                    done_delta,
                    bytes_delta as i64,
                    now()
                ],
            )
            .ok()?;

        Some(())
    }

    /// Records where one folder stands, so a resume skips what is done and
    /// continues what is not.
    pub fn set_job_folder_progress(&self, id: i64, progress_json: &str) -> Option<()> {
        self.conn
            .execute(
                "UPDATE jobs SET folder_progress = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, progress_json, now()],
            )
            .ok()?;

        Some(())
    }

    /// Takes over a run whose process is gone.
    ///
    /// The cursor in `mailboxes` and `indexed_at` on the rows are what actually
    /// resume the work; this only keeps one job record per piece of work rather
    /// than a new row per attempt, and points it at the process now doing it.
    pub fn restart_job(&self, id: i64, kind: &str, phase: &str) -> Option<()> {
        self.conn
            .execute(
                // NOTE: the kind is rewritten with the phase, because a row is
                // reused across runs: `index` picks up the row a `download` left
                // interrupted, and a row still calling itself a download while it
                // indexes is a row `status` reports wrongly.
                "UPDATE jobs
                    SET state = 'running', kind = ?2, phase = ?3, pid = ?4,
                        error = NULL, updated_at = ?5
                  WHERE id = ?1",
                params![
                    id,
                    kind,
                    phase,
                    std::process::id() as i64,
                    now()
                ],
            )
            .ok()?;

        Some(())
    }

    /// Closes a run.
    pub fn finish_job(&self, id: i64, state: &str, error: Option<&str>) -> Option<()> {
        self.conn
            .execute(
                "UPDATE jobs SET state = ?2, error = ?3, updated_at = ?4 WHERE id = ?1",
                params![id, state, error, now()],
            )
            .ok()?;

        Some(())
    }

    /// The run this account last left unfinished, if any.
    ///
    /// A run whose process is gone is reported as `interrupted` rather than
    /// taken at its word: nothing rewrites the state when a process is killed,
    /// so the pid is what tells a live run from a dead one.
    pub fn live_job(&self, account: &str) -> Option<Job> {
        let job = self
            .conn
            .query_row(
                "SELECT id, account, kind, phase, state, params, current_folder,
                        cursor_uid, done_count, total_count, bytes, pid, updated_at, error
                   FROM jobs
                  WHERE account = ?1 AND state IN ('running', 'interrupted')
                  ORDER BY id DESC LIMIT 1",
                params![account],
                |r| {
                    Ok(Job {
                        id: r.get(0)?,
                        account: r.get(1)?,
                        kind: r.get(2)?,
                        phase: r.get(3)?,
                        state: r.get(4)?,
                        params: r.get(5)?,
                        current_folder: r.get(6)?,
                        cursor_uid: r.get::<_, Option<i64>>(7)?.map(|v| v as u32),
                        done_count: r.get::<_, i64>(8)? as u32,
                        total_count: r.get::<_, i64>(9)? as u32,
                        bytes: r.get::<_, i64>(10)? as u64,
                        pid: r.get::<_, i64>(11)? as u32,
                        updated_at: r.get(12)?,
                        error: r.get(13)?,
                    })
                },
            )
            .ok()?;

        if job.pid == std::process::id() || pid_alive(job.pid) {
            return Some(job);
        }

        // NOTE: the process is gone, so the run is over whatever the row says.
        // Marking it here means every later reader agrees without repeating the
        // check.
        let _ = self.conn.execute(
            "UPDATE jobs SET state = 'interrupted', updated_at = ?2 WHERE id = ?1",
            params![job.id, now()],
        );

        Some(Job {
            state: "interrupted".to_owned(),
            ..job
        })
    }
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output();
        match out {
            Ok(out) => String::from_utf8_lossy(&out.stdout).contains(&pid.to_string()),
            Err(_) => true,
        }
    }

    #[cfg(not(windows))]
    {
        std::path::Path::new("/proc").join(pid.to_string()).exists()
    }
}
