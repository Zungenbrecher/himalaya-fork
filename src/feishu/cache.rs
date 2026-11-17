use std::path::PathBuf;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};

use crate::{
    adapter::{AdapterError, Result},
    config::FeishuCacheConfig,
    email::{
        envelope::Envelope,
        search::{
            eval::{matches_filter, sort_envelopes},
            provenance::Coverage,
            query::SearchEmailsQuery,
        },
    },
};

pub struct FeishuCache {
    connection: Connection,
    account: String,
}

impl FeishuCache {
    pub fn open(config: &FeishuCacheConfig, account: &str) -> Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }
        let dir = config.dir.clone().unwrap_or_else(default_dir);
        std::fs::create_dir_all(&dir).map_err(|err| {
            AdapterError::unavailable(format!("Cannot create Feishu cache directory: {err}"))
        })?;
        let path: PathBuf = dir.join(format!("{}.sqlite3", sanitize(account)));
        let connection = Connection::open(path)
            .map_err(|err| AdapterError::unavailable(format!("Cannot open Feishu cache: {err}")))?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS messages (
                    account TEXT NOT NULL,
                    mailbox TEXT NOT NULL,
                    id TEXT NOT NULL,
                    envelope TEXT NOT NULL,
                    raw BLOB,
                    synced_at TEXT NOT NULL,
                    PRIMARY KEY (account, mailbox, id)
                );",
            )
            .map_err(|err| {
                AdapterError::unavailable(format!("Cannot initialise Feishu cache: {err}"))
            })?;
        Ok(Some(Self {
            connection,
            account: account.to_owned(),
        }))
    }

    pub fn put_envelopes(&mut self, mailbox: &str, envelopes: &[Envelope]) {
        for envelope in envelopes {
            let Ok(json) = serde_json::to_string(envelope) else {
                continue;
            };
            let _ = self.connection.execute(
                "INSERT INTO messages(account, mailbox, id, envelope, synced_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account, mailbox, id) DO UPDATE SET
                    envelope = excluded.envelope,
                    synced_at = excluded.synced_at",
                params![
                    self.account,
                    mailbox,
                    envelope.id,
                    json,
                    Utc::now().to_rfc3339()
                ],
            );
        }
    }

    pub fn put_raw(&mut self, mailbox: &str, id: &str, envelope: &Envelope, raw: &[u8]) {
        self.put_envelopes(mailbox, std::slice::from_ref(envelope));
        let _ = self.connection.execute(
            "UPDATE messages SET raw = ?4 WHERE account = ?1 AND mailbox = ?2 AND id = ?3",
            params![self.account, mailbox, id, raw],
        );
    }

    pub fn raw(&self, mailbox: &str, id: &str) -> Option<Vec<u8>> {
        self.connection
            .query_row(
                "SELECT raw FROM messages WHERE account = ?1 AND mailbox = ?2 AND id = ?3",
                params![self.account, mailbox, id],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .ok()
            .flatten()
    }

    pub fn search(
        &self,
        mailbox: &str,
        query: Option<&SearchEmailsQuery>,
        page: u32,
        page_size: u32,
    ) -> Result<(Vec<Envelope>, Coverage)> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT envelope, raw, synced_at FROM messages
             WHERE account = ?1 AND mailbox = ?2 ORDER BY rowid",
            )
            .map_err(|err| AdapterError::unavailable(format!("Cannot read Feishu cache: {err}")))?;
        let rows = statement
            .query_map(params![self.account, mailbox], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|err| AdapterError::unavailable(format!("Cannot scan Feishu cache: {err}")))?;

        let filter = query.and_then(|query| query.filter.as_ref());
        let mut coverage = Coverage::default();
        let mut held = 0usize;
        let mut envelopes = Vec::new();
        for row in rows {
            let (json, raw, synced_at) = row.map_err(|err| {
                AdapterError::unavailable(format!("Cannot decode Feishu cache row: {err}"))
            })?;
            let Ok(envelope) = serde_json::from_str::<Envelope>(&json) else {
                continue;
            };
            held += 1;
            coverage.since = coverage.since.min(envelope.date).or(envelope.date);
            coverage.until = coverage.until.max(envelope.date).or(envelope.date);
            if let Ok(at) = DateTime::parse_from_rfc3339(&synced_at) {
                let at = at.with_timezone(&Utc);
                coverage.at = Some(coverage.at.map_or(at, |current| current.max(at)));
            }
            let raw = raw.unwrap_or_default();
            if filter.is_none_or(|filter| matches_filter(&envelope, &raw, filter)) {
                envelopes.push(envelope);
            }
        }
        if held == 0 {
            return Err(AdapterError::unsupported(
                "Feishu API cache has no coverage for this mailbox",
            ));
        }

        if let Some(sorters) = query.and_then(|query| query.sort.as_deref())
            && !sorters.is_empty()
        {
            sort_envelopes(&mut envelopes, Some(sorters));
        }
        let skip = page.saturating_sub(1) as usize * page_size as usize;
        envelopes = envelopes
            .into_iter()
            .skip(skip)
            .take(page_size as usize)
            .collect();
        Ok((envelopes, coverage))
    }
}

fn default_dir() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("himalaya")
        .join("feishu")
}

fn sanitize(account: &str) -> String {
    let sanitized: String = account
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "mailbox".into()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::search::filter::query::SearchEmailsFilterQuery;

    fn envelope(id: &str, subject: &str) -> Envelope {
        Envelope {
            id: id.into(),
            message_id: None,
            in_reply_to: Vec::new(),
            flags: Default::default(),
            subject: subject.into(),
            from: Vec::new(),
            to: Vec::new(),
            date: None,
            size: 0,
            has_attachment: None,
            thread: None,
        }
    }

    #[test]
    fn api_rows_are_searchable_by_opaque_id_and_subject() {
        let dir = tempfile::tempdir().unwrap();
        let config = FeishuCacheConfig {
            enabled: true,
            dir: Some(dir.path().to_path_buf()),
        };
        let mut cache = FeishuCache::open(&config, "me").unwrap().unwrap();
        cache.put_envelopes(
            "INBOX",
            &[
                envelope("native-b", "other"),
                envelope("native-a", "INC2698323"),
            ],
        );
        let query = SearchEmailsQuery {
            filter: Some(SearchEmailsFilterQuery::Subject("inc2698323".into())),
            sort: None,
        };
        let (hits, _) = cache.search("INBOX", Some(&query), 1, 25).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "native-a");
    }
}
