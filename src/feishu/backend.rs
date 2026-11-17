use anyhow::Result;

use crate::{
    adapter::AdapterError,
    email::{
        envelope::Envelope,
        flag::{Flag, FlagOp, IanaFlag},
        mailbox::{Mailbox, MailboxIndex, MailboxRole},
        search::{eval::sort_envelopes, provenance::SearchProvenance, query::SearchEmailsQuery},
    },
    feishu::{client::FeishuClient, model::FeishuMessage, search},
};

impl FeishuClient {
    pub fn list_mailboxes(&mut self, _with_counts: bool) -> Result<Vec<Mailbox>> {
        let data = self.list_folders()?;
        Ok(crate::feishu::model::mailboxes_from_page(&data))
    }

    pub fn resolve_mailbox_id(&mut self, mailbox: &str) -> Result<String> {
        self.folder_index()?.resolve(mailbox)
    }

    pub fn role_mailbox_id(&mut self, role: &MailboxRole) -> Result<Option<String>> {
        self.folder_index()?.with_role(role)
    }

    fn folder_index(&mut self) -> Result<&MailboxIndex> {
        if self.folder_index.is_none() {
            self.folder_index = Some(MailboxIndex(self.list_mailboxes(false)?));
        }
        Ok(self.folder_index.get_or_insert_default())
    }

    pub fn list_envelopes(
        &mut self,
        mailbox: &str,
        page: Option<u32>,
        page_size: Option<u32>,
        _with_attachment: bool,
    ) -> Result<Vec<Envelope>> {
        let page = page.unwrap_or(1);
        let page_size = page_size.unwrap_or(25);
        let native: Result<Vec<Envelope>> = (|| {
            let ids = self.list_messages(mailbox, page, page_size)?;
            self.envelopes(&ids, "metadata")
        })();
        match native {
            Ok(envelopes) => {
                if let Some(cache) = &mut self.cache {
                    cache.put_envelopes(mailbox, &envelopes);
                }
                Ok(envelopes)
            }
            Err(native_err) => {
                if let Some(cache) = &self.cache
                    && let Ok((envelopes, _)) = cache.search(mailbox, None, page, page_size)
                {
                    return Ok(envelopes);
                }
                Err(native_err)
            }
        }
    }

    pub fn search_envelopes(
        &mut self,
        mailbox: Option<&str>,
        query: Option<&SearchEmailsQuery>,
        page: Option<u32>,
        page_size: Option<u32>,
        _with_attachment: bool,
    ) -> Result<Vec<Envelope>> {
        let page = page.unwrap_or(1);
        let page_size = page_size.unwrap_or(25);
        let cache_scope = mailbox.unwrap_or("");
        let mut server_asked = false;
        let native_result: Result<Vec<Envelope>> = (|| {
            let ids = match query.and_then(|query| query.filter.as_ref()) {
                Some(filter) => {
                    let mut native = search::translate(filter)?;
                    if let Some(mailbox) = mailbox {
                        native
                            .filter
                            .insert("folder".into(), mailbox.to_owned().into());
                    }
                    server_asked = true;
                    self.search_messages(&native, page, page_size)?
                }
                None => {
                    server_asked = true;
                    self.list_messages(mailbox.unwrap_or("INBOX"), page, page_size)?
                }
            };
            self.envelopes(&ids, "metadata")
        })();

        match native_result {
            Ok(mut envelopes) => {
                if let Some(sorters) = query.and_then(|query| query.sort.as_deref())
                    && !sorters.is_empty()
                {
                    sort_envelopes(&mut envelopes, Some(sorters));
                }
                if let Some(cache) = &mut self.cache {
                    cache.put_envelopes(cache_scope, &envelopes);
                }
                self.provenance = Some(SearchProvenance {
                    answered_by: "feishu-api".into(),
                    left: Vec::new(),
                    cache_consulted: false,
                    server_asked,
                    coverage: None,
                    cache: None,
                    pending: None,
                    stale: None,
                    searched: None,
                });
                Ok(envelopes)
            }
            Err(native_err) => {
                if let Some(cache) = &self.cache
                    && let Ok((envelopes, coverage)) =
                        cache.search(cache_scope, query, page, page_size)
                {
                    self.provenance = Some(SearchProvenance {
                        answered_by: "feishu-api-cache".into(),
                        left: vec![crate::email::search::provenance::SurfaceLeft {
                            name: "feishu-api".into(),
                            reason: leave_reason(&native_err),
                        }],
                        cache_consulted: true,
                        server_asked,
                        coverage: Some(coverage),
                        cache: None,
                        pending: None,
                        stale: None,
                        searched: None,
                    });
                    return Ok(envelopes);
                }
                Err(native_err)
            }
        }
    }

    pub fn search_provenance(&mut self) -> Option<SearchProvenance> {
        self.provenance.clone()
    }

    fn envelopes(&mut self, ids: &[String], format: &str) -> Result<Vec<Envelope>> {
        let mut envelopes = Vec::with_capacity(ids.len());
        for id in ids {
            let data = self.message(id, format)?;
            let message = FeishuMessage::from_api(&data)?;
            envelopes.push(message.envelope());
        }
        Ok(envelopes)
    }

    pub fn get_message(&mut self, mailbox: &str, id: &str, seen: bool) -> Result<Vec<u8>> {
        let native: Result<Vec<u8>> = (|| {
            let data = self.message(id, "full")?;
            let mut message = FeishuMessage::from_api(&data)?;
            for attachment in &mut message.attachments {
                attachment.bytes = Some(self.download_attachment(id, &attachment.id)?);
            }
            if seen {
                self.batch_modify(&[id], &[], &[], None, Some(true))?;
            }
            let envelope = message.envelope();
            let raw = message.into_raw()?;
            if let Some(cache) = &mut self.cache {
                cache.put_raw(mailbox, id, &envelope, &raw);
            }
            Ok(raw)
        })();

        if !seen && let Some(raw) = self.cache.as_ref().and_then(|cache| cache.raw(mailbox, id)) {
            return Ok(raw);
        }
        native
    }

    pub fn store_flags(
        &mut self,
        _mailbox: &str,
        ids: &[&str],
        flags: &[Flag],
        op: FlagOp,
    ) -> Result<()> {
        if op == FlagOp::Set {
            return Err(AdapterError::unsupported(
                "Feishu flag replacement is not mapped without replacing unrelated labels",
            )
            .into());
        }

        let mut labels = Vec::new();
        let mut seen = None;
        for flag in flags {
            if flag.is_seen() {
                seen = Some(op == FlagOp::Add);
            } else if flag.iana() == Some(IanaFlag::Flagged) {
                labels.push("FLAGGED".to_owned());
            } else {
                return Err(AdapterError::unsupported(format!(
                    "Feishu API cannot map flag `{}`",
                    flag.raw()
                ))
                .into());
            }
        }
        let (add, remove) = match op {
            FlagOp::Add => (labels, Vec::new()),
            FlagOp::Remove => (Vec::new(), labels),
            FlagOp::Set => unreachable!(),
        };
        self.batch_modify(ids, &add, &remove, None, seen)?;
        Ok(())
    }

    pub fn move_messages(&mut self, _from: &str, to: &str, ids: &[&str]) -> Result<usize> {
        self.batch_modify(ids, &[], &[], Some(to), None)?;
        Ok(ids.len())
    }

    pub fn copy_messages(&mut self, _from: &str, _to: &str, _ids: &[&str]) -> Result<usize> {
        Err(AdapterError::unsupported("Feishu API has no mapped message-copy operation").into())
    }

    pub fn delete_messages(&mut self, _mailbox: &str, ids: &[&str]) -> Result<bool> {
        for id in ids {
            self.delete_message(id)?;
        }
        Ok(true)
    }

    pub fn add_message(
        &mut self,
        _mailbox: &str,
        _flags: &[Flag],
        _raw: Vec<u8>,
    ) -> Result<Option<String>> {
        Err(AdapterError::unsupported("Feishu API has no mapped message-import operation").into())
    }

    pub fn send_message(&mut self, raw: Vec<u8>) -> Result<()> {
        Ok(FeishuClient::send_raw(self, raw)?)
    }
}

fn leave_reason(err: &anyhow::Error) -> crate::email::search::provenance::LeaveReason {
    use crate::email::search::provenance::LeaveReason;

    match err.downcast_ref::<AdapterError>() {
        Some(err) if err.kind == crate::adapter::AdapterErrorKind::Unsupported => {
            LeaveReason::Unsupported
        }
        _ => LeaveReason::Refused,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    use super::*;
    use crate::config::FeishuConfig;

    #[test]
    fn native_relevance_order_is_not_replaced_by_date_order() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 8192];
                let read = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..read]);
                let body = if request.contains("/search?") {
                    r#"{"code":0,"data":{"items":[{"id":"native-first"},{"id":"native-second"}]}}"#
                } else if request.contains("/messages/native-first?") {
                    r#"{"code":0,"data":{"id":"native-first","subject":"INC2698323","create_time":"2026-01-01T00:00:00Z"}}"#
                } else {
                    r#"{"code":0,"data":{"id":"native-second","subject":"INC2698323","create_time":"2026-06-01T00:00:00Z"}}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let config: FeishuConfig = toml::from_str(&format!(
            "endpoint = \"http://{address}\"\nuser-mailbox-id = \"me\"\nauth.user-access-token.raw = \"user-token\""
        ))
        .unwrap();
        let mut client = FeishuClient::new(config).unwrap();
        let query = "subject INC2698323".parse().unwrap();
        let envelopes = client
            .search_envelopes(None, Some(&query), Some(1), Some(2), false)
            .unwrap();
        server.join().unwrap();

        assert_eq!(envelopes[0].id, "native-first");
        assert_eq!(envelopes[1].id, "native-second");
        assert!(envelopes[0].date < envelopes[1].date);
        assert_eq!(
            client.search_provenance().unwrap().answered_by,
            "feishu-api"
        );
    }
}
