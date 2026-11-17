use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use chrono::{DateTime, FixedOffset, TimeZone, Utc};
use mail_builder::{MessageBuilder, headers::address::Address as BuilderAddress};
use serde_json::Value;

use crate::{
    adapter::{AdapterError, Result},
    email::{
        address::Address,
        envelope::{Envelope, normalize_message_id, parse_message_ids},
        flag::{Flag, IanaFlag},
        mailbox::{Mailbox, MailboxRole},
    },
};

#[derive(Clone, Debug, Default)]
pub struct FeishuMessage {
    pub id: String,
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub subject: String,
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub date: Option<DateTime<FixedOffset>>,
    pub flags: Vec<Flag>,
    pub size: u64,
    pub has_attachment: Option<bool>,
    pub body_plain_text: Option<String>,
    pub body_html: Option<String>,
    pub raw: Option<String>,
    pub attachments: Vec<FeishuAttachment>,
}

#[derive(Clone, Debug, Default)]
pub struct FeishuAttachment {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub bytes: Option<Vec<u8>>,
}

impl FeishuMessage {
    pub fn from_api(data: &Value) -> Result<Self> {
        let value = data.get("message").unwrap_or(data);
        let id = string(value, &["id", "message_id"]).unwrap_or_default();
        let labels = array(value, &["label_ids", "labels"]);
        let is_unread = bool(value, &["is_unread", "unread"]);
        let mut flags = Vec::new();

        if is_unread == Some(false) {
            flags.push(Flag::from_iana(IanaFlag::Seen));
        }
        for label in labels {
            let label = match label {
                Value::String(label) => label.clone(),
                Value::Object(_) => string(label, &["id", "label_id", "name"]).unwrap_or_default(),
                _ => continue,
            };
            match label.to_ascii_uppercase().as_str() {
                "FLAGGED" | "STARRED" => flags.push(Flag::from_iana(IanaFlag::Flagged)),
                "DRAFT" => flags.push(Flag::from_iana(IanaFlag::Draft)),
                "UNREAD" => {}
                _ => flags.push(Flag::from_raw(label)),
            }
        }

        let attachments = array(value, &["attachments"])
            .filter_map(FeishuAttachment::from_api)
            .collect::<Vec<_>>();
        let has_attachment =
            bool(value, &["has_attachment", "has_attachments"]).or(Some(!attachments.is_empty()));
        let date = ["date", "sent_at", "create_time", "send_time", "timestamp"]
            .iter()
            .find_map(|key| value.get(*key).and_then(parse_date));

        Ok(Self {
            id,
            message_id: string(value, &["internet_message_id", "rfc822_message_id"])
                .and_then(|id| normalize_message_id(&id)),
            in_reply_to: string(value, &["in_reply_to"])
                .map(|ids| parse_message_ids(&ids))
                .unwrap_or_default(),
            subject: string(value, &["subject"]).unwrap_or_default(),
            from: addresses(value.get("from")),
            to: addresses(value.get("to").or_else(|| value.get("to_recipients"))),
            date,
            flags,
            size: number(value, &["size", "size_estimate"]).unwrap_or(0),
            has_attachment,
            body_plain_text: string(value, &["body_plain_text", "plain_text", "text_body"]),
            body_html: string(value, &["body_html", "html_body"]),
            raw: string(value, &["raw"]),
            attachments,
        })
    }

    pub fn envelope(&self) -> Envelope {
        Envelope {
            id: self.id.clone(),
            message_id: self.message_id.clone(),
            in_reply_to: self.in_reply_to.clone(),
            flags: self.flags.iter().cloned().collect(),
            subject: self.subject.clone(),
            from: self.from.clone(),
            to: self.to.clone(),
            date: self.date,
            size: self.size,
            has_attachment: self.has_attachment,
            thread: None,
        }
    }

    pub fn into_raw(self) -> Result<Vec<u8>> {
        if let Some(raw) = self.raw {
            return BASE64_URL_SAFE_NO_PAD
                .decode(raw.as_bytes())
                .map_err(|err| {
                    AdapterError::rejected(format!("Feishu raw message is invalid: {err}"))
                });
        }

        let timestamp = self
            .date
            .map(|date| date.timestamp())
            .unwrap_or_else(|| Utc::now().timestamp());
        let mut builder = MessageBuilder::new().subject(self.subject).date(timestamp);
        if let Some(from) = self.from.first() {
            builder = builder.from(BuilderAddress::new_address(
                from.name.clone(),
                from.email.clone(),
            ));
        }
        if !self.to.is_empty() {
            let recipients = self
                .to
                .iter()
                .map(|address| {
                    BuilderAddress::new_address(address.name.clone(), address.email.clone())
                })
                .collect();
            builder = builder.to(BuilderAddress::new_list(recipients));
        }
        if let Some(id) = self.message_id {
            builder = builder.message_id(id);
        }
        if !self.in_reply_to.is_empty() {
            builder = builder.in_reply_to(self.in_reply_to);
        }

        match (self.body_plain_text, self.body_html) {
            (Some(text), Some(html)) => builder = builder.text_body(text).html_body(html),
            (Some(text), None) => builder = builder.text_body(text),
            (None, Some(html)) => builder = builder.html_body(html),
            (None, None) => builder = builder.text_body(""),
        }

        for attachment in self.attachments {
            let bytes = attachment.bytes.ok_or_else(|| {
                AdapterError::unavailable(format!(
                    "Feishu attachment `{}` has not been downloaded",
                    attachment.id
                ))
            })?;
            builder = builder.attachment(attachment.mime, attachment.name, bytes);
        }

        builder.write_to_vec().map_err(|err| {
            AdapterError::rejected(format!("Cannot rebuild Feishu MIME message: {err}"))
        })
    }
}

impl FeishuAttachment {
    fn from_api(value: &Value) -> Option<Self> {
        Some(Self {
            id: string(value, &["id", "attachment_id"]).unwrap_or_default(),
            name: string(value, &["filename", "file_name", "name"])
                .unwrap_or_else(|| "attachment".into()),
            mime: string(value, &["content_type", "mime_type"])
                .unwrap_or_else(|| "application/octet-stream".into()),
            bytes: None,
        })
    }
}

pub fn ids_from_page(data: &Value) -> Vec<String> {
    items(data)
        .iter()
        .filter_map(|item| match item {
            Value::String(id) => Some(id.clone()),
            _ => string(item, &["id", "message_id"]),
        })
        .collect()
}

pub fn items(data: &Value) -> &[Value] {
    data.get("items")
        .or_else(|| data.get("messages"))
        .or_else(|| data.get("results"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

pub fn next_page_token(data: &Value) -> Option<String> {
    string(data, &["next_page_token", "page_token"]).filter(|token| !token.is_empty())
}

pub fn mailboxes_from_page(data: &Value) -> Vec<Mailbox> {
    items(data)
        .iter()
        .map(|value| {
            let id = string(value, &["id", "folder_id"]).unwrap_or_default();
            let role = match id.to_ascii_uppercase().as_str() {
                "INBOX" => Some(MailboxRole::Inbox),
                "SENT" | "SENTITEMS" => Some(MailboxRole::Sent),
                "DRAFT" | "DRAFTS" => Some(MailboxRole::Drafts),
                "TRASH" | "DELETEDITEMS" => Some(MailboxRole::Trash),
                "JUNK" | "SPAM" => Some(MailboxRole::Junk),
                "ARCHIVE" => Some(MailboxRole::Archive),
                _ => None,
            };
            Mailbox {
                name: string(value, &["name", "folder_name", "display_name"])
                    .unwrap_or_else(|| id.clone()),
                id,
                role,
                total: number(value, &["total", "total_count", "message_count"]),
                unread: number(value, &["unread", "unread_count"]),
            }
        })
        .collect()
}

fn addresses(value: Option<&Value>) -> Vec<Address> {
    match value {
        Some(Value::Array(values)) => values
            .iter()
            .flat_map(|value| addresses(Some(value)))
            .collect(),
        Some(Value::Object(_)) => string(value.unwrap(), &["mail_address", "email", "address"])
            .map(|email| {
                vec![Address {
                    name: string(value.unwrap(), &["name", "display_name"]),
                    email,
                }]
            })
            .unwrap_or_default(),
        Some(Value::String(raw)) => vec![parse_address(raw)],
        _ => Vec::new(),
    }
}

fn parse_address(raw: &str) -> Address {
    if let Some(start) = raw.rfind('<')
        && let Some(end) = raw[start..].find('>')
    {
        return Address {
            name: Some(raw[..start].trim().trim_matches('"').to_owned()).filter(|s| !s.is_empty()),
            email: raw[start + 1..start + end].trim().to_owned(),
        };
    }
    Address {
        name: None,
        email: raw.trim().to_owned(),
    }
}

fn string(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        value.get(*key).and_then(|value| match value {
            Value::String(value) => Some(value.clone()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        })
    })
}

fn number(value: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| {
        value.get(*key).and_then(|value| match value {
            Value::Number(value) => value.as_u64(),
            Value::String(value) => value.parse().ok(),
            _ => None,
        })
    })
}

fn bool(value: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_bool))
}

fn array<'a>(value: &'a Value, keys: &[&str]) -> impl Iterator<Item = &'a Value> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_array))
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
}

fn parse_date(value: &Value) -> Option<DateTime<FixedOffset>> {
    match value {
        Value::Number(number) => number.as_i64().and_then(parse_timestamp),
        Value::String(raw) => DateTime::parse_from_rfc3339(raw)
            .or_else(|_| DateTime::parse_from_rfc2822(raw))
            .ok()
            .or_else(|| raw.parse::<i64>().ok().and_then(parse_timestamp)),
        _ => None,
    }
}

fn parse_timestamp(raw: i64) -> Option<DateTime<FixedOffset>> {
    let seconds = if raw.abs() > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    };
    Utc.timestamp_opt(seconds, 0)
        .single()
        .map(|date| date.fixed_offset())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn search_metadata_becomes_an_envelope_without_losing_native_id() {
        let message = FeishuMessage::from_api(&json!({
            "id": "native-id-1",
            "subject": "INC2698323",
            "from": {"mail_address": "alice@example.org", "name": "Alice"},
            "is_unread": false,
            "create_time": "1761000000000"
        }))
        .unwrap();
        let envelope = message.envelope();
        assert_eq!(envelope.id, "native-id-1");
        assert_eq!(envelope.subject, "INC2698323");
        assert!(envelope.flags.iter().any(Flag::is_seen));
    }
}
