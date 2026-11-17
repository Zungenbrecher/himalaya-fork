use std::time::Duration;

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
use pimalaya_config::secret::SecretResolver;
use secrecy::ExposeSecret;
use serde_json::{Map, Value, json};

use crate::{
    adapter::{AdapterError, Result},
    config::FeishuConfig,
    email::{mailbox::MailboxIndex, search::provenance::SearchProvenance},
};

const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
enum Identity {
    Anonymous,
    Tenant,
    User,
}

pub struct FeishuClient {
    endpoint: String,
    user_mailbox_id: String,
    app_id: Option<String>,
    app_secret: Option<String>,
    user_access_token: Option<String>,
    tenant_access_token: Option<String>,
    agent: ureq::Agent,
    pub(crate) folder_index: Option<MailboxIndex>,
    pub(crate) provenance: Option<SearchProvenance>,
    pub(crate) cache: Option<crate::feishu::cache::FeishuCache>,
}

impl FeishuClient {
    pub fn new(config: FeishuConfig) -> Result<Self> {
        let mut resolver = SecretResolver::new();
        let mut resolve = |secret: Option<pimalaya_config::secret::Secret>| {
            secret
                .map(|secret| resolver.resolve(secret))
                .transpose()
                .map(|secret| secret.map(|secret| secret.expose_secret().to_owned()))
                .map_err(|err| {
                    AdapterError::rejected(format!("Cannot resolve Feishu credential: {err}"))
                })
        };

        let app_id = resolve(config.auth.app_id)?;
        let app_secret = resolve(config.auth.app_secret)?;
        let user_access_token = resolve(config.auth.user_access_token)?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            .build()
            .new_agent();
        let cache =
            crate::feishu::cache::FeishuCache::open(&config.cache, &config.user_mailbox_id)?;

        Ok(Self {
            endpoint: config.endpoint.trim_end_matches('/').to_owned(),
            user_mailbox_id: config.user_mailbox_id,
            app_id,
            app_secret,
            user_access_token,
            tenant_access_token: None,
            agent,
            folder_index: None,
            provenance: None,
            cache,
        })
    }

    pub fn check(&mut self) -> Result<()> {
        self.request(
            "GET",
            &self.mailbox_path("folders"),
            &[("page_size", "20".into())],
            None,
            Identity::Tenant,
            false,
        )?;
        Ok(())
    }

    pub fn list_folders(&mut self) -> Result<Value> {
        self.request(
            "GET",
            &self.mailbox_path("folders"),
            &[("page_size", "100".into())],
            None,
            Identity::Tenant,
            false,
        )
    }

    pub fn list_messages(
        &mut self,
        folder: &str,
        page: u32,
        page_size: u32,
    ) -> Result<Vec<String>> {
        let path = self.mailbox_path("messages");
        let size = page_size.clamp(1, 20).to_string();
        let mut token = None;

        for current in 1..=page.max(1) {
            let mut query = vec![
                ("folder_id", folder.to_owned()),
                ("page_size", size.clone()),
            ];
            if let Some(token) = token {
                query.push(("page_token", token));
            }
            let data = self.request("GET", &path, &query, None, Identity::Tenant, false)?;
            if current == page.max(1) {
                return Ok(crate::feishu::model::ids_from_page(&data));
            }
            token = crate::feishu::model::next_page_token(&data);
            if token.is_none() {
                return Ok(Vec::new());
            }
        }

        Ok(Vec::new())
    }

    pub fn search_messages(
        &mut self,
        search: &crate::feishu::search::NativeSearch,
        page: u32,
        page_size: u32,
    ) -> Result<Vec<String>> {
        let path = self.mailbox_path("search");
        let size = page_size.clamp(1, 15).to_string();
        let mut body = Map::new();
        if let Some(query) = &search.query {
            body.insert("query".into(), Value::String(query.clone()));
        }
        if !search.filter.is_empty() {
            body.insert("filter".into(), Value::Object(search.filter.clone()));
        }
        let body = Value::Object(body);
        let mut token = None;

        for current in 1..=page.max(1) {
            let mut query = vec![("page_size", size.clone())];
            if let Some(token) = token {
                query.push(("page_token", token));
            }
            let data = self.request(
                "POST",
                &path,
                &query,
                Some(body.clone()),
                Identity::User,
                false,
            )?;
            if current == page.max(1) {
                return Ok(crate::feishu::model::ids_from_page(&data));
            }
            token = crate::feishu::model::next_page_token(&data);
            if token.is_none() {
                return Ok(Vec::new());
            }
        }

        Ok(Vec::new())
    }

    pub fn message(&mut self, id: &str, format: &str) -> Result<Value> {
        let path = format!("{}/{}", self.mailbox_path("messages"), segment(id));
        self.request(
            "GET",
            &path,
            &[("format", format.into())],
            None,
            Identity::Tenant,
            false,
        )
    }

    pub fn download_attachment(
        &mut self,
        message_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>> {
        let path = format!(
            "{}/{}/attachments/download_url",
            self.mailbox_path("messages"),
            segment(message_id)
        );
        let data = self.request(
            "GET",
            &path,
            &[("attachment_ids", attachment_id.into())],
            None,
            Identity::Tenant,
            false,
        )?;
        let url = find_download_url(&data).ok_or_else(|| {
            AdapterError::rejected("Feishu attachment response carried no download URL")
        })?;
        let token = self.token(Identity::Tenant)?;
        let mut request = self.agent.get(&url);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let mut response = request.call().map_err(|err| {
            AdapterError::unavailable(format!("Cannot download Feishu attachment: {err}"))
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(AdapterError::rejected(format!(
                "Feishu attachment download answered {status}"
            )));
        }
        response.body_mut().read_to_vec().map_err(|err| {
            AdapterError::unavailable(format!("Cannot read Feishu attachment: {err}"))
        })
    }

    pub fn batch_modify(
        &mut self,
        ids: &[&str],
        add_label_ids: &[String],
        remove_label_ids: &[String],
        add_folder: Option<&str>,
        is_read: Option<bool>,
    ) -> Result<()> {
        let mut body = Map::new();
        body.insert("message_ids".into(), json!(ids));
        if !add_label_ids.is_empty() {
            body.insert("add_label_ids".into(), json!(add_label_ids));
        }
        if !remove_label_ids.is_empty() {
            body.insert("remove_label_ids".into(), json!(remove_label_ids));
        }
        if let Some(folder) = add_folder {
            body.insert("add_folder".into(), Value::String(folder.to_owned()));
        }
        if let Some(is_read) = is_read {
            body.insert("is_read".into(), Value::Bool(is_read));
        }
        self.request(
            "POST",
            &self.mailbox_path("messages/batch_modify"),
            &[],
            Some(Value::Object(body)),
            Identity::Tenant,
            true,
        )?;
        Ok(())
    }

    pub fn delete_message(&mut self, id: &str) -> Result<()> {
        let path = format!("{}/{}", self.mailbox_path("messages"), segment(id));
        self.request("DELETE", &path, &[], None, Identity::Tenant, true)?;
        Ok(())
    }

    pub fn send_raw(&mut self, raw: Vec<u8>) -> Result<()> {
        self.request(
            "POST",
            &self.mailbox_path("messages/send"),
            &[],
            Some(json!({"raw": BASE64_URL_SAFE_NO_PAD.encode(raw)})),
            Identity::User,
            true,
        )?;
        Ok(())
    }

    fn mailbox_path(&self, suffix: &str) -> String {
        format!(
            "mail/v1/user_mailboxes/{}/{}",
            segment(&self.user_mailbox_id),
            suffix
        )
    }

    fn token(&mut self, identity: Identity) -> Result<Option<String>> {
        match identity {
            Identity::Anonymous => Ok(None),
            Identity::User => self.user_access_token.clone().map(Some).ok_or_else(|| {
                AdapterError::unsupported(
                    "Feishu search/send requires `feishu.auth.user-access-token`; a tenant token is not interchangeable",
                )
            }),
            Identity::Tenant => {
                if let Some(token) = &self.user_access_token {
                    return Ok(Some(token.clone()));
                }
                if self.tenant_access_token.is_none() {
                    self.tenant_access_token = Some(self.fetch_tenant_token()?);
                }
                Ok(self.tenant_access_token.clone())
            }
        }
    }

    fn fetch_tenant_token(&mut self) -> Result<String> {
        let app_id = self.app_id.clone().ok_or_else(|| {
            AdapterError::unsupported("Feishu tenant auth requires `feishu.auth.app-id`")
        })?;
        let app_secret = self.app_secret.clone().ok_or_else(|| {
            AdapterError::unsupported("Feishu tenant auth requires `feishu.auth.app-secret`")
        })?;
        let data = self.request(
            "POST",
            "auth/v3/tenant_access_token/internal",
            &[],
            Some(json!({"app_id": app_id, "app_secret": app_secret})),
            Identity::Anonymous,
            false,
        )?;
        data.get("tenant_access_token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| AdapterError::rejected("Feishu tenant token response carried no token"))
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
        identity: Identity,
        write: bool,
    ) -> Result<Value> {
        let token = self.token(identity)?;
        let mut url = url::Url::parse(&format!("{}/{}", self.endpoint, path))
            .map_err(|err| AdapterError::rejected(format!("Invalid Feishu endpoint: {err}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }

        let transport = |err: ureq::Error| {
            if write {
                AdapterError::may_have_applied(format!("Feishu write transport failed: {err}"))
            } else {
                AdapterError::unavailable(format!("Cannot reach Feishu API: {err}"))
            }
        };
        let authorization = token.map(|token| format!("Bearer {token}"));
        let mut response = match (method, body) {
            ("GET", None) => {
                let mut request = self.agent.get(url.as_str());
                if let Some(token) = authorization {
                    request = request.header("authorization", token);
                }
                request.call()
            }
            ("DELETE", None) => {
                let mut request = self.agent.delete(url.as_str());
                if let Some(token) = authorization {
                    request = request.header("authorization", token);
                }
                request.call()
            }
            ("POST", Some(body)) => {
                let mut request = self
                    .agent
                    .post(url.as_str())
                    .header("content-type", "application/json");
                if let Some(token) = authorization {
                    request = request.header("authorization", token);
                }
                request.send(body.to_string())
            }
            _ => {
                return Err(AdapterError::unsupported(format!(
                    "Unsupported Feishu request `{method}`"
                )));
            }
        }
        .map_err(transport)?;

        let status = response.status();
        let text = response.body_mut().read_to_string().map_err(|err| {
            AdapterError::unavailable(format!("Cannot read Feishu response: {err}"))
        })?;
        let value: Value = serde_json::from_str(&text).map_err(|err| {
            AdapterError::rejected(format!("Feishu response is not JSON ({status}): {err}"))
        })?;
        let code = value.get("code").and_then(Value::as_i64).unwrap_or(0);
        if !status.is_success() || code != 0 {
            let message = value
                .get("msg")
                .or_else(|| value.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("Feishu API rejected the request");
            let message = format!("Feishu API answered {status}, code {code}: {message}");
            return Err(if write && !status.is_client_error() {
                AdapterError::may_have_applied(message)
            } else {
                AdapterError::rejected(message)
            });
        }

        Ok(value.get("data").cloned().unwrap_or(value))
    }
}

fn segment(value: &str) -> String {
    utf8_percent_encode(value, PATH_SEGMENT).to_string()
}

fn find_download_url(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            for key in ["download_url", "url"] {
                if let Some(url) = map.get(key).and_then(Value::as_str)
                    && url.starts_with("http")
                {
                    return Some(url.to_owned());
                }
            }
            map.values().find_map(find_download_url)
        }
        Value::Array(values) => values.iter().find_map(find_download_url),
        _ => None,
    }
}
