//! # Provider presets
//!
//! A working account configuration by naming a provider. A preset expands to
//! the surfaces a query may be answered by and the window its cache pull
//! defaults to; every key of it stays overridable by the account.

use std::fmt;

use crate::config::{SearchSurfaceConfig, SearchSurfaceKind};

/// One surface of a preset, in static form: the account's own copy of it is
/// made by [`PresetSurface::to_config`].
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct PresetSurface {
    pub name: &'static str,
    pub kind: SearchSurfaceKind,
    pub endpoint: &'static str,
    pub auth: Option<&'static str>,
    pub full_text: Option<bool>,
    pub fields: &'static [&'static str],
    pub date: bool,
    pub timeout_ms: Option<u64>,
}

impl PresetSurface {
    fn to_config(self) -> SearchSurfaceConfig {
        SearchSurfaceConfig {
            name: self.name.to_owned(),
            kind: self.kind,
            endpoint: self.endpoint.to_owned(),
            auth: self.auth.map(str::to_owned),
            full_text: self.full_text,
            fields: self
                .fields
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
            date: self.date,
            timeout_ms: self.timeout_ms,
        }
    }
}

/// One provider preset: its surfaces and the window its pull defaults to.
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Preset {
    pub name: &'static str,
    pub keep: &'static str,
    pub surfaces: &'static [PresetSurface],
}

impl fmt::Display for PresetSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "  - {} ({:?}): full_text={}, fields={}, timeout_ms={}",
            self.name,
            self.kind,
            self.full_text
                .map(|value| value.to_string())
                .unwrap_or_else(|| "none".to_owned()),
            self.fields.join(","),
            self.timeout_ms
                .map(|value| value.to_string())
                .unwrap_or_else(|| "none".to_owned()),
        )
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} (keep: {})", self.name, self.keep)?;
        for surface in self.surfaces {
            surface.fmt(f)?;
            writeln!(f)?;
        }
        Ok(())
    }
}

/// Every preset the binary knows, in the order they are shown.
pub fn presets() -> &'static [Preset] {
    &PRESETS
}

/// The preset of `name`, absent when no such provider is known.
pub fn preset(name: &str) -> Option<Preset> {
    PRESETS
        .iter()
        .find(|preset| preset.name.eq_ignore_ascii_case(name))
        .copied()
}

/// The surfaces a preset expands to, cloned so an account may add or drop keys.
pub fn surfaces_of(preset: &Preset) -> Vec<SearchSurfaceConfig> {
    preset
        .surfaces
        .iter()
        .copied()
        .map(PresetSurface::to_config)
        .collect()
}

/// Feishu's IMAP: a surface that lists and reads but cannot be offered a
/// keyword clause, the answer to one being an empty set.
const FEISHU_API: PresetSurface = PresetSurface {
    name: "feishu-api",
    kind: SearchSurfaceKind::Rest,
    endpoint: "https://open.feishu.cn/open-apis",
    auth: Some("oauth2-user"),
    full_text: Some(true),
    fields: &["query", "from", "to", "folder", "is_unread", "create_time"],
    date: true,
    timeout_ms: Some(5000),
};

const FEISHU_IMAP: PresetSurface = PresetSurface {
    name: "feishu-imap",
    kind: SearchSurfaceKind::Imap,
    endpoint: "imaps://imap.feishu.cn:993",
    auth: Some("password"),
    full_text: Some(false),
    fields: &["date", "flag"],
    date: true,
    timeout_ms: Some(5000),
};

const COREMAIL_IMAP: PresetSurface = PresetSurface {
    name: "163-imap",
    kind: SearchSurfaceKind::Imap,
    endpoint: "imaps://imap.163.com:993",
    auth: Some("password"),
    full_text: Some(false),
    fields: &["date", "flag"],
    date: true,
    timeout_ms: Some(5000),
};

const GMAIL_API: PresetSurface = PresetSurface {
    name: "gmail-api",
    kind: SearchSurfaceKind::Gmail,
    endpoint: "https://gmail.googleapis.com/gmail/v1",
    auth: Some("oauth2-user"),
    full_text: Some(true),
    fields: &["subject", "from", "to", "body", "date", "flag"],
    date: true,
    timeout_ms: Some(5000),
};

const GMAIL_IMAP: PresetSurface = PresetSurface {
    name: "gmail-imap",
    kind: SearchSurfaceKind::Imap,
    endpoint: "imaps://imap.gmail.com:993",
    auth: Some("oauth2-user"),
    full_text: Some(true),
    fields: &["subject", "from", "to", "date"],
    date: true,
    timeout_ms: Some(5000),
};

const MSGRAPH: PresetSurface = PresetSurface {
    name: "msgraph",
    kind: SearchSurfaceKind::Graph,
    endpoint: "https://graph.microsoft.com/v1.0",
    auth: Some("oauth2-user"),
    full_text: Some(true),
    fields: &["receivedDateTime", "from", "isRead"],
    date: true,
    timeout_ms: Some(5000),
};

const FASTMAIL_JMAP: PresetSurface = PresetSurface {
    name: "fastmail-jmap",
    kind: SearchSurfaceKind::Jmap,
    endpoint: "https://api.fastmail.com/jmap",
    auth: Some("bearer"),
    full_text: Some(true),
    fields: &["from", "to", "subject", "after", "before"],
    date: true,
    timeout_ms: Some(5000),
};

const ZOHO_REST: PresetSurface = PresetSurface {
    name: "zoho-mail",
    kind: SearchSurfaceKind::Rest,
    endpoint: "https://mail.zoho.com/api",
    auth: Some("oauth2-user"),
    full_text: Some(true),
    fields: &[
        "entire", "content", "sender", "to", "cc", "subject", "fileName",
    ],
    date: true,
    timeout_ms: Some(5000),
};

const DOVECOT_IMAP: PresetSurface = PresetSurface {
    name: "dovecot-imap",
    kind: SearchSurfaceKind::Imap,
    endpoint: "imaps://localhost:993",
    auth: Some("password"),
    full_text: Some(true),
    fields: &["subject", "from", "to", "date"],
    date: true,
    timeout_ms: Some(5000),
};

const PROTON_BRIDGE: PresetSurface = PresetSurface {
    name: "proton-bridge",
    kind: SearchSurfaceKind::Imap,
    endpoint: "imap://127.0.0.1:1143",
    auth: Some("password"),
    full_text: Some(false),
    fields: &["date", "flag"],
    date: true,
    timeout_ms: Some(5000),
};

const PRESETS: [Preset; 8] = [
    Preset {
        name: "feishu",
        keep: "12mo",
        surfaces: &[FEISHU_API, FEISHU_IMAP],
    },
    Preset {
        name: "163",
        keep: "12mo",
        surfaces: &[COREMAIL_IMAP],
    },
    Preset {
        name: "gmail",
        keep: "12mo",
        surfaces: &[GMAIL_API, GMAIL_IMAP],
    },
    Preset {
        name: "outlook",
        keep: "12mo",
        surfaces: &[MSGRAPH],
    },
    Preset {
        name: "fastmail",
        keep: "12mo",
        surfaces: &[FASTMAIL_JMAP],
    },
    Preset {
        name: "zoho",
        keep: "12mo",
        surfaces: &[ZOHO_REST],
    },
    Preset {
        name: "dovecot",
        keep: "12mo",
        surfaces: &[DOVECOT_IMAP],
    },
    Preset {
        name: "proton",
        keep: "forever",
        surfaces: &[PROTON_BRIDGE],
    },
];
