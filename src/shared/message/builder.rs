//! # Message builder
//!
//! The MIME assembly behind the `compose`, `reply` and `forward`
//! commands, which collapse into one set of fields once the source
//! message, if there is one, has been fetched.
//!
//! An RFC 5322 message comes out, headers derived from the source with
//! mail-parser and the whole assembled with mail-builder.

use std::{
    collections::{HashMap, hash_map::Entry},
    io::{IsTerminal, Read as _, stdin},
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use mail_builder::{
    MessageBuilder,
    headers::{address::Address, content_type::ContentType, raw::Raw},
    mime::MimePart,
};
use mail_parser::{HeaderValue, MessageParser, MimeHeaders as _, parsers::MessageStream};

/// Everything the MIME assembler needs, which each command fills in from
/// its own clap struct.
pub struct BuilderArgs<'a> {
    /// Address the `From` header carries.
    ///
    /// A value spelling out a display name is split back apart rather
    /// than taken for one long address.
    pub from: Option<&'a str>,
    /// Name that address goes by, kept apart from it so mail-builder
    /// encodes it: a name holding a comma or a quote wants no rule here.
    pub from_name: Option<&'a str>,
    /// Addresses the `To` header carries.
    pub to: &'a [String],
    /// Addresses the `Cc` header carries.
    pub cc: &'a [String],
    /// Addresses the `Bcc` header carries.
    pub bcc: &'a [String],
    /// The `Subject` header.
    pub subject: Option<&'a str>,
    /// The text body, when it was given inline.
    pub body: Option<&'a str>,
    /// The file the text body is read from instead.
    pub body_file: Option<&'a Path>,
    /// The HTML body, written as the `text/html` part as it stands.
    pub html_body: Option<&'a str>,
    /// The file the HTML body is read from instead.
    pub html_body_file: Option<&'a Path>,
    /// The files to attach.
    pub attach: &'a [PathBuf],
    /// The signature, `None` when `signature_file` names the file holding
    /// it.
    pub signature: Option<&'a str>,
    /// The file the signature is read from instead.
    pub signature_file: Option<&'a Path>,
    /// The HTML signature, `None` when `signature_html_file` names the
    /// file holding it, or when no HTML signature is configured and the
    /// message keeps its single `text/plain` body.
    pub signature_html: Option<&'a str>,
    /// The file the HTML signature is read from instead.
    pub signature_html_file: Option<&'a Path>,
    /// Separator written before the signature, verbatim.
    pub signature_delim: &'a str,
}

/// The source message a reply or a forward is derived from.
pub struct SourceArgs<'a> {
    /// The raw RFC 5322 bytes of the source.
    pub raw: &'a [u8],
    /// Whether it is being replied to or forwarded.
    pub mode: SourceMode,
    /// The headline placed before its quoted body.
    ///
    /// `None` derives one naming the source: its sender, date,
    /// recipients and subject.
    pub quote_headline: Option<&'a str>,
}

/// Whether the source message is being replied to or forwarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceMode {
    /// The reply derives `In-Reply-To`, `References` and a `Re:` subject.
    Reply,
    /// The forward derives `References` and a `Fwd:` subject.
    Forward,
}

/// Assembles the raw RFC 5322 bytes of a message, deriving the reply or
/// forward headers when a source is given.
pub fn build(args: BuilderArgs<'_>, source: Option<SourceArgs<'_>>) -> Result<Vec<u8>> {
    let mut builder = MessageBuilder::new();

    if let Some(from) = args.from {
        let (parsed_name, address) = parse_mailboxes(from)?.remove(0);
        let name = args.from_name.map(str::to_owned).or(parsed_name);
        builder = builder.from(Address::new_address(name, address));
    }
    if !args.to.is_empty() {
        builder = builder.to(addresses(args.to)?);
    }
    if !args.cc.is_empty() {
        builder = builder.cc(addresses(args.cc)?);
    }
    if !args.bcc.is_empty() {
        builder = builder.bcc(addresses(args.bcc)?);
    }

    let parsed_source = source
        .as_ref()
        .and_then(|s| MessageParser::new().parse(s.raw));

    let mut subject = args.subject.map(str::to_owned);
    let mut source_text = String::new();
    let mut source_html = String::new();

    if let (Some(source), Some(parsed)) = (source.as_ref(), parsed_source.as_ref()) {
        let prefix = match source.mode {
            SourceMode::Reply => "Re: ",
            SourceMode::Forward => "Fwd: ",
        };
        let src_subject = parsed.subject().unwrap_or("");
        if subject.is_none() {
            subject = Some(if has_prefix(src_subject, prefix) {
                src_subject.to_string()
            } else {
                format!("{prefix}{src_subject}")
            });
        }

        if source.mode == SourceMode::Reply
            && args.to.is_empty()
            && let Some(addrs) = reply_recipients(parsed)
        {
            builder = builder.to(addrs);
        }

        if let Some(message_id) = parsed.message_id() {
            if source.mode == SourceMode::Reply {
                builder = builder.in_reply_to(vec![message_id.to_string()]);
            }
            let refs = compute_references(parsed, message_id);
            if !refs.is_empty() {
                builder = builder.header("References", Raw::new(refs));
            }
        }

        source_text = parsed
            .body_text(0)
            .map(|c| c.into_owned())
            .unwrap_or_default();
        // NOTE: `body_html` answers HTML *converted* from the text of a
        // message whose only body part is text, so the body list is
        // walked for a part that really is `text/html` instead: a plain
        // source is quoted as the escaped text it is, not through a
        // conversion no writer ever made.
        source_html = parsed
            .html_bodies()
            .find(|part| part.is_text_html())
            .and_then(|part| part.text_contents())
            .unwrap_or_default()
            .to_string();
    }

    if let Some(s) = subject {
        builder = builder.subject(s);
    }

    let user_body = read_body(args.body, args.body_file)?;
    let user_html = read_html_body(args.html_body, args.html_body_file)?;
    // NOTE: an HTML body with no text body beside it answers the text part
    // by being read as text, rather than leaving that part empty.
    let user_body = match user_body.trim().is_empty() {
        true => user_html.as_deref().map(html_to_text).unwrap_or_default(),
        false => user_body,
    };
    let signature = read_signature(args.signature, args.signature_file)?;
    let signature_html = read_signature_html(args.signature_html, args.signature_html_file);
    let headline = match source.as_ref() {
        Some(s) => match s.quote_headline {
            Some(headline) => headline.to_string(),
            None => derived_headline(parsed_source.as_ref()),
        },
        None => String::new(),
    };
    let body = compose_body(
        &user_body,
        &source_text,
        &headline,
        signature.as_deref().unwrap_or(""),
        args.signature_delim,
    );

    // NOTE: an account without an HTML signature composes the single
    // text body it always did, unless the caller brought an HTML body of
    // its own: asked for markup, the text part is the fallback rather
    // than the only part.
    if signature_html.is_some() || user_html.is_some() {
        let html_body = compose_html_body(
            &user_body,
            user_html.as_deref(),
            &source_html,
            &source_text,
            &headline,
            signature_html.as_deref().unwrap_or(""),
            args.signature_delim,
        );
        let (html_body, mut images) = inline_local_images(&html_body);

        // NOTE: the quote keeps the source's own `cid:` sources, so the
        // images they name travel with the message as they did in the
        // source. A content id an inlined local image already carries is
        // left to that one rather than attached twice.
        for image in source_cid_images(parsed_source.as_ref(), &source_html) {
            if images.iter().all(|attached| attached.cid != image.cid) {
                images.push(image);
            }
        }

        // NOTE: the parts are laid out by hand rather than through
        // `html_body` and `inline`, which write a `Content-Type` with no
        // `name` and a `Content-Disposition` with no `filename`. A part
        // carrying neither is what a relay hands on as
        // `application/octet-stream` under `filename="noName"`, and a
        // client then has no image to draw.
        let mut parts: Vec<MimePart> = vec![MimePart::new(
            "multipart/alternative",
            vec![
                MimePart::new(
                    ContentType::new("text/plain").attribute("charset", "utf-8"),
                    body,
                ),
                MimePart::new(
                    ContentType::new("text/html").attribute("charset", "utf-8"),
                    html_body,
                ),
            ],
        )];

        for image in images {
            let name = image.file_name;
            parts.push(
                MimePart::new(
                    ContentType::new(image.mime).attribute("name", name.clone()),
                    image.bytes,
                )
                .header(
                    "Content-Disposition",
                    ContentType::new("inline").attribute("filename", name),
                )
                .cid(image.cid),
            );
        }

        for path in args.attach {
            parts.push(read_attachment(path)?);
        }

        return builder
            .body(MimePart::new("multipart/mixed", parts))
            .write_to_vec()
            .map_err(|err| anyhow!("serialize composed message: {err}"));
    }

    builder = builder.text_body(body);

    for path in args.attach {
        let bytes = std::fs::read(path)
            .map_err(|err| anyhow!("read attachment {}: {err}", path.display()))?;
        let file_name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "attachment".to_string());
        let mime = mime_for(path);
        builder = builder.attachment(mime, file_name, bytes);
    }

    builder
        .write_to_vec()
        .map_err(|err| anyhow!("serialize composed message: {err}"))
}

/// Splits an address list into its mailboxes, each with its display
/// name, when it carries one, and its address.
///
/// Handing mail-builder the whole `Alice <alice@example.org>` as an
/// address would emit a `To: <Alice <alice@example.org>>` no SMTP
/// server accepts. A comma inside a quoted display name does not split
/// the list. The returned list is never empty.
fn parse_mailboxes(value: &str) -> Result<Vec<(Option<String>, String)>> {
    use mail_parser::Address as ParserAddress;

    // NOTE: the header parser flushes its last token on the
    // terminating newline, which a bare address, unlike one closed by
    // a `>`, does not otherwise carry.
    let header = format!("{value}\n");
    let parsed = MessageStream::new(header.as_bytes()).parse_address();

    let mailboxes: Vec<_> = match &parsed {
        HeaderValue::Address(ParserAddress::List(list)) => list.iter().collect(),
        HeaderValue::Address(ParserAddress::Group(groups)) => groups
            .iter()
            .flat_map(|group| group.addresses.iter())
            .collect(),
        _ => Vec::new(),
    };

    if mailboxes.is_empty() {
        bail!("Could not parse address `{value}`");
    }

    // NOTE: 一个没有邮箱的片段不是错误，是显示名被逗号切开的证据。
    // `Yang,Shunji (Roy,EXT,Shanghai,CN) <a@b.org>` 是 Outlook 写出来的东西：
    // 显示名里有逗号却没加引号，于是列表按逗号分成两段，`Yang` 那一段没有
    // 邮箱。把它记下来接到下一个真正有邮箱的名字前面，比把整条地址判死有用
    // —— 收件人确实是那个人，只是名字被切了。
    let mut out: Vec<(Option<String>, String)> = Vec::new();
    let mut pending: Vec<String> = Vec::new();

    for mailbox in mailboxes {
        let Some(address) = mailbox.address.as_ref() else {
            if let Some(name) = mailbox.name.as_ref() {
                pending.push(name.to_string());
            }

            continue;
        };

        let mut names = std::mem::take(&mut pending);

        if let Some(name) = mailbox.name.as_ref() {
            names.push(name.to_string());
        }

        let name = (!names.is_empty()).then(|| names.join(", "));

        out.push((name, address.to_string()));
    }

    if out.is_empty() {
        bail!("Could not parse address `{value}`");
    }

    Ok(out)
}

/// Builds one address list out of every mailbox the values carry.
fn addresses(values: &[String]) -> Result<Address<'static>> {
    let mut list = Vec::new();

    for value in values {
        for (name, address) in parse_mailboxes(value)? {
            list.push(Address::new_address(name, address));
        }
    }

    Ok(Address::new_list(list))
}

/// Reads the text body from the flag, the file it names, or piped
/// standard input.
fn read_body(body: Option<&str>, body_file: Option<&Path>) -> Result<String> {
    if let Some(body) = body {
        return Ok(body.to_owned());
    }

    if let Some(path) = body_file {
        return std::fs::read_to_string(path)
            .map_err(|err| anyhow!("read body file {}: {err}", path.display()));
    }

    if !stdin().is_terminal() {
        let mut buf = String::new();
        stdin().read_to_string(&mut buf)?;
        return Ok(buf);
    }

    Ok(String::new())
}

/// Reads the HTML body from the flag or the file it names.
fn read_html_body(html: Option<&str>, file: Option<&Path>) -> Result<Option<String>> {
    if let Some(html) = html {
        return Ok(Some(html.to_owned()));
    }

    let Some(path) = file else {
        return Ok(None);
    };

    let html = std::fs::read_to_string(path)
        .map_err(|err| anyhow!("read html body file {}: {err}", path.display()))?;

    Ok(Some(html))
}

/// Reads HTML as the text a plain-text reader expects: a block element ends
/// a line, `<br>` breaks one, tags are dropped and the entities a writer
/// emits are decoded.
///
/// A fallback for the `text/plain` part when the caller brought only markup,
/// not a faithful renderer: scripts and styles come out as their text.
fn html_to_text(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut rest = html;

    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];

        let lower_rest = &lower[lower.len() - rest.len()..];
        let Some(close) = lower_rest.find('>') else {
            break;
        };

        let tag = &lower_rest[1..close];
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or_default();

        if name == "br"
            || matches!(
                name,
                "p" | "div"
                    | "tr"
                    | "li"
                    | "table"
                    | "blockquote"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
            )
        {
            out.push('\n');
        }

        rest = &rest[close + 1..];
    }

    out.push_str(rest);

    let decoded = out
        .replace("&nbsp;", " ")
        .replace("&middot;", "·")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");

    let mut result = String::new();
    let mut blanks = 0;

    for line in decoded.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            blanks += 1;
            if blanks > 1 || result.is_empty() {
                continue;
            }
        } else {
            blanks = 0;
        }
        result.push_str(line);
        result.push('\n');
    }

    result.trim_end().to_string()
}

/// Reads the signature from the flag or the file it names.
fn read_signature(
    signature: Option<&str>,
    signature_file: Option<&Path>,
) -> Result<Option<String>> {
    if let Some(sig) = signature {
        return Ok(Some(sig.to_owned()));
    }

    if let Some(path) = signature_file {
        let bytes = std::fs::read(path)
            .map_err(|err| anyhow!("read signature file {}: {err}", path.display()))?;
        return Ok(Some(decode_signature(&bytes)));
    }

    Ok(None)
}

/// Reads the HTML signature from the value or the file it names.
///
/// A file that cannot be read leaves the message without an HTML part
/// rather than failing the send, a signature being a decoration that is
/// not worth blocking a message for. That is where this differs from
/// [`read_signature`], whose file is named explicitly enough that a
/// failure is worth reporting.
fn read_signature_html(signature: Option<&str>, signature_file: Option<&Path>) -> Option<String> {
    if let Some(signature) = signature {
        return Some(signature.to_owned());
    }

    let bytes = std::fs::read(signature_file?).ok()?;
    Some(decode_signature(&bytes))
}

/// Decodes a signature file the way the editors writing one leave it:
/// UTF-8 as it stands, a UTF-16 byte-order mark answered in kind, and
/// anything else taken as bytes rather than refused.
///
/// Thunderbird writes its exported plain-text signature as UTF-16LE, and
/// Word writes its HTML one in the code page the document declares, both
/// of which a strict UTF-8 read would reject.
fn decode_signature(bytes: &[u8]) -> String {
    let units = |bytes: &[u8], decode: fn([u8; 2]) -> u16| -> Vec<u16> {
        bytes
            .chunks_exact(2)
            .map(|c| decode([c[0], c[1]]))
            .collect()
    };

    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        return String::from_utf16_lossy(&units(rest, u16::from_le_bytes));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xfe, 0xff]) {
        return String::from_utf16_lossy(&units(rest, u16::from_be_bytes));
    }

    String::from_utf8_lossy(bytes).into_owned()
}

/// The headline naming the source message, the way Outlook writes one:
/// its sender, date, recipients and subject, one per line, a field the
/// source lacks left out rather than written empty.
fn derived_headline(source: Option<&mail_parser::Message<'_>>) -> String {
    let Some(msg) = source else {
        return String::new();
    };

    let mut lines = Vec::new();

    if let Some(from) = addresses_of(msg, "From").into_iter().next() {
        lines.push(format!("From: {from}"));
    }
    if let Some(date) = msg.date() {
        lines.push(format!("Sent: {}", format_sent(date)));
    }
    for header in ["To", "Cc"] {
        let addrs = addresses_of(msg, header);
        if !addrs.is_empty() {
            lines.push(format!("{header}: {}", addrs.join("; ")));
        }
    }
    if let Some(subject) = msg.subject() {
        lines.push(format!("Subject: {subject}"));
    }

    lines.join("\n")
}

/// The addresses a header carries, each as `Name <address>` or a bare
/// address, groups flattened, an entry without an address dropped.
pub(crate) fn addresses_of(msg: &mail_parser::Message<'_>, name: &str) -> Vec<String> {
    use mail_parser::Address as ParserAddress;

    let Some(HeaderValue::Address(addr)) = msg.header(name).cloned() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    match addr {
        ParserAddress::List(list) => {
            for a in list {
                if let Some(email) = a.address {
                    out.push(fmt_address(a.name.as_deref(), email.as_ref()));
                }
            }
        }
        ParserAddress::Group(groups) => {
            for group in groups {
                for a in group.addresses {
                    if let Some(email) = a.address {
                        out.push(fmt_address(a.name.as_deref(), email.as_ref()));
                    }
                }
            }
        }
    }
    out
}

/// One address as `Name <address>`, or a bare address when it carries no
/// name.
fn fmt_address(name: Option<&str>, email: &str) -> String {
    match name {
        Some(name) if !name.is_empty() => format!("{name} <{email}>"),
        _ => email.to_string(),
    }
}

/// The source's date, spelled the way Outlook spells it: the weekday
/// and month written out, the hour on a 12-hour clock, the offset the
/// source carries kept.
fn format_sent(date: &mail_parser::DateTime) -> String {
    let rfc3339 = date.to_rfc3339();
    match chrono::DateTime::parse_from_rfc3339(&rfc3339) {
        Ok(dt) => dt.format("%A, %B %-d, %Y %-I:%M %p").to_string(),
        Err(_) => rfc3339,
    }
}

/// Lays out the final text body: the written text, the signature after
/// its separator, then the quoted source under its headline.
fn compose_body(
    user_body: &str,
    source_text: &str,
    headline: &str,
    signature: &str,
    signature_delim: &str,
) -> String {
    let user_body = user_body.trim_end_matches('\n');
    let source_text = source_text.trim();

    let quote = if source_text.is_empty() {
        String::new()
    } else {
        let mut buf = String::new();
        if !headline.is_empty() {
            buf.push_str(headline.trim_end_matches('\n'));
            buf.push('\n');
        }
        for line in source_text.lines() {
            buf.push('>');
            if !line.starts_with('>') {
                buf.push(' ');
            }
            buf.push_str(line);
            buf.push('\n');
        }
        buf.pop();
        buf
    };

    // NOTE: the separator is written verbatim, its own trailing newline
    // included, so a delimiter meant to stand on its own line says so
    // rather than relying on a rule here.
    let signature = if signature.trim().is_empty() {
        String::new()
    } else {
        format!("{signature_delim}{}", signature.trim_end_matches('\n'))
    };

    // NOTE: the signature sits above the quote, so the quoted source of a
    // long thread never buries the name of whoever wrote the reply.
    join_blocks(&join_blocks(user_body, &signature), &quote)
}

/// Joins two body blocks with a blank line between them, an empty side
/// leaving the other as it stands.
fn join_blocks(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_string(),
        (_, true) => a.to_string(),
        _ => format!("{a}\n\n{b}"),
    }
}

/// [`join_blocks`] for the HTML body, whose blank line is a pair of
/// breaks.
fn join_html_blocks(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_string(),
        (_, true) => a.to_string(),
        _ => format!("{a}<br>\n<br>\n{b}"),
    }
}

/// Lays out the final HTML body the way [`compose_body`] lays out the
/// text one: the written body with its breaks kept and its markup
/// escaped, the signature verbatim, then the quoted source under its
/// headline inside a `<blockquote>`.
///
/// The quote keeps the source's own HTML when it carries one, so a
/// forwarded table is still a table and its markup still draws. Only a
/// source that has no HTML body falls back to its text, escaped the way
/// the written body is.
fn compose_html_body(
    user_body: &str,
    user_html: Option<&str>,
    source_html: &str,
    source_text: &str,
    headline: &str,
    signature_html: &str,
    signature_delim: &str,
) -> String {
    // NOTE: markup the caller brought goes in as it stands; a text body is
    // escaped into HTML, the way it always was.
    let user_body = match user_html {
        Some(html) => html.trim_end_matches('\n').to_string(),
        None => html_block(user_body.trim_end_matches('\n')),
    };

    // NOTE: the source's markup goes into the quote as it stands, the
    // document shell around it dropped rather than escaped: escaping it
    // would print the HTML as prose, and the shell would nest a second
    // document in the quote.
    let inner = html_body_inner(source_html).trim();
    let source = if inner.is_empty() {
        html_block(source_text.trim())
    } else {
        inner.to_string()
    };

    let quote = if source.is_empty() {
        String::new()
    } else {
        let mut buf = String::new();
        if !headline.is_empty() {
            buf.push_str(&html_block(headline.trim_end_matches('\n')));
            buf.push_str("<br>\n");
        }
        buf.push_str("<blockquote>");
        buf.push_str(&source);
        buf.push_str("</blockquote>");
        buf
    };

    let signature = if signature_html.trim().is_empty() {
        String::new()
    } else {
        format!(
            "{}<br>\n{}",
            html_block(signature_delim.trim_end_matches('\n')),
            signature_html.trim_end_matches('\n')
        )
    };

    join_html_blocks(&join_html_blocks(&user_body, &signature), &quote)
}

/// The inside of an HTML document's `<body>`, the shell around it
/// dropped, so a whole source message can sit in a `<blockquote>`
/// without nesting a document inside it.
///
/// Markup that carries no `<body>` is a fragment already and comes back
/// as it stands; an empty source comes back empty.
fn html_body_inner(html: &str) -> &str {
    // NOTE: the search runs over an ASCII-lowercased copy, whose byte
    // layout matches the original, so an offset found there is a char
    // boundary here too.
    let lower = html.to_ascii_lowercase();

    let (Some(start), Some(end)) = (lower.find("<body"), lower.rfind("</body>")) else {
        return html;
    };
    // NOTE: the open tag is read up to its own `>`, whatever attributes
    // the writer hung on `<body>` staying behind with it.
    let Some(tag_end) = html[start..].find('>') else {
        return html;
    };

    let inner = start + tag_end + 1;
    if inner > end {
        return html;
    }

    &html[inner..end]
}

/// One block of written text as HTML: every line escaped, its break kept
/// as a `<br>`, so the part reads line for line as the text one does.
fn html_block(text: &str) -> String {
    let mut out = String::new();

    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push_str("<br>\n");
        }
        escape_into(&mut out, line);
    }

    out
}

/// Writes text into a node of the HTML body, escaping the markup only:
/// a body is written as prose, so nothing else in it is a rule here.
fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
}

/// One image attached beside the HTML body under a content id, either a
/// local file its `src` was rewritten for or an image the source message
/// already carried under that id.
struct InlinedImage {
    /// The part's MIME type.
    mime: String,
    /// The name the part carries, as its `Content-Type` `name` and its
    /// `Content-Disposition` `filename`.
    ///
    /// A part naming neither is what a relay hands on as
    /// `application/octet-stream` under `filename="noName"`, and a client
    /// then has no image to draw.
    file_name: String,
    /// Content id the part is attached under: the generated one a
    /// `file://` source was rewritten to, or the source message's own,
    /// kept so the `cid:` its HTML names still resolves.
    cid: String,
    /// The image's bytes.
    bytes: Vec<u8>,
}

/// Reads every `file://` image the HTML names, replacing its `src` with
/// the `cid:` it is attached under, and returns the rewritten HTML
/// beside the images to attach.
///
/// An image that cannot be read keeps the `src` it was written with:
/// failing the send would let a missing decoration block a message, and
/// a recipient sees a broken image either way. A `data:` source is
/// self-contained and a remote one is out of reach without the network,
/// so both are left as they stand.
fn inline_local_images(html: &str) -> (String, Vec<InlinedImage>) {
    let mut images: Vec<InlinedImage> = Vec::new();
    let mut seen: HashMap<PathBuf, String> = HashMap::new();
    let mut out = String::with_capacity(html.len());
    // NOTE: the search runs over an ASCII-lowercased copy, whose byte
    // layout matches the original, so an offset found there is a char
    // boundary here too.
    let lower = html.to_ascii_lowercase();
    let mut search = 0;
    let mut copied = 0;

    while let Some(offset) = lower[search..].find("src=") {
        let at = search + offset + "src=".len();
        let Some((value, start, end)) = quoted_value(html, at) else {
            search = at;
            continue;
        };
        search = end;

        let Some((path, bytes)) = read_local_image(value) else {
            continue;
        };

        let cid = match seen.entry(path) {
            Entry::Occupied(entry) => entry.get().clone(),
            Entry::Vacant(entry) => {
                let cid = format!("image{}@himalaya", images.len());
                let file_name = entry
                    .key()
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("image{}", images.len()));
                images.push(InlinedImage {
                    mime: mime_for(entry.key()),
                    file_name,
                    cid: cid.clone(),
                    bytes,
                });
                entry.insert(cid.clone());
                cid
            }
        };

        out.push_str(&html[copied..start]);
        out.push_str("cid:");
        out.push_str(&cid);
        copied = end;
    }

    out.push_str(&html[copied..]);

    (out, images)
}

/// Every image the source message carries under a content id its HTML
/// names, read out to be attached under that same id so the quoted
/// `cid:` source still draws.
///
/// A part whose content id the HTML never names is left alone, as is one
/// that is no image or that decoded to nothing: an image the quote does
/// not draw is weight the recipient does not need. The angle brackets
/// around the id a header may carry are dropped, the `Content-ID` header
/// of the composed message putting them back.
fn source_cid_images(
    source: Option<&mail_parser::Message<'_>>,
    source_html: &str,
) -> Vec<InlinedImage> {
    let Some(source) = source else {
        return Vec::new();
    };

    // NOTE: the search runs over an ASCII-lowercased copy, the `cid:` a
    // source is written with being case-insensitive in HTML but not in
    // the comparison made here.
    let lower = source_html.to_ascii_lowercase();
    let mut images = Vec::new();

    for part in &source.parts {
        if part.is_multipart() || part.is_message() {
            continue;
        }

        let Some(cid) = part.content_id() else {
            continue;
        };
        let cid = cid.trim().trim_start_matches('<').trim_end_matches('>');
        if cid.is_empty() || !lower.contains(&format!("cid:{}", cid.to_ascii_lowercase())) {
            continue;
        }

        let Some(content_type) = part.content_type() else {
            continue;
        };
        if !content_type.ctype().eq_ignore_ascii_case("image") {
            continue;
        }

        let bytes = part.contents();
        if bytes.is_empty() {
            continue;
        }

        let mime = match content_type.subtype() {
            Some(subtype) => format!("{}/{}", content_type.ctype(), subtype),
            None => content_type.ctype().to_string(),
        };
        let file_name = part
            .attachment_name()
            .map(str::to_owned)
            .unwrap_or_else(|| cid.rsplit('/').next().unwrap_or("image").to_string());

        images.push(InlinedImage {
            mime,
            file_name,
            cid: cid.to_string(),
            bytes: bytes.to_vec(),
        });
    }

    images
}

/// The offsets of a quoted attribute value, and the value itself, the
/// offsets spanning what a rewritten `src` replaces.
///
/// A value that is not quoted comes back as `None`, the writer's own
/// spelling then left as it stands rather than guessed at.
fn quoted_value(html: &str, at: usize) -> Option<(&str, usize, usize)> {
    let rest = html.get(at..)?.trim_start_matches([' ', '\t', '\r', '\n']);
    let quote = rest.chars().next()?;

    if quote != '"' && quote != '\'' {
        return None;
    }

    let start = html.len() - rest.len() + quote.len_utf8();
    let end = start + html.get(start..)?.find(quote)?;

    Some((&html[start..end], start, end))
}

/// Reads the local file a `file://` source names, with the path that
/// answered, or `None` when the source names something else or its file
/// cannot be read.
fn read_local_image(src: &str) -> Option<(PathBuf, Vec<u8>)> {
    let rest = src.get(.."file://".len())?;
    if !rest.eq_ignore_ascii_case("file://") {
        return None;
    }

    let decoded = percent_encoding::percent_decode_str(src.get("file://".len()..)?)
        .decode_utf8_lossy()
        .into_owned();

    // NOTE: Word writes a Windows path as `file:///D:\...`, whose extra
    // slash the filesystem does not know, while a POSIX absolute path
    // keeps its own.
    let trimmed = decoded.trim_start_matches(['/', '\\']);

    for candidate in [decoded.as_str(), trimmed] {
        let path = PathBuf::from(candidate);
        if let Ok(bytes) = std::fs::read(&path) {
            return Some((path, bytes));
        }
    }

    None
}

/// Whether a subject already carries a `Re:` or `Fwd:` prefix.
fn has_prefix(subject: &str, prefix: &str) -> bool {
    let s = subject.trim_start();
    // NOTE: the colon is part of the comparison, letters alone reading
    // "Ready to ship" as already `Re:`-prefixed.
    let p = prefix.trim();
    s.len() >= p.len() && s.get(..p.len()).map(|h| h.eq_ignore_ascii_case(p)) == Some(true)
}

/// Derives the recipients of a reply from the source's `Reply-To`, or
/// from its `From` when it names none.
fn reply_recipients(msg: &mail_parser::Message<'_>) -> Option<Address<'static>> {
    use mail_parser::Address as ParserAddress;

    let header = msg
        .header("Reply-To")
        .or_else(|| msg.header("From"))
        .cloned();

    let HeaderValue::Address(addr) = header? else {
        return None;
    };

    let collected: Vec<Address<'static>> = match addr {
        ParserAddress::List(list) => list
            .into_iter()
            .filter_map(|a| {
                let email = a.address?.into_owned();
                let name = a.name.map(|s| s.into_owned());
                Some(Address::new_address(name, email))
            })
            .collect(),
        ParserAddress::Group(groups) => groups
            .into_iter()
            .flat_map(|g| g.addresses.into_iter())
            .filter_map(|a| {
                let email = a.address?.into_owned();
                let name = a.name.map(|s| s.into_owned());
                Some(Address::new_address(name, email))
            })
            .collect(),
    };

    if collected.is_empty() {
        None
    } else {
        Some(Address::new_list(collected))
    }
}

/// Builds the `References` header of a reply: the source's own chain,
/// or its `In-Reply-To`, with the source id appended.
fn compute_references(msg: &mail_parser::Message<'_>, source_message_id: &str) -> String {
    let mut out = String::new();

    if let Some(header) = msg.header("References") {
        if let HeaderValue::TextList(items) = header {
            for r in items {
                push_msg_id(&mut out, r);
            }
        } else if let HeaderValue::Text(s) = header {
            for r in s.split_whitespace() {
                push_msg_id(&mut out, r);
            }
        }
    } else if let Some(header) = msg.header("In-Reply-To") {
        if let HeaderValue::TextList(items) = header {
            for r in items {
                push_msg_id(&mut out, r);
            }
        } else if let HeaderValue::Text(s) = header {
            for r in s.split_whitespace() {
                push_msg_id(&mut out, r);
            }
        }
    }

    push_msg_id(&mut out, source_message_id);
    out
}

/// Appends one message id to a `References` chain, wrapped in angle
/// brackets.
fn push_msg_id(out: &mut String, id: &str) {
    let id = id.trim();
    if id.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push(' ');
    }
    if id.starts_with('<') {
        out.push_str(id);
    } else {
        out.push('<');
        out.push_str(id);
        out.push('>');
    }
}

/// Guesses the MIME type of an attachment from its path.
fn mime_for(path: &Path) -> String {
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_owned()
}

/// Reads an attachment from disk as a part of its own, carrying the name
/// it was written under.
fn read_attachment(path: &Path) -> Result<MimePart<'static>> {
    let bytes =
        std::fs::read(path).map_err(|err| anyhow!("read attachment {}: {err}", path.display()))?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "attachment".to_string());

    Ok(MimePart::new(mime_for(path), bytes).attachment(file_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The opening of a PNG, which is all the builder ever looks at: it
    /// carries the bytes and leaves reading them to the client.
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

    /// A raw source message for the reply and forward tests, carrying a
    /// `References` header so threading can be asserted.
    const SOURCE: &[u8] = b"From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: Project update\r\n\
Message-ID: <orig-2@example.com>\r\n\
References: <orig-0@example.com> <orig-1@example.com>\r\n\
\r\n\
Original body line.\r\n";

    fn parse(raw: &[u8]) -> mail_parser::Message<'_> {
        MessageParser::new()
            .parse(raw)
            .expect("parse built message")
    }

    fn source(mode: SourceMode) -> SourceArgs<'static> {
        SourceArgs {
            raw: SOURCE,
            mode,
            quote_headline: Some("On a day, Alice wrote:"),
        }
    }

    fn args<'a>(
        from: &'a str,
        to: &'a [String],
        subject: Option<&'a str>,
        body: &'a str,
    ) -> BuilderArgs<'a> {
        BuilderArgs {
            from: Some(from),
            from_name: None,
            to,
            cc: &[],
            bcc: &[],
            subject,
            body: Some(body),
            body_file: None,
            html_body: None,
            html_body_file: None,
            attach: &[],
            signature: None,
            signature_file: None,
            signature_html: None,
            signature_html_file: None,
            signature_delim: "-- \n",
        }
    }

    #[test]
    fn compose_populates_headers_and_body() {
        let to = vec!["bob@example.com".to_string()];
        let cc = vec!["carol@example.com".to_string()];
        let mut a = args("alice@example.com", &to, Some("Hello"), "Hi Bob");
        a.cc = &cc;

        let raw = build(a, None).unwrap();
        let msg = parse(&raw);
        let text = String::from_utf8(raw.clone()).unwrap();

        assert_eq!(msg.subject(), Some("Hello"));
        assert!(msg.body_text(0).unwrap().contains("Hi Bob"));
        assert!(text.contains("alice@example.com"));
        assert!(text.contains("bob@example.com"));
        assert!(text.contains("carol@example.com"));
        assert!(!text.contains("In-Reply-To"));
    }

    #[test]
    fn compose_names_the_from_address() {
        let to = vec!["bob@example.com".to_string()];
        let mut a = args("alice@example.com", &to, Some("Hello"), "Hi Bob");
        // NOTE: a comma is what an unquoted display name breaks on, the
        // header then reading as two addresses.
        a.from_name = Some("Doe, Alice");

        let raw = build(a, None).unwrap();
        let text = String::from_utf8(raw).unwrap();

        assert!(text.contains("From: \"Doe, Alice\" <alice@example.com>"));
    }

    #[test]
    fn reply_sets_subject_recipients_and_threading() {
        let empty: Vec<String> = Vec::new();
        let a = args("bob@example.com", &empty, None, "My reply");

        let raw = build(a, Some(source(SourceMode::Reply))).unwrap();
        let msg = parse(&raw);
        let text = String::from_utf8(raw.clone()).unwrap();

        assert_eq!(msg.subject(), Some("Re: Project update"));
        assert!(text.contains("alice@example.com"));
        assert!(text.contains("In-Reply-To:"));
        assert!(text.contains("orig-2@example.com"));
        let body = msg.body_text(0).unwrap();
        assert!(body.contains("My reply"));
        assert!(body.contains("On a day, Alice wrote:"));
        assert!(body.contains("> Original body line."));
    }

    #[test]
    fn reply_keeps_existing_re_prefix() {
        let raw = b"Subject: Re: Already replied\r\nMessage-ID: <x@e>\r\n\r\nbody";
        let src = SourceArgs {
            raw,
            mode: SourceMode::Reply,
            quote_headline: Some(""),
        };
        let empty: Vec<String> = Vec::new();
        let built = build(args("b@e", &empty, None, "r"), Some(src)).unwrap();
        assert_eq!(parse(&built).subject(), Some("Re: Already replied"));
    }

    #[test]
    fn reply_prefixes_subject_that_merely_starts_with_re_letters() {
        let raw = b"Subject: Ready to ship\r\nMessage-ID: <x@e>\r\n\r\nbody";
        let src = SourceArgs {
            raw,
            mode: SourceMode::Reply,
            quote_headline: Some(""),
        };
        let empty: Vec<String> = Vec::new();
        let built = build(args("b@e", &empty, None, "r"), Some(src)).unwrap();
        assert_eq!(parse(&built).subject(), Some("Re: Ready to ship"));
    }

    #[test]
    fn reply_explicit_to_overrides_source_from() {
        let to = vec!["dave@example.com".to_string()];
        let raw = build(
            args("bob@example.com", &to, None, "r"),
            Some(source(SourceMode::Reply)),
        )
        .unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("dave@example.com"));
        assert!(!text.contains("alice@example.com"));
    }

    #[test]
    fn forward_prefixes_subject_and_omits_in_reply_to() {
        let to = vec!["dave@example.com".to_string()];
        let raw = build(
            args("bob@example.com", &to, None, "FYI"),
            Some(source(SourceMode::Forward)),
        )
        .unwrap();
        let msg = parse(&raw);
        let text = String::from_utf8(raw.clone()).unwrap();

        assert_eq!(msg.subject(), Some("Fwd: Project update"));
        assert!(!text.contains("In-Reply-To"));
        assert!(msg.body_text(0).unwrap().contains("> Original body line."));
    }

    #[test]
    fn has_prefix_requires_the_colon_case_insensitively() {
        assert!(has_prefix("Re: x", "Re: "));
        assert!(has_prefix("re:x", "Re: "));
        assert!(has_prefix("RE: x", "Re: "));
        assert!(has_prefix("Fwd: x", "Fwd: "));
        assert!(!has_prefix("Ready to ship", "Re: "));
        assert!(!has_prefix("Review", "Re: "));
        assert!(!has_prefix("Forwarding note", "Fwd: "));
    }

    #[test]
    fn compute_references_appends_source_id() {
        let msg = parse(SOURCE);
        assert_eq!(
            compute_references(&msg, "orig-2@example.com"),
            "<orig-0@example.com> <orig-1@example.com> <orig-2@example.com>",
        );

        let raw = b"In-Reply-To: <a@e>\r\nMessage-ID: <b@e>\r\n\r\nx";
        let msg = parse(raw);
        assert_eq!(compute_references(&msg, "b@e"), "<a@e> <b@e>");

        let raw = b"Message-ID: <b@e>\r\n\r\nx";
        let msg = parse(raw);
        assert_eq!(compute_references(&msg, "b@e"), "<b@e>");
    }

    #[test]
    fn push_msg_id_wraps_and_separates() {
        let mut out = String::new();
        push_msg_id(&mut out, "a@e");
        push_msg_id(&mut out, "<b@e>");
        push_msg_id(&mut out, "  ");
        push_msg_id(&mut out, "c@e");
        assert_eq!(out, "<a@e> <b@e> <c@e>");
    }

    #[test]
    fn parse_mailboxes_splits_name_and_address() {
        let alice =
            |name: Option<&str>| vec![(name.map(str::to_owned), "alice@example.org".into())];

        let mailboxes = parse_mailboxes("Alice <alice@example.org>").unwrap();
        assert_eq!(mailboxes, alice(Some("Alice")));

        let mailboxes = parse_mailboxes("alice@example.org").unwrap();
        assert_eq!(mailboxes, alice(None));

        let mailboxes = parse_mailboxes("\"Doe, Alice\" <alice@example.org>").unwrap();
        assert_eq!(mailboxes, alice(Some("Doe, Alice")));

        let mailboxes = parse_mailboxes("=?utf-8?B?QWxpY2U=?= <alice@example.org>").unwrap();
        assert_eq!(mailboxes, alice(Some("Alice")));

        let mailboxes = parse_mailboxes("alice@example.org, Bob <bob@example.org>").unwrap();
        assert_eq!(mailboxes[0], (None, "alice@example.org".into()));
        assert_eq!(mailboxes[1], (Some("Bob".into()), "bob@example.org".into()));

        assert!(parse_mailboxes("not-an-address").is_err());
        assert!(parse_mailboxes("").is_err());
    }

    #[test]
    fn compose_from_keeps_a_spelled_out_display_name_apart() {
        let empty: Vec<String> = Vec::new();
        let raw = build(args("Alice <alice@example.org>", &empty, None, "hi"), None).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();

        assert!(!text.contains("<Alice <alice@example.org>>"));

        let msg = parse(&raw);
        let from = msg.from().unwrap().first().unwrap();
        assert_eq!(from.name(), Some("Alice"));
        assert_eq!(from.address(), Some("alice@example.org"));
    }

    #[test]
    fn compose_to_keeps_a_spelled_out_display_name_apart() {
        let to = vec!["Alice <alice@example.org>".to_string()];
        let raw = build(args("sender@example.org", &to, None, "hi"), None).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();

        // regression: the whole value used to land inside the brackets
        assert!(!text.contains("<Alice <alice@example.org>>"));

        let msg = parse(&raw);
        let to_addr = msg.to().unwrap().first().unwrap();
        assert_eq!(to_addr.name(), Some("Alice"));
        assert_eq!(to_addr.address(), Some("alice@example.org"));
    }

    #[test]
    fn compose_to_keeps_every_mailbox_of_every_value() {
        let to = vec![
            "\"Doe, Alice\" <alice@example.org>, bob@example.org".to_string(),
            "carol@example.org".to_string(),
        ];
        let raw = build(args("sender@example.org", &to, None, "hi"), None).unwrap();

        let msg = parse(&raw);
        let to: Vec<_> = msg.to().unwrap().iter().collect();
        assert_eq!(to.len(), 3);
        assert_eq!(to[0].name(), Some("Doe, Alice"));
        assert_eq!(to[0].address(), Some("alice@example.org"));
        assert_eq!(to[1].address(), Some("bob@example.org"));
        assert_eq!(to[2].address(), Some("carol@example.org"));
    }

    #[test]
    fn compose_body_puts_the_signature_above_the_quoted_source() {
        let both = compose_body("mine", "theirs", "wrote:", "Alice", "-- \n");
        assert_eq!(both, "mine\n\n-- \nAlice\n\nwrote:\n> theirs");

        // NOTE: no signature leaves the written body to meet the quote.
        let unsigned = compose_body("mine", "theirs", "wrote:", "", "-- \n");
        assert_eq!(unsigned, "mine\n\nwrote:\n> theirs");

        // NOTE: an empty written body starts the message at the signature.
        let unwritten = compose_body("", "theirs", "wrote:", "Alice", "-- \n");
        assert_eq!(unwritten, "-- \nAlice\n\nwrote:\n> theirs");

        // NOTE: a compose carries no source, so the signature ends it.
        let unquoted = compose_body("mine", "", "", "Alice", "-- \n");
        assert_eq!(unquoted, "mine\n\n-- \nAlice");

        assert_eq!(compose_body("", "", "", "", "-- \n"), "");
    }

    #[test]
    fn compose_body_writes_the_signature_delimiter_verbatim() {
        // NOTE: a delimiter meant to stand on its own line carries its own
        // newline; one that does not, does not.
        let custom = compose_body("mine", "", "", "Alice", "~~~\n");
        assert_eq!(custom, "mine\n\n~~~\nAlice");

        let inline = compose_body("mine", "", "", "Alice", "");
        assert_eq!(inline, "mine\n\nAlice");
    }

    /// The `BuilderArgs` of a compose carrying both signatures, the pair
    /// an account with an HTML signature writes.
    fn both_signatures<'a>(body: &'a str, signature_html: &'a str) -> BuilderArgs<'a> {
        let mut builder_args = args("alice@example.com", &[], Some("Hello"), body);
        builder_args.signature = Some("Alice");
        builder_args.signature_html = Some(signature_html);
        builder_args
    }

    #[test]
    fn compose_without_html_signature_stays_text_only() {
        let raw = build(
            args("alice@example.com", &[], Some("Hello"), "Hi Bob"),
            None,
        )
        .unwrap();
        let text = String::from_utf8(raw).unwrap();

        assert!(text.contains("Content-Type: text/plain"));
        assert!(!text.contains("multipart"));
    }

    #[test]
    fn an_html_signature_adds_an_html_part_beside_the_text_one() {
        let raw = build(both_signatures("Hi Bob", "<p>Alice</p>"), None).unwrap();
        let msg = parse(&raw);
        let text = String::from_utf8(raw.clone()).unwrap();

        assert!(text.contains("multipart/alternative"));

        let text_body = msg.body_text(0).unwrap();
        assert_eq!(decoded(&text_body).trim_end(), "Hi Bob\n\n-- \nAlice");

        // NOTE: the delimiter and the written body are text nodes, so
        // their markup is escaped and their breaks spelled out, while the
        // signature is HTML already and goes in as it stands.
        let html_body = msg.body_html(0).unwrap();
        assert_eq!(
            decoded(&html_body).trim_end(),
            "Hi Bob<br>\n<br>\n-- <br>\n<p>Alice</p>"
        );
    }

    /// A decoded body with its line endings normalized: the `\n` a body is
    /// written with is spelled `\r\n` on the wire, and comes back so.
    fn decoded(body: &str) -> String {
        body.replace("\r\n", "\n")
    }

    #[test]
    fn the_html_part_leaves_the_text_part_untouched() {
        let plain = build(
            {
                let mut builder_args = args("alice@example.com", &[], Some("Hello"), "Hi Bob");
                builder_args.signature = Some("Alice");
                builder_args
            },
            None,
        )
        .unwrap();
        let both = build(both_signatures("Hi Bob", "<p>Alice</p>"), None).unwrap();

        assert_eq!(
            parse(&plain).body_text(0).unwrap(),
            parse(&both).body_text(0).unwrap(),
        );
    }

    #[test]
    fn a_local_image_travels_as_a_cid_part() {
        let dir = tempfile::tempdir().unwrap();
        let logo = dir.path().join("logo.png");
        std::fs::write(&logo, PNG).unwrap();

        let signature_html = format!("<p><img src=\"file:///{}\"></p>", logo.display());
        let raw = build(both_signatures("Hi Bob", &signature_html), None).unwrap();
        let msg = parse(&raw);
        let text = String::from_utf8(raw.clone()).unwrap();

        let html_body = msg.body_html(0).unwrap();
        assert!(html_body.contains("cid:image0@himalaya"), "{html_body}");
        assert!(!html_body.contains("file://"), "{html_body}");

        assert!(text.contains("Content-ID: <image0@himalaya>"));
        assert!(text.contains("Content-Disposition: inline"));
        assert!(text.contains("Content-Type: image/png"));
    }

    #[test]
    fn one_image_named_twice_is_attached_once() {
        let dir = tempfile::tempdir().unwrap();
        let logo = dir.path().join("logo.png");
        std::fs::write(&logo, PNG).unwrap();

        let src = format!("file:///{}", logo.display());
        let signature_html = format!("<img src=\"{src}\"><img src=\"{src}\">");
        let raw = build(both_signatures("Hi Bob", &signature_html), None).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();

        assert_eq!(text.matches("Content-ID:").count(), 1);
        let msg = parse(&raw);
        let html_body = msg.body_html(0).unwrap();
        assert_eq!(html_body.matches("cid:image0@himalaya").count(), 2);
    }

    #[test]
    fn an_unreadable_image_is_left_as_written() {
        let raw = build(
            both_signatures("Hi Bob", "<img src=\"file:///nope/missing.png\">"),
            None,
        )
        .unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let msg = parse(&raw);

        assert!(
            msg.body_html(0)
                .unwrap()
                .contains("file:///nope/missing.png")
        );
        assert!(!text.contains("Content-ID:"));
    }

    #[test]
    fn a_remote_or_embedded_image_is_left_as_written() {
        let signature_html = "<img src=\"https://example.org/logo.png\">\
<img src=\"data:image/png;base64,iVBORw0KGgo=\">";
        let raw = build(both_signatures("Hi Bob", signature_html), None).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let msg = parse(&raw);

        let html_body = msg.body_html(0).unwrap();
        assert!(html_body.contains("https://example.org/logo.png"));
        assert!(html_body.contains("data:image/png;base64,iVBORw0KGgo="));
        assert!(!text.contains("Content-ID:"));
    }

    #[test]
    fn an_absent_html_signature_file_does_not_fail_the_send() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("gone.htm");

        let mut builder_args = args("alice@example.com", &[], Some("Hello"), "Hi Bob");
        builder_args.signature_html_file = Some(&missing);

        let raw = build(builder_args, None).unwrap();
        let text = String::from_utf8(raw).unwrap();

        assert!(text.contains("Content-Type: text/plain"));
        assert!(!text.contains("multipart"));
    }

    #[test]
    fn configured_signature_files_are_read_and_decoded() {
        let dir = tempfile::tempdir().unwrap();
        let text_file = dir.path().join("sig.txt");
        // NOTE: Thunderbird exports its plain-text signature as UTF-16LE.
        std::fs::write(
            &text_file,
            [0xff, 0xfe, b'A', 0, b'l', 0, b'i', 0, b'c', 0, b'e', 0],
        )
        .unwrap();
        let html_file = dir.path().join("sig.htm");
        std::fs::write(&html_file, b"<p>Alice</p>").unwrap();

        let mut builder_args = args("alice@example.com", &[], Some("Hello"), "Hi Bob");
        builder_args.signature_file = Some(&text_file);
        builder_args.signature_html_file = Some(&html_file);

        let raw = build(builder_args, None).unwrap();
        let msg = parse(&raw);

        assert!(decoded(&msg.body_text(0).unwrap()).contains("-- \nAlice"));
        assert!(msg.body_html(0).unwrap().contains("<p>Alice</p>"));
    }

    #[test]
    fn read_signature_html_answers_none_when_nothing_is_configured() {
        assert_eq!(read_signature_html(None, None), None);
    }

    #[test]
    fn decode_signature_reads_utf8_and_utf16_byte_order_marks() {
        assert_eq!(decode_signature(b"Alice"), "Alice");
        assert_eq!(
            decode_signature(&[0xff, 0xfe, b'A', 0, b'l', 0, b'i', 0, b'c', 0, b'e', 0]),
            "Alice",
        );
        assert_eq!(
            decode_signature(&[0xfe, 0xff, 0, b'A', 0, b'l', 0, b'i', 0, b'c', 0, b'e']),
            "Alice",
        );
    }

    #[test]
    fn compose_html_body_keeps_lines_and_escapes_markup() {
        let html = compose_html_body("a <b> & c\nd", None, "", "", "", "", "-- \n");
        assert_eq!(html, "a &lt;b&gt; &amp; c<br>\nd");
    }

    #[test]
    fn compose_html_body_puts_the_signature_above_the_blockquote() {
        let both = compose_html_body("mine", None, "", "theirs", "wrote:", "<p>Alice</p>", "-- \n");
        assert_eq!(
            both,
            "mine<br>\n<br>\n-- <br>\n<p>Alice</p><br>\n<br>\nwrote:<br>\n\
             <blockquote>theirs</blockquote>"
        );

        // NOTE: no signature leaves the written body to meet the quote.
        let unsigned = compose_html_body("mine", None, "", "theirs", "wrote:", "", "-- \n");
        assert_eq!(
            unsigned,
            "mine<br>\n<br>\nwrote:<br>\n<blockquote>theirs</blockquote>"
        );

        // NOTE: a compose carries no source, so the signature ends it.
        let unquoted = compose_html_body("mine", None, "", "", "", "<p>Alice</p>", "-- \n");
        assert_eq!(unquoted, "mine<br>\n<br>\n-- <br>\n<p>Alice</p>");
    }

    #[test]
    fn a_reply_carries_its_signature_above_its_quoted_source_in_both_parts() {
        let mut builder_args = both_signatures("My reply", "<p>Alice</p>");
        builder_args.subject = None;

        let raw = build(builder_args, Some(source(SourceMode::Reply))).unwrap();
        let msg = parse(&raw);
        let text_body = decoded(&msg.body_text(0).unwrap());
        let html_body = decoded(&msg.body_html(0).unwrap());

        let written_at = text_body.find("My reply").unwrap();
        let signature_at = text_body.find("-- \nAlice").unwrap();
        let quote_at = text_body.find("> Original body line.").unwrap();
        assert!(written_at < signature_at, "{text_body}");
        assert!(signature_at < quote_at, "{text_body}");

        assert!(html_body.contains("On a day, Alice wrote:<br>\n<blockquote>"));
        let written_at = html_body.find("My reply").unwrap();
        let signature_at = html_body.find("-- <br>").unwrap();
        let quote_at = html_body.find("<blockquote>").unwrap();
        assert!(written_at < signature_at, "{html_body}");
        assert!(signature_at < quote_at, "{html_body}");
    }

    /// A source message whose body is HTML, holding the markup a forward
    /// must not lose: a table, a styled cell and an image named by
    /// content id. It carries no plain-text body, deliberately: the shape
    /// Word and Outlook produce.
    const HTML_SOURCE: &[u8] = b"From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: Project update\r\n\
Message-ID: <orig-3@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/alternative; boundary=\"bnd\"\r\n\
\r\n\
--bnd\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<html><head><style>td { color: red; }</style></head><body>\
<table><tr><td><b>Cell</b></td></tr></table></body></html>\r\n\
--bnd--\r\n";

    /// A source message carrying an image under a content id its HTML
    /// names, the way a pasted or drawn figure travels.
    const IMAGE_SOURCE: &[u8] = b"From: Alice <alice@example.com>\r\n\
Subject: Project update\r\n\
Message-ID: <orig-4@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/related; boundary=\"bnd\"\r\n\
\r\n\
--bnd\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<html><body><img src=\"cid:logo@example.com\"></body></html>\r\n\
--bnd\r\n\
Content-Type: image/png; name=\"logo.png\"\r\n\
Content-Disposition: inline; filename=\"logo.png\"\r\n\
Content-ID: <logo@example.com>\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
iVBORw0KGgo=\r\n\
--bnd--\r\n";

    fn forward(raw: &[u8]) -> String {
        let src = SourceArgs {
            raw,
            mode: SourceMode::Forward,
            quote_headline: Some("wrote:"),
        };
        let built = build(both_signatures("FYI", "<p>Alice</p>"), Some(src)).unwrap();
        decoded(&parse(&built).body_html(0).unwrap())
    }

    #[test]
    fn an_html_quote_falls_back_to_the_escaped_text_of_a_plain_source() {
        let html = forward(SOURCE);

        assert!(
            html.contains("wrote:<br>\n<blockquote>Original body line.</blockquote>"),
            "{html}"
        );

        // NOTE: a source with no HTML body keeps the escaped text, markup
        // in it printed as the prose it is.
        let raw = b"Subject: Plain\r\nMessage-ID: <p@e>\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\n\
A <b>bold</b> line\r\n";
        let html = forward(raw);

        assert!(
            html.contains("<blockquote>A &lt;b&gt;bold&lt;/b&gt; line</blockquote>"),
            "{html}"
        );
    }

    #[test]
    fn an_html_quote_keeps_the_markup_of_an_html_source() {
        let html = forward(HTML_SOURCE);
        let quote = html.split("<blockquote>").nth(1).unwrap_or_default();

        assert!(
            quote.contains("<table><tr><td><b>Cell</b></td></tr></table>"),
            "{html}"
        );
        assert!(!html.contains("&lt;table"), "{html}");

        // NOTE: the shell of the source document is dropped, so no second
        // document and no global stylesheet nests in the quote.
        assert!(!html.contains("<html"), "{html}");
        assert!(!html.contains("<body"), "{html}");
        assert!(!html.contains("<style"), "{html}");
        assert!(!html.contains("</html>"), "{html}");
    }

    #[test]
    fn an_image_the_source_names_travels_under_its_own_content_id() {
        let src = SourceArgs {
            raw: IMAGE_SOURCE,
            mode: SourceMode::Forward,
            quote_headline: Some("wrote:"),
        };
        let built = build(both_signatures("FYI", "<p>Alice</p>"), Some(src)).unwrap();
        let text = String::from_utf8(built.clone()).unwrap();
        let html = decoded(&parse(&built).body_html(0).unwrap());

        assert!(html.contains("cid:logo@example.com"), "{html}");
        assert!(text.contains("Content-ID: <logo@example.com>"), "{text}");
        assert!(text.contains("Content-Type: image/png"), "{text}");
        assert!(text.contains("Content-Disposition: inline"), "{text}");
    }

    #[test]
    fn an_image_the_source_does_not_name_is_left_behind() {
        let raw = String::from_utf8(IMAGE_SOURCE.to_vec())
            .unwrap()
            .replace("src=\"cid:logo@example.com\"", "src=\"logo.png\"");
        let src = SourceArgs {
            raw: raw.as_bytes(),
            mode: SourceMode::Forward,
            quote_headline: Some("wrote:"),
        };
        let built = build(both_signatures("FYI", "<p>Alice</p>"), Some(src)).unwrap();
        let text = String::from_utf8(built).unwrap();

        assert!(!text.contains("Content-ID: <logo@example.com>"), "{text}");
    }

    #[test]
    fn html_body_inner_unwraps_a_document_and_keeps_anything_else() {
        let doc = "<html><head><style>p{}</style></head><body class=\"x\"><p>hi</p></body></html>";
        assert_eq!(html_body_inner(doc), "<p>hi</p>");

        // NOTE: the element name is matched whatever its case.
        assert_eq!(html_body_inner("<HTML><BODY>a</BODY></HTML>"), "a");

        // NOTE: markup with no `<body>` is a fragment already, and comes
        // back as it stands rather than emptied out.
        assert_eq!(html_body_inner("<p>frag</p>"), "<p>frag</p>");
        assert_eq!(
            html_body_inner("<html><head></head></html>"),
            "<html><head></head></html>"
        );
        assert_eq!(html_body_inner(""), "");
    }

    #[test]
    fn quoted_value_reads_both_quote_styles_and_refuses_the_rest() {
        let html = "<img src=\"a.png\"><img src='b.png'><img src=c.png>";
        let after = |needle: &str| html.find(needle).unwrap() + "src=".len();

        assert_eq!(quoted_value(html, after("src=\"")), Some(("a.png", 10, 15)));
        assert_eq!(quoted_value(html, after("src='")), Some(("b.png", 27, 32)));
        // NOTE: an unquoted value is the writer's own spelling, left as
        // it stands rather than guessed at.
        assert_eq!(quoted_value(html, after("src=c")), None);
    }
}
