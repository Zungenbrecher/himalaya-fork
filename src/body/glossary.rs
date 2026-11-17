//! # Glossary
//!
//! The terms a body carries, cut from it before anything is kept about
//! them.
//!
//! A mailbox is asked for two very different things. One is a subject —
//! "the mail about the salary round" — and meaning finds it. The other is a
//! name: a server `hwadm`, a part `CN0015VMC04580`, a ticket `REQ1258982`,
//! a program `skeur-mecbr001.p`. A name is remembered *because* it is odd,
//! and it is asked for more often than anything else; what finds it is a
//! literal match.
//!
//! What is cut here is what a body *says*. Markup, the signature below its
//! `-- ` delimiter, the header block a forwarded message drags in — all of
//! it is dressed on the message rather than written into it — and a run of
//! letters and digits long enough to be encoded data is not a word at all.
//! Taking those away first is what leaves the tokens a person would type.
//!
//! Whether a token is a *term* is a wider question than the one this module
//! answers. It also depends on how rarely the account holds it, on the
//! addresses the message names and on the files it carries; those are read
//! from the cache, beside the messages, and never here. What is decided
//! here is shape alone: whether a token looks like an identifier, and
//! whether it is a date — which is a filter rather than a name, however
//! much it is shaped like one.

use std::collections::HashSet;

/// The shortest run of letters, digits and base64's own punctuation that is
/// encoded data rather than a word.
///
/// The run is what makes it one: it carries no separator, so an
/// attachment's name taken whole — `261300057688_220375_MXUSD_071026062323.pdf`
/// in the mailbox this is for — survives where a base64 line does not.
const ENCODED_RUN: usize = 24;

/// The longest run of Chinese characters taken as one token.
const CJK_RUN: usize = 4;

/// The shortest token kept, in characters.
///
/// One character distinguishes no word from another, whatever it is spelled
/// in, so a lone letter and a lone Chinese character are both dropped.
const MIN_TOKEN_CHARS: usize = 2;

/// The named entities a body actually carries, and what they say.
///
/// A handful rather than the whole table: what arrives here has been
/// through a mail client on its way out, and those five hundred names are
/// mostly mathematics and glyphs no message says anything with.
const ENTITIES: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    // NOTE: a non-breaking space is a word gap, so it reads as a space
    // rather than as the character it technically stands for.
    ("nbsp", ' '),
    ("ensp", ' '),
    ("emsp", ' '),
    ("thinsp", ' '),
    ("mdash", '—'),
    ("ndash", '–'),
    ("hellip", '…'),
    ("lsquo", '‘'),
    ("rsquo", '’'),
    ("ldquo", '“'),
    ("rdquo", '”'),
    ("laquo", '«'),
    ("raquo", '»'),
    ("bull", '•'),
    ("middot", '·'),
    ("copy", '©'),
    ("reg", '®'),
    ("trade", '™'),
    ("deg", '°'),
    ("sect", '§'),
    ("para", '¶'),
    ("plusmn", '±'),
    ("times", '×'),
    ("divide", '÷'),
    ("euro", '€'),
    ("pound", '£'),
    ("yen", '¥'),
    ("cent", '¢'),
    // A soft hyphen is a line-breaking hint, not a character the body says.
    ("shy", '\u{ad}'),
];

/// The longest an entity's own name may be, `;` excluded.
const MAX_ENTITY: usize = 32;

/// The header names a forwarded message drags in with its body.
const FORWARDED_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "date",
    "sent",
    "sender",
    "reply-to",
    "received",
    "authentication-results",
    "return-path",
    "delivered-to",
    "list-unsubscribe",
    "precedence",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
    "content-disposition",
    "message-id",
    "thread-index",
    "thread-topic",
    "x-mailer",
    "user-agent",
];

/// The prefixes of a header name a forwarded message drags in.
///
/// `x-mailer` is listed above with the rest; `x-` keeps the whole extension
/// family, which is where the diagnostics a server adds about itself live.
const FORWARDED_PREFIXES: &[&str] = &["x-", "arc-", "dkim-"];

/// The tags a line ends at: the block elements, and the two void ones that
/// break a line on their own.
///
/// What a browser renders on its own line is cut on its own line too, which
/// is what keeps the signature below it — `-- ` has to begin a line to be
/// read as one — where a body arrives pressed onto a single one.
const BLOCK_TAGS: &[&str] = &[
    "br",
    "hr",
    "p",
    "div",
    "tr",
    "li",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "table",
    "blockquote",
];

/// A body with everything taken off it that is dressed on rather than said.
///
/// `is_html` is the part's own content type, and decides only whether
/// markup is read at all.
///
/// The order is part of the answer. Markup goes before the lines are read,
/// because a tag decides where a line begins; the signature goes before the
/// forwarded headers, because a signature is everything after a message
/// while a forward's headers are inside the body it forwarded.
pub fn strip(body: &str, is_html: bool) -> String {
    let text = if is_html {
        unmark(body)
    } else {
        body.to_string()
    };

    let text = drop_signature(&text);
    let text = drop_header_lines(&text);

    drop_encoded_runs(&text)
}

/// The tokens a body carries, lowercased and deduplicated.
///
/// The body is expected to have been through [`strip`] first: what is cut
/// here is what it *says*.
///
/// A token is a run of letters, digits, `-`, `_` and `.` that begins and
/// ends on a letter or a digit, or a short run of Chinese characters.
/// Everything else separates two tokens, so an address is read as the two
/// halves of itself and a sentence as the words in it. What is dropped is
/// what states nothing a search looks for: a bare number, and a character
/// too short to distinguish one word from another.
pub fn tokens(body: &str) -> HashSet<String> {
    let chars: Vec<char> = body.chars().collect();
    let mut tokens = HashSet::new();
    let mut at = 0;

    while at < chars.len() {
        if is_chinese(chars[at]) {
            let start = at;
            while at < chars.len() && is_chinese(chars[at]) {
                at += 1;
            }
            // NOTE: a run past a word is a sentence. Cutting one into
            // four-character pieces would fill the index with fragments
            // nobody ever searches for, so it is dropped whole instead —
            // and so is a single character.
            if (MIN_TOKEN_CHARS..=CJK_RUN).contains(&(at - start)) {
                tokens.insert(chars[start..at].iter().collect::<String>());
            }
            continue;
        }

        if is_word_char(chars[at]) {
            let start = at;
            while at < chars.len() && is_word_char(chars[at]) {
                at += 1;
            }
            let run: String = chars[start..at].iter().collect();
            // The separators a run begins or ends on are what separated it
            // from its neighbours, not part of the token.
            let token = run.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            if let Some(token) = keep_token(token) {
                tokens.insert(token);
            }
            continue;
        }

        at += 1;
    }

    tokens
}

/// Whether a token looks like an identifier: letters with something else
/// that marks them as a name rather than a word.
///
/// This is the shape route, and the one `inc885304`, `qad-0710` and
/// `end_date` take. It says nothing about the mailbox — the ceiling a term
/// also has to pass belongs to the account, and is read from the cache.
pub fn is_identifier(token: &str) -> bool {
    let letters = token.chars().any(|c| c.is_ascii_alphabetic());
    let marked = token.chars().any(|c| c.is_ascii_digit())
        || token.chars().any(|c| matches!(c, '-' | '_' | '.'));

    letters && marked && !looks_like_date(token)
}

/// Whether a whole token is a date, and so a filter rather than a name.
///
/// Three shapes are read: a year first — `2026-03-11`, and the
/// `2026-06-09T12` a timestamp opens with — a day first, `11/03/2026`, and
/// either spelling with `.` as the separator. A year followed by a serial
/// number, `2026-000000601`, is not one: its second field is too long to be
/// a month.
pub fn looks_like_date(token: &str) -> bool {
    let bytes = token.as_bytes();

    year_first(bytes) || day_first(bytes)
}

/// A body with its markup taken off, ending with the entities it carries
/// resolved.
fn unmark(html: &str) -> String {
    let text = drop_comments(html);
    let text = drop_conditional_comments(&text);
    let text = drop_script_and_style(&text);
    let text = drop_tags(&text);

    decode_entities(&text)
}

/// Drops the comment blocks, `<!-- … -->`, a body carries without saying
/// anything with them.
fn drop_comments(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;

    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);

        match rest[start..].find("-->") {
            Some(end) => rest = &rest[start + end + 3..],
            // An unclosed comment swallows what is left of the body, which
            // is what a browser does with it too.
            None => return out,
        }
    }

    out.push_str(rest);
    out
}

/// Drops a conditional comment whole, `<![if …]> … <![endif]>`, content and
/// all: what it wraps is markup for one mail client, not what the body says.
///
/// The downlevel-hidden spelling of these, `<!--[if …]> … <![endif]-->`, is
/// already gone by the time this runs — it is a comment.
fn drop_conditional_comments(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;

    loop {
        let Some(start) = find_ignore_case(rest, "<![if") else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..start]);

        let Some(open) = rest[start..].find('>') else {
            return out;
        };
        let body = start + open + 1;

        let Some(endif) = find_ignore_case(&rest[body..], "<![endif]") else {
            return out;
        };
        let close = body + endif;

        match rest[close..].find('>') {
            Some(end) => rest = &rest[close + end + 1..],
            None => return out,
        }
    }
}

/// Drops `<script>` and `<style>` bodies, tags and all.
///
/// A body that turns into an HTML one partway through a thread carries the
/// rule that dressed it and never the tag that closed it, so an unclosed
/// one is read too: what it holds runs to the next tag or the end.
fn drop_script_and_style(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;

    loop {
        let opening = ["<script", "<style"]
            .into_iter()
            .filter_map(|tag| find_ignore_case(rest, tag).map(|at| (at, tag)))
            .min_by_key(|(at, _)| *at);

        let Some((start, tag)) = opening else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..start]);

        let Some(open) = rest[start..].find('>') else {
            return out;
        };
        let body = start + open + 1;
        let closing = format!("</{}", &tag[1..]);

        match find_ignore_case(&rest[body..], &closing) {
            Some(end) => match rest[body + end..].find('>') {
                Some(close) => rest = &rest[body + end + close + 1..],
                None => return out,
            },
            None => match rest[body..].find('<') {
                Some(tag) => rest = &rest[body + tag..],
                None => return out,
            },
        }
    }
}

/// Drops every remaining tag, `<…>`, leaving the text between them — and
/// one character where each tag stood, so that what it separated is not
/// glued into a word nobody wrote.
///
/// What a tag leaves behind is what a browser shows: a line ends where a
/// block element ends, and a gap where anything else stood. Neither is
/// written where the text already separates the two sides — a tag sits next
/// to its word as often as between two of them, and a space on either side
/// is already the space the tag was going to leave.
fn drop_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;

    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);

        // A lone `<` is a comparison somebody typed, not a tag.
        let Some(end) = rest[start..].find('>') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let after = start + end + 1;

        let gap = if is_block_tag(&rest[start..after]) {
            '\n'
        } else {
            ' '
        };
        push_gap(&mut out, rest[after..].chars().next(), gap);

        rest = &rest[after..];
    }

    out.push_str(rest);
    out
}

/// Whether a tag is one a line ends at.
fn is_block_tag(tag: &str) -> bool {
    let name = tag_name(tag);

    BLOCK_TAGS
        .iter()
        .any(|block| name.eq_ignore_ascii_case(block))
}

/// The name a tag carries: its brackets, its closing slash and its
/// attributes left out.
fn tag_name(tag: &str) -> &str {
    let tag = tag.trim_start_matches('<').trim_start_matches('/');
    let end = tag
        .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
        .unwrap_or(tag.len());

    &tag[..end]
}

/// Appends the character a dropped tag leaves behind, unless the text on
/// either side already separates what it stood between.
///
/// A space is not separation enough where the gap has to be a line break: a
/// line ends at a block element whether or not the source put one before
/// it.
fn push_gap(out: &mut String, next: Option<char>, gap: char) {
    let separated = |side: Option<char>| match (gap, side) {
        ('\n', Some(c)) => c == '\n' || c == '\r',
        (_, Some(c)) => c.is_whitespace(),
        (_, None) => true,
    };

    if !separated(out.chars().next_back()) && !separated(next) {
        out.push(gap);
    }
}

/// Resolves the HTML entities a body carries, named and numeric both.
///
/// What cannot be named is left as it was written: this reads mail, and a
/// sender who typed an ampersand meant an ampersand.
fn decode_entities(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;

    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);

        let tail = &rest[start..];
        match entity_at(tail) {
            Some((length, decoded)) => {
                out.push(decoded);
                rest = &tail[length..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }

    out.push_str(rest);
    out
}

/// The entity at the head of `text`: how many bytes it takes, and what it
/// says.
fn entity_at(text: &str) -> Option<(usize, char)> {
    let end = text.find(';')?;
    if end > MAX_ENTITY {
        return None;
    }

    let name = &text[1..end];
    if name.is_empty() || name.contains(|c: char| c.is_whitespace() || c == '&' || c == '<') {
        return None;
    }

    let decoded = match name.strip_prefix('#') {
        Some(number) => {
            let value = match number
                .strip_prefix('x')
                .or_else(|| number.strip_prefix('X'))
            {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse::<u32>().ok()?,
            };
            char::from_u32(value)?
        }
        None => {
            let (_, decoded) = ENTITIES
                .iter()
                .find(|(entity, _)| entity.eq_ignore_ascii_case(name))?;
            *decoded
        }
    };

    Some((end + 1, decoded))
}

/// The first occurrence of `needle` in `haystack`, ascii case insensitively.
fn find_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }

    // NOTE: an ascii needle cannot match on a continuation byte, so the
    // index is always a character boundary.
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Whether `text` begins with `prefix`, ascii case insensitively.
fn has_prefix_ignore_case(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Cuts a body at its signature delimiter, everything below being the
/// author's own boilerplate repeated identically in everything they send.
fn drop_signature(body: &str) -> String {
    match signature_start(body) {
        Some(start) => body[..start].to_string(),
        None => body.to_string(),
    }
}

/// Where a body's signature begins, `None` when it carries none.
///
/// The delimiter is RFC 3676's: `--` and a space at the very start of a
/// line, with nothing but whitespace after it. A line of dashes carrying
/// text is a line of dashes.
fn signature_start(body: &str) -> Option<usize> {
    let mut at = 0;

    for line in body.split_inclusive('\n') {
        let content = line.trim_end_matches('\n').trim_end_matches('\r');

        if content
            .strip_prefix("-- ")
            .is_some_and(|rest| rest.trim().is_empty())
        {
            return Some(at);
        }
        at += line.len();
    }

    None
}

/// Drops the header lines a forwarded message carries into its body, line
/// by line so that what the body says around them survives.
fn drop_header_lines(body: &str) -> String {
    body.split_inclusive('\n')
        .filter(|line| !is_forwarded_header(line))
        .collect()
}

/// Whether a line is one of the headers a forward drags in with it.
fn is_forwarded_header(line: &str) -> bool {
    // A quoted forward marks its lines with `>`, and a wrapped one indents
    // them.
    let line = line.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '>');

    let Some((name, _)) = line.split_once(':') else {
        return false;
    };
    let name = name.trim_end_matches(|c: char| c.is_ascii_whitespace());

    FORWARDED_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
        || FORWARDED_PREFIXES
            .iter()
            .any(|prefix| has_prefix_ignore_case(name, prefix))
}

/// Drops the runs long enough to be encoded data rather than a word.
fn drop_encoded_runs(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut run: Option<usize> = None;

    for (at, c) in body.char_indices() {
        if is_encoded_char(c) {
            if run.is_none() {
                run = Some(at);
            }
            continue;
        }

        if let Some(start) = run.take() {
            push_run(&mut out, &body[start..at]);
        }
        out.push(c);
    }

    if let Some(start) = run {
        push_run(&mut out, &body[start..]);
    }

    out
}

/// Appends a run of encoded characters, a gap when it is one.
fn push_run(out: &mut String, run: &str) {
    if run.len() < ENCODED_RUN {
        out.push_str(run);
    } else {
        // NOTE: the run is replaced rather than cut out, so that what stood
        // on either side of it is not glued into a word nobody wrote.
        out.push(' ');
    }
}

/// Whether a character is one encoded data is spelled in.
///
/// A run is one only when it carries no `-`, `_` or `.`, which is what
/// separates a base64 line from the file name somebody attached.
fn is_encoded_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
}

/// A candidate token, lowercased, or `None` when it is not one.
fn keep_token(token: &str) -> Option<String> {
    if token.is_empty() {
        return None;
    }

    let token = token.to_lowercase();

    // A number is a filter, not a word: a serial number is looked for by
    // substring, which the matcher already does.
    if token.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if token.len() < MIN_TOKEN_CHARS {
        return None;
    }

    Some(token)
}

/// Whether a character belongs to a token at all; everything else cuts one.
fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

/// Whether a character is within the CJK Unified Ideographs block.
fn is_chinese(c: char) -> bool {
    matches!(c, '\u{4e00}'..='\u{9fff}')
}

/// `2026-03-11`, and the `2026-06-09T12` a timestamp opens with.
///
/// The hour is deliberately not anchored to the end of the token, so that a
/// whole timestamp — `2026-06-09T12:30:45`, which is a date through and
/// through — is one too.
fn year_first(bytes: &[u8]) -> bool {
    let Some(at) = year(bytes, 0) else {
        return false;
    };
    let Some(at) = separator(bytes, at) else {
        return false;
    };
    let Some(at) = digits(bytes, at, 1, 2) else {
        return false;
    };
    let Some(at) = separator(bytes, at) else {
        return false;
    };
    let Some(at) = digits(bytes, at, 1, 2) else {
        return false;
    };

    if at == bytes.len() {
        return true;
    }

    let Some(at) = hour(bytes, at) else {
        return false;
    };

    digits(bytes, at, 1, 2).is_some()
}

/// `11/03/2026`, and the `11.03.26` a two-digit year makes.
fn day_first(bytes: &[u8]) -> bool {
    let Some(at) = digits(bytes, 0, 1, 2) else {
        return false;
    };
    let Some(at) = separator(bytes, at) else {
        return false;
    };
    let Some(at) = digits(bytes, at, 1, 2) else {
        return false;
    };
    let Some(at) = separator(bytes, at) else {
        return false;
    };

    // A year is two digits or four, never three.
    matches!(digit_run(bytes, at, 4), Some((end, 2 | 4)) if end == bytes.len())
}

/// A year, `19xx` or `20xx`, at `at`.
fn year(bytes: &[u8], at: usize) -> Option<usize> {
    let (end, count) = digit_run(bytes, at, 4)?;

    (count == 4 && matches!(&bytes[at..at + 2], b"19" | b"20")).then_some(end)
}

/// Between `min` and `max` ascii digits at `at`, and where they end.
fn digits(bytes: &[u8], at: usize, min: usize, max: usize) -> Option<usize> {
    let (end, count) = digit_run(bytes, at, max)?;

    (count >= min).then_some(end)
}

/// The ascii digits at `at`, up to `max` of them, and how many that was.
fn digit_run(bytes: &[u8], at: usize, max: usize) -> Option<(usize, usize)> {
    let mut end = at;

    while end < bytes.len() && bytes[end].is_ascii_digit() && end - at < max {
        end += 1;
    }

    (end > at).then_some((end, end - at))
}

/// The date separator `-`, `/` or `.` at `at`, and where it ends.
fn separator(bytes: &[u8], at: usize) -> Option<usize> {
    matches!(bytes.get(at), Some(b'-' | b'/' | b'.')).then_some(at + 1)
}

/// The `t` or space an hour follows a date after.
///
/// Both spellings of the ISO 8601 marker are read: a body pasted out of a
/// log carries the uppercase one, and one out of a mail client the lower.
fn hour(bytes: &[u8], at: usize) -> Option<usize> {
    matches!(bytes.get(at), Some(b't' | b'T' | b' ')).then_some(at + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_cut_into_lowercased_tokens() {
        let tokens = tokens("The part INC885304 failed on Hwadm, see QAD-0710.");

        assert!(tokens.contains("inc885304"));
        assert!(tokens.contains("hwadm"));
        assert!(tokens.contains("qad-0710"));
        assert!(tokens.contains("the"));
        assert!(!tokens.contains("INC885304"));
        // The separator that ends a sentence is not part of what it holds.
        assert!(!tokens.contains("qad-0710."));
    }

    #[test]
    fn a_bare_number_is_not_a_token() {
        let tokens = tokens("uid 35145265 and id 990099 on a host");

        assert!(!tokens.contains("35145265"));
        assert!(!tokens.contains("990099"));
        // A single character distinguishes no word from another.
        assert!(!tokens.contains("a"));
        assert!(tokens.contains("uid"));
        assert!(tokens.contains("host"));
    }

    #[test]
    fn a_chinese_word_is_a_token_and_a_sentence_is_dropped() {
        let word = tokens("付款记录");

        assert!(word.contains("付款记录"));

        // Eighteen characters in a row are a sentence. Cutting one into
        // four-character pieces would index fragments nobody searches for,
        // so a run past a word is dropped whole.
        let sentence = "这个字段实际在模板中定义了两个相同的";
        let tokens = tokens(sentence);

        assert!(tokens.is_empty(), "{tokens:?}");
        assert!(!tokens.contains(sentence));
    }

    #[test]
    fn a_single_chinese_character_is_not_a_token() {
        // One character distinguishes no word from another, whatever it is
        // spelled in.
        let single = tokens("中");

        assert!(single.is_empty(), "{single:?}");

        // A word still is one.
        assert!(tokens("中文").contains("中文"));
    }

    #[test]
    fn the_signature_below_the_delimiter_is_dropped() {
        let body = strip(
            "The review is attached.\n\n-- \nJean Dupont\nQAD Team\n",
            false,
        );

        assert!(body.contains("The review is attached."), "{body}");
        assert!(!body.contains("Jean Dupont"), "{body}");
        assert!(!body.contains("-- "), "{body}");
    }

    #[test]
    fn a_line_of_dashes_carrying_text_is_not_a_delimiter() {
        let body = strip("a\n-- not a signature\nb", false);

        assert!(body.contains("-- not a signature"), "{body}");
    }

    #[test]
    fn markup_is_dropped_with_the_body_it_wraps() {
        let body = strip(
            "<p>The <b>review</b> is attached.</p><!-- image011.png -->",
            true,
        );

        assert!(body.contains("The review is attached."), "{body}");
        assert!(!body.contains('<'), "{body}");
        assert!(!body.contains("image011.png"), "{body}");
    }

    #[test]
    fn a_tag_leaves_a_gap_behind_it() {
        let paragraphs = tokens(&strip("<p>hello</p><p>world</p>", true));

        // Two paragraphs are two words, not one the message never spelled.
        assert!(paragraphs.contains("hello"), "{paragraphs:?}");
        assert!(paragraphs.contains("world"), "{paragraphs:?}");
        assert!(!paragraphs.contains("helloworld"), "{paragraphs:?}");

        // An inline tag between two words is a gap as well.
        let spans = tokens(&strip("<span>alpha</span><span>beta</span>", true));

        assert!(spans.contains("alpha"), "{spans:?}");
        assert!(spans.contains("beta"), "{spans:?}");
        assert!(!spans.contains("alphabeta"), "{spans:?}");
    }

    #[test]
    fn a_signature_is_read_even_in_a_body_pressed_onto_one_line() {
        let body = strip("<div>body text<br>-- <br>Roy</div>", true);

        // A block tag ends the line, so the delimiter begins one and the
        // signature below it goes.
        assert!(body.contains("body text"), "{body}");
        assert!(!body.contains("-- "), "{body}");
        assert!(!body.contains("Roy"), "{body}");
    }

    #[test]
    fn the_entities_a_body_carries_are_resolved() {
        let body = strip("<p>It&#39;s&nbsp;fine &amp; quiet</p>", true);

        assert!(body.contains("It's fine & quiet"), "{body}");
    }

    #[test]
    fn a_conditional_comment_is_dropped_whole() {
        let body = strip("<![if mso]><style>p{}</style><![endif]><p>Hello</p>", true);

        assert!(body.contains("Hello"), "{body}");
        assert!(!body.contains("p{}"), "{body}");
        assert!(!body.contains("mso"), "{body}");
    }

    #[test]
    fn an_unclosed_style_is_dropped_to_the_next_tag() {
        let body = strip("<style>p{color:red}<p>Hello</p>", true);

        assert!(body.contains("Hello"), "{body}");
        assert!(!body.contains("color:red"), "{body}");
    }

    #[test]
    fn the_headers_a_forward_drags_in_are_dropped() {
        let body = strip(
            "See below.\r\n\
             x-ms-traffictypediagnostic: x\r\n\
             > Received: from mail.example.org\r\n\
             Content-Type: text/plain\r\n\
             The report follows.",
            false,
        );

        assert!(body.contains("See below."), "{body}");
        assert!(body.contains("The report follows."), "{body}");
        assert!(!body.contains("x-ms-traffictypediagnostic"), "{body}");
        assert!(!body.contains("Received"), "{body}");
        assert!(!body.contains("Content-Type"), "{body}");
    }

    #[test]
    fn encoded_data_is_dropped_and_a_file_name_is_not() {
        let body = strip(
            "part 2bicmh4zbknqy6xxeff9clwlgg at 261300057688_220375_MXUSD_071026062323.pdf",
            false,
        );

        assert!(!body.contains("2bicmh4zbknqy6xxeff9clwlgg"), "{body}");
        assert!(
            body.contains("261300057688_220375_MXUSD_071026062323.pdf"),
            "{body}"
        );

        // The bound itself is encoded data, and one character below it is a
        // word.
        let run = "a".repeat(ENCODED_RUN);
        assert!(!strip(&format!("code {run} end"), false).contains(&run));

        let word = "a".repeat(ENCODED_RUN - 1);
        assert!(strip(&format!("code {word} end"), false).contains(&word));
    }

    #[test]
    fn an_encoded_run_leaves_a_gap_behind_it() {
        let body = strip("id-2bicmh4zbknqy6xxeff9clwlgg-name", false);
        let tokens = tokens(&body);

        assert!(!body.contains("2bicmh4zbknqy6xxeff9clwlgg"), "{body}");
        // The run is replaced rather than cut out, so what stood on either
        // side of it is not glued into a word nobody wrote.
        assert!(tokens.contains("id"), "{tokens:?}");
        assert!(tokens.contains("name"), "{tokens:?}");
        assert!(!tokens.contains("id--name"), "{tokens:?}");
    }

    #[test]
    fn an_identifier_carries_a_letter_and_something_else() {
        assert!(is_identifier("inc885304"));
        assert!(is_identifier("qad-0710"));
        assert!(is_identifier("end_date"));
        assert!(is_identifier("260806083925_shmdpckd_00012.lbl"));

        // Letters alone are a word, however rare; and a date is a filter.
        assert!(!is_identifier("hwadm"));
        assert!(!is_identifier("invoice"));
        assert!(!is_identifier("2026-03-11"));
    }

    #[test]
    fn a_forwarded_body_is_read_for_the_names_it_carries() {
        let body = strip(
            "Please check the attached file about REQ1258982.\r\n\
             \r\n\
             Content-Type: application/pdf\r\n\
             Return-Path: <robot@example.org>\r\n\
             \r\n\
             -- \r\n\
             Jean Dupont, QAD Support\r\n",
            false,
        );
        let tokens = tokens(&body);

        assert!(tokens.contains("attached"), "{tokens:?}");
        assert!(tokens.contains("req1258982"), "{tokens:?}");
        assert!(is_identifier("req1258982"));

        // Neither the block the forward dragged in nor the signature below
        // the delimiter is a word this message says.
        assert!(!tokens.contains("return-path"), "{tokens:?}");
        assert!(!tokens.contains("dupont"), "{tokens:?}");
    }

    #[test]
    fn a_date_shape_is_recognised_and_a_year_prefixed_run_is_not() {
        assert!(looks_like_date("2026-03-11"));
        assert!(looks_like_date("11/03/2026"));
        assert!(looks_like_date("2026-06-09t12"));
        assert!(looks_like_date("2026.3.1"));
        assert!(looks_like_date("1.1.26"));
        // The whole timestamp, not only what it opens with.
        assert!(looks_like_date("2026-06-09T12:30:45"));

        // A year and a serial number is not a date.
        assert!(!looks_like_date("2026-000000601"));
        assert!(!looks_like_date("hwadm"));
        assert!(!looks_like_date(""));
    }
}
