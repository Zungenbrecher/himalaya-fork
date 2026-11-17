//! # Thread
//!
//! The conversation forest of a set of messages: which message answers
//! which, and what conversation each of them belongs to.
//!
//! A node is a message, keyed by its normalised `Message-ID`, or, where it
//! carries none, by the fingerprint the cache keeps of it — bulk mail
//! routinely has no `Message-ID`, and RFC 5322 does not require one. An
//! edge is an entry of its `References:` chain, then an entry of its
//! `In-Reply-To:`, the nearest ancestor present being the parent: a chain
//! is drawn from a message towards its oldest ancestor, and an ancestor no
//! message here carries is not a node, so such a child hangs from the
//! closest ancestor it does have rather than from none.
//!
//! Nothing here reads a mailbox, a server or a cache: the forest is a
//! function of the messages it is handed, which is what makes it testable
//! without one.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, FixedOffset};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One message, as a forest is drawn from it.
#[derive(Clone, Debug)]
pub struct Message {
    /// The node the message is: its normalised `Message-ID`, or, where it
    /// carries none, the fingerprint the cache keeps of it.
    pub id: String,
    /// The `References:` chain, in the order the header lists it, oldest
    /// ancestor first, its ids normalised.
    pub references: Vec<String>,
    /// Its `In-Reply-To:` entries, their ids normalised.
    pub in_reply_to: Vec<String>,
    /// Its `Subject:` header.
    pub subject: String,
    /// Its `Date:` header, the sent-at.
    pub date: Option<DateTime<FixedOffset>>,
}

/// Where one message sits in the forest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub struct Thread {
    /// The conversation it belongs to, named after the message that started
    /// it.
    pub id: String,
    /// The message it answers, `None` when it answers to none of the
    /// messages the forest was drawn from.
    pub parent: Option<String>,
    /// How many answers stand between it and the message that started the
    /// conversation, 0 for a message answering to none.
    pub depth: u32,
}

/// Draws the forest of `messages`, giving each of them its place, keyed by
/// the node it is.
///
/// A message answering to none of the messages here — neither the ancestor
/// its chain names nor the ones it replies to being anywhere — joins the
/// conversation of its subject, so that a reply whose parents are all
/// absent is still drawn beside the message it answers rather than looking
/// like a conversation of its own. A subject saying nothing groups nothing:
/// an empty one is a conversation of its own, mail carrying no subject
/// being bulk that has nothing to do with itself.
///
/// A message whose answers lead in a loop — mail answering itself, through
/// however many others — is a conversation of its own: the loop is cut
/// where the walk closes on itself.
pub fn forest(messages: &[Message]) -> HashMap<String, Thread> {
    // NOTE: one node per key, the first message carrying it kept: a message
    // filed in two mailboxes is one message, and its second copy says
    // nothing new about it.
    let mut nodes: BTreeMap<&str, &Message> = BTreeMap::new();
    for message in messages {
        nodes.entry(message.id.as_str()).or_insert(message);
    }

    // What each node answers, where a message here carries the answer.
    let mut parents: HashMap<&str, &str> = HashMap::new();
    for (id, message) in &nodes {
        if let Some(parent) = nearest_held(message, &nodes) {
            parents.insert(id, parent);
        }
    }

    // The conversation each subject's messages answering to nobody form,
    // named after the earliest of them.
    let mut groups: BTreeMap<String, Vec<&Message>> = BTreeMap::new();
    for (id, message) in &nodes {
        if parents.contains_key(id) {
            continue;
        }

        let key = subject_key(&message.subject);
        let key = if key.is_empty() {
            (*id).to_string()
        } else {
            key
        };

        groups.entry(key).or_default().push(message);
    }

    let mut heads: HashMap<&str, &str> = HashMap::new();
    for roots in groups.values() {
        let Some(head) = roots
            .iter()
            .min_by(|left, right| (left.date, &left.id).cmp(&(right.date, &right.id)))
        else {
            continue;
        };

        for root in roots {
            heads.insert(root.id.as_str(), head.id.as_str());
        }
    }

    let mut placed: HashMap<String, Thread> = HashMap::new();
    for (id, message) in &nodes {
        // Up the answers to the message that answers to nobody, a loop of
        // them stopping at the node the walk returned on.
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut node = *message;
        let mut depth = 0;

        loop {
            if !seen.insert(node.id.as_str()) {
                break;
            }
            let Some(parent) = parents.get(node.id.as_str()).copied() else {
                break;
            };

            node = nodes[parent];
            depth += 1;
        }

        let head = heads
            .get(node.id.as_str())
            .copied()
            .unwrap_or(node.id.as_str());

        placed.insert(
            (*id).to_string(),
            Thread {
                id: head.to_string(),
                parent: parents.get(id).map(|parent| (*parent).to_string()),
                depth,
            },
        );
    }

    placed
}

/// The nearest ancestor a message here carries: the last of its
/// `References:` chain that is one, or, where none of them is, the first
/// message it names by `In-Reply-To:`.
///
/// The nearest, because the chain runs from the message towards its oldest
/// ancestor: a parent nobody holds leaves the child to the closest
/// grandparent that is held rather than to nothing.
fn nearest_held<'a>(message: &'a Message, nodes: &BTreeMap<&str, &'a Message>) -> Option<&'a str> {
    message
        .references
        .iter()
        .rev()
        .chain(message.in_reply_to.iter())
        .map(String::as_str)
        .find(|id| nodes.contains_key(id))
}

/// The key a subject groups by: the reply and forward prefixes removed and
/// the case and the whitespace levelled, so that a reply and the message it
/// answers say the same thing.
///
/// A message carrying no subject groups nothing, its key being empty: RFC
/// 5322 requires no `Subject:` either, and the mail lacking one is usually
/// the one templated mail of no one conversation.
pub fn subject_key(subject: &str) -> String {
    let mut rest = subject.trim();
    while let Some(stripped) = strip_reply_prefix(rest) {
        rest = stripped.trim();
    }

    let mut key = String::with_capacity(rest.len());
    for word in rest.split_whitespace() {
        if !key.is_empty() {
            key.push(' ');
        }
        key.push_str(&word.to_lowercase());
    }

    key
}

/// Strips one reply or forward prefix, `None` when the subject carries
/// none.
///
/// The spellings are the ones mail clients write: the word (`Re`, `Fwd`,
/// `Aw` and their kin), an optional count (`[2]`, `(2)` or bare), then the
/// colon.
fn strip_reply_prefix(subject: &str) -> Option<&str> {
    let trimmed = subject.trim_start();
    let rest = &trimmed[subject.len() - trimmed.len()..];

    let word = rest
        .char_indices()
        .find(|(_, c)| !c.is_alphabetic())
        .map(|(at, _)| &rest[..at])
        .unwrap_or(rest);
    if !REPLY_PREFIXES
        .iter()
        .any(|prefix| word.eq_ignore_ascii_case(prefix))
    {
        return None;
    }

    let mut rest = rest[word.len()..].trim_start();

    if let Some((count, after)) = bracket(rest, '[', ']') {
        if count.chars().all(|c| c.is_ascii_digit()) {
            rest = after.trim_start();
        }
    } else if let Some((count, after)) = bracket(rest, '(', ')') {
        if count.chars().all(|c| c.is_ascii_digit()) {
            rest = after.trim_start();
        }
    } else {
        rest = rest
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .trim_start();
    }

    rest.strip_prefix(':')
}

/// The content of a bracketed run and what follows it.
fn bracket(rest: &str, open: char, close: char) -> Option<(&str, &str)> {
    let inner = rest.strip_prefix(open)?;
    let (inner, after) = inner.split_once(close)?;

    Some((inner, after))
}

/// The words a reply or a forward is spelled with, one of which precedes
/// the subject the conversation is actually about.
const REPLY_PREFIXES: [&str; 12] = [
    "re", "res", "r", "fwd", "fw", "tr", "aw", "antw", "antwort", "sv", "vs", "odp",
];

#[cfg(test)]
mod tests {
    use chrono::DateTime;

    use super::*;

    fn message(id: &str, subject: &str, day: u32) -> Message {
        Message {
            id: id.into(),
            references: Vec::new(),
            in_reply_to: Vec::new(),
            subject: subject.into(),
            date: DateTime::parse_from_rfc3339(&format!("2026-03-{day:02}T10:00:00+00:00")).ok(),
        }
    }

    fn forest_of(messages: &[Message]) -> HashMap<String, Thread> {
        forest(messages)
    }

    fn place<'a>(placed: &'a HashMap<String, Thread>, id: &str) -> &'a Thread {
        placed.get(id).unwrap_or_else(|| panic!("{id} was placed"))
    }

    #[test]
    fn a_reply_sits_under_the_parent_it_names() {
        let mut answer = message("b@x", "Re: the invoice", 2);
        answer.references = vec!["a@x".into()];
        answer.in_reply_to = vec!["a@x".into()];

        let placed = forest_of(&[message("a@x", "the invoice", 1), answer]);

        assert_eq!(
            place(&placed, "a@x"),
            &Thread {
                id: "a@x".into(),
                parent: None,
                depth: 0,
            },
        );
        assert_eq!(
            place(&placed, "b@x"),
            &Thread {
                id: "a@x".into(),
                parent: Some("a@x".into()),
                depth: 1,
            },
        );
    }

    #[test]
    fn a_chain_hangs_from_the_nearest_ancestor_that_is_held() {
        // `c@x` answers `b@x`, which answers `a@x`: the walk is drawn from
        // the message towards its oldest ancestor, so the last reference
        // held is the parent.
        let mut child = message("b@x", "Re: the invoice", 2);
        child.references = vec!["a@x".into()];

        // `d@x` answers a message nobody holds: it hangs from the closest
        // ancestor that is held, not from the absent one.
        let mut grand_child = message("c@x", "Re: the invoice", 3);
        grand_child.references = vec!["a@x".into(), "b@x".into()];

        let mut orphan = message("d@x", "Re: Re: the invoice", 4);
        orphan.references = vec!["a@x".into(), "gone@x".into()];

        let placed = forest_of(&[message("a@x", "the invoice", 1), child, grand_child, orphan]);

        assert_eq!(place(&placed, "c@x").parent, Some("b@x".into()));
        assert_eq!(place(&placed, "c@x").depth, 2);
        assert_eq!(place(&placed, "d@x").parent, Some("a@x".into()));
        assert_eq!(
            place(&placed, "d@x").id,
            "a@x",
            "a reply hangs from the conversation it answers",
        );
    }

    #[test]
    fn a_parent_filed_in_another_mailbox_carries_its_child() {
        // NOTE: nothing here knows of a mailbox: the forest is drawn from
        // every message an account's cache holds, so where a parent sits is
        // not what makes it one.
        let mut answer = message("b@x", "Re: the invoice", 2);
        answer.in_reply_to = vec!["a@x".into()];

        let placed = forest_of(&[message("a@x", "the invoice", 1), answer]);

        assert_eq!(place(&placed, "b@x").parent, Some("a@x".into()));
        assert_eq!(place(&placed, "b@x").id, place(&placed, "a@x").id);
    }

    #[test]
    fn a_message_carrying_no_message_id_is_a_node_of_its_own() {
        // The fingerprint the cache keeps stands where a `Message-ID:`
        // would, which is what makes bulk mail placeable at all.
        let mut answer = message("b@x", "Re: Lock alert", 2);
        answer.references = vec!["gone@x".into()];

        let placed = forest_of(&[message("d0f1e2a3b4c5d6e7", "Lock alert", 1), answer]);

        // The reply names an ancestor nobody holds, and the message it
        // answers carries no id to be named by: the subject is what draws
        // them together, under the earliest of them.
        assert_eq!(
            place(&placed, "d0f1e2a3b4c5d6e7"),
            &Thread {
                id: "d0f1e2a3b4c5d6e7".into(),
                parent: None,
                depth: 0,
            },
        );
        assert_eq!(place(&placed, "b@x").id, "d0f1e2a3b4c5d6e7");
        assert_eq!(place(&placed, "b@x").depth, 0);
    }

    #[test]
    fn a_reply_whose_ancestors_are_all_absent_joins_its_subjects_conversation() {
        let mut answer = message("b@x", "Re: the invoice", 2);
        answer.references = vec!["gone@x".into()];

        let placed = forest_of(&[message("a@x", "the invoice", 1), answer]);

        assert_eq!(
            place(&placed, "b@x").id,
            "a@x",
            "the reply is drawn beside the message it answers",
        );
        assert_eq!(
            place(&placed, "b@x").parent,
            None,
            "nothing held is what it answers",
        );
    }

    #[test]
    fn a_conversation_is_named_after_the_earliest_message_of_its_subject() {
        // Two messages of one subject, neither answering anybody: they are
        // one conversation, named after the earlier of them.
        let placed = forest_of(&[
            message("later@x", "the invoice", 5),
            message("early@x", "the invoice", 1),
        ]);

        assert_eq!(place(&placed, "later@x").id, "early@x");
        assert_eq!(place(&placed, "early@x").id, "early@x");
        assert_eq!(place(&placed, "early@x").depth, 0);
        assert_eq!(place(&placed, "later@x").depth, 0);
    }

    #[test]
    fn a_subject_is_read_without_its_reply_and_forward_prefixes() {
        assert_eq!(subject_key("Re: the invoice"), "the invoice");
        assert_eq!(subject_key("RE : the invoice"), "the invoice");
        assert_eq!(subject_key("Re[2]: the invoice"), "the invoice");
        assert_eq!(subject_key("Re (3): the invoice"), "the invoice");
        assert_eq!(subject_key("Re 2: the invoice"), "the invoice");
        assert_eq!(subject_key("Fwd: Re: the invoice"), "the invoice");
        assert_eq!(subject_key("  Aw:  The  Invoice  "), "the invoice");

        // A word that merely starts like a prefix, and a list tag, are what
        // the conversation is about.
        assert_eq!(subject_key("Report: the invoice"), "report: the invoice");
        assert_eq!(subject_key("[lists] the invoice"), "[lists] the invoice");
        assert_eq!(subject_key("Reunion"), "reunion");

        // A subject saying nothing says nothing.
        assert_eq!(subject_key("Re: "), "");
        assert_eq!(subject_key("   "), "");
    }

    #[test]
    fn mail_saying_nothing_of_a_subject_draws_no_conversation_together() {
        // NOTE: an empty subject is no key: the bulk mail carrying none has
        // nothing to do with itself, and one conversation of all of it
        // would be no conversation at all.
        let placed = forest_of(&[
            message("a@x", "Re: ", 1),
            message("b@x", "", 2),
            message("c@x", "   ", 3),
        ]);

        assert_eq!(place(&placed, "a@x").id, "a@x");
        assert_eq!(place(&placed, "b@x").id, "b@x");
        assert_eq!(place(&placed, "c@x").id, "c@x");
    }

    #[test]
    fn a_message_answering_itself_is_a_conversation_of_its_own() {
        // Malformed mail must not draw the walk round forever.
        let mut first = message("a@x", "the invoice", 1);
        first.references = vec!["b@x".into()];
        let mut second = message("b@x", "the invoice", 2);
        second.references = vec!["a@x".into()];

        let placed = forest_of(&[first, second]);

        assert_eq!(placed.len(), 2);
        assert_eq!(place(&placed, "a@x").id, "a@x");
        assert_eq!(place(&placed, "b@x").id, "b@x");
    }

    #[test]
    fn one_message_filed_twice_is_one_node() {
        let mut answer = message("b@x", "Re: the invoice", 2);
        answer.in_reply_to = vec!["a@x".into()];

        // The same message held by two mailboxes, told apart by nothing the
        // forest is handed.
        let placed = forest_of(&[
            message("a@x", "the invoice", 1),
            message("a@x", "the invoice", 1),
            answer,
        ]);

        assert_eq!(placed.len(), 2);
        assert_eq!(place(&placed, "b@x").id, "a@x");
    }
}
