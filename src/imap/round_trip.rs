//! # IMAP round trips
//!
//! Every IMAP command this program issues, forwarded to io-imap and timed
//! into the cost channel.
//!
//! ## Why the wrapper shadows the trait
//!
//! Every IMAP command in the tree is written as `client.<verb>(…)` — or
//! `self.<verb>(…)` inside the adapter — on the [`ImapClient`] wrapper, which
//! is what the dispatch layer hands each subcommand. The io-imap methods are
//! trait defaults reached through the wrapper's `Deref`, so an inherent method
//! of the same name takes precedence: the wrapper can therefore forward *every*
//! command through one place, and a new call site elsewhere in the tree is
//! covered without its author knowing anything about it.
//!
//! A forward keeps the signature and the error type of the call it forwards,
//! so nothing downstream can tell the difference beyond the line on stderr.
//!
//! ## What a line carries
//!
//! One line per command: `op`, the mailbox it ran against, when it started,
//! how long it took, and how many rows and bytes came back. The mailbox is the
//! one the last `SELECT` or `EXAMINE` left open, which is the mailbox the
//! command really ran against — a server speaks every other command inside a
//! selected mailbox. `bytes` counts the octets the answer carried in literals,
//! which is what the transfer weighed rather than what the messages are worth.
//!
//! A command that fails is still a command that cost: the line is written
//! whichever way the call went, and the failure is the caller's to report.

use std::{borrow::Cow, collections::BTreeMap, num::NonZeroU32};

use io_imap::{
    client::{ImapClient as ImapClientTrait, ImapClientError, ImapClientStd as Inner},
    rfc2971::id::ImapServerIdOptions,
    rfc3501::{
        append::{ImapMessageAppendOptions, ImapMessageAppendOutput},
        copy::{ImapCopyUid, ImapMessageCopyOptions},
        fetch::ImapMessageFetchOptions,
        list::ImapMailboxListing,
        search::ImapMessageSearchOptions,
        select::{ImapMailboxSelectData, ImapMailboxSelectOptions},
        store::ImapMessageStoreOptions,
    },
    rfc5256::{sort::ImapMessageSortOptions, thread::ImapMessageThreadOptions},
    rfc6851::r#move::ImapMessageMoveOptions,
    types::{
        core::{IString, NString, Vec1},
        extensions::{
            sort::SortCriterion,
            thread::{Thread, ThreadingAlgorithm},
        },
        fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName},
        flag::{Flag, StoreType},
        mailbox::{ListMailbox, Mailbox as ImapMailbox},
        search::SearchKey,
        sequence::SequenceSet,
        status::{StatusDataItem, StatusDataItemName},
    },
};

use crate::{diag, diag::Spent, imap::client::ImapClient};

/// The name a mailbox is printed under: `INBOX` spelled the server's way, the
/// bytes of the name itself for every other.
fn mailbox_name(mailbox: &ImapMailbox<'_>) -> String {
    match mailbox {
        ImapMailbox::Inbox => "INBOX".to_string(),
        ImapMailbox::Other(other) => String::from_utf8_lossy(other.inner().as_ref()).into_owned(),
    }
}

/// Whether a fetch asked for a body rather than for the summary around it: the
/// whole-message section is what tells the two apart, a fetch of headers asking
/// for a section of the message rather than for all of it.
fn wants_body(items: &MacroOrMessageDataItemNames<'_>) -> bool {
    match items {
        MacroOrMessageDataItemNames::MessageDataItemNames(names) => names
            .iter()
            .any(|name| matches!(name, MessageDataItemName::BodyExt { section: None, .. })),
        MacroOrMessageDataItemNames::Macro(_) => false,
    }
}

/// The octets a fetch answer carried, as far as the response declares them:
/// the literals of its body sections.
fn literal_bytes(data: &BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>) -> usize {
    data.values()
        .flat_map(|items| items.as_ref().iter())
        .map(|item| match item {
            MessageDataItem::BodyExt { data, .. } => data
                .0
                .as_ref()
                .map(|bytes| bytes.as_ref().len())
                .unwrap_or(0),
            _ => 0,
        })
        .sum()
}

/// How many messages a `COPYUID` pair says were copied, `0` when the server
/// reported none.
fn copied(copy_uid: &ImapCopyUid) -> usize {
    match copy_uid {
        Some((_, source_uids, _)) => source_uids.len(),
        None => 0,
    }
}

impl ImapClient {
    /// The mailbox commands run against: the one the last `SELECT` opened, `-`
    /// when nothing has been selected yet.
    pub(crate) fn selected_mailbox(&self) -> &str {
        self.selected.as_deref().unwrap_or("-")
    }

    /// `LIST`; every mailbox matching `reference` and `pattern`.
    pub fn list(
        &mut self,
        reference: ImapMailbox<'static>,
        pattern: ListMailbox<'static>,
    ) -> Result<ImapMailboxListing, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::list(&mut *self, reference, pattern);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=list started={} elapsed_ms={} items={items} bytes=0",
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `LSUB`; every subscribed mailbox matching `reference` and `pattern`.
    pub fn lsub(
        &mut self,
        reference: ImapMailbox<'static>,
        pattern: ListMailbox<'static>,
    ) -> Result<ImapMailboxListing, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::lsub(&mut *self, reference, pattern);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=lsub started={} elapsed_ms={} items={items} bytes=0",
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `STATUS`; the requested status items of `mailbox`.
    pub fn status(
        &mut self,
        mailbox: ImapMailbox<'static>,
        item_names: Cow<'static, [StatusDataItemName]>,
    ) -> Result<Vec<StatusDataItem>, ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::status(&mut *self, mailbox, item_names);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=status mailbox={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(&name),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `SELECT`; opens `mailbox` read-write.
    pub fn select(
        &mut self,
        mailbox: ImapMailbox<'static>,
        opts: ImapMailboxSelectOptions,
    ) -> Result<ImapMailboxSelectData, ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::select(&mut *self, mailbox, opts);
        let items = out.as_ref().ok().and_then(|data| data.exists).unwrap_or(0);

        diag::cost!(
            "op=select mailbox={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(&name),
            span.started(),
            span.close(Spent::Network),
        );

        // The mailbox a `SELECT` opened is the one every command after it
        // speaks inside, which is what the forwards below report against.
        if out.is_ok() {
            self.selected = Some(name);
        }

        out
    }

    /// `SEARCH`; the ids matching `criteria`.
    pub fn search(
        &mut self,
        criteria: Vec1<SearchKey<'static>>,
        opts: ImapMessageSearchOptions,
    ) -> Result<Vec<NonZeroU32>, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::search(&mut *self, criteria, opts);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=search mailbox={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `SORT`; the ids matching `search_criteria`, ordered by
    /// `sort_criteria`.
    pub fn sort(
        &mut self,
        sort_criteria: Vec1<SortCriterion>,
        search_criteria: Vec1<SearchKey<'static>>,
        opts: ImapMessageSortOptions,
    ) -> Result<Vec<NonZeroU32>, ImapClientError> {
        let span = diag::Span::new();
        let fallback = opts.fallback;
        let out =
            <Inner as ImapClientTrait>::sort(&mut *self, sort_criteria, search_criteria, opts);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=sort mailbox={} fallback={fallback} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `FETCH`; the requested items of `sequence_set`.
    pub fn fetch(
        &mut self,
        sequence_set: SequenceSet,
        items: MacroOrMessageDataItemNames<'static>,
        opts: ImapMessageFetchOptions,
    ) -> Result<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>, ImapClientError> {
        let span = diag::Span::new();
        let bodies = wants_body(&items);
        let out = <Inner as ImapClientTrait>::fetch(&mut *self, sequence_set, items, opts);
        let items = out.as_ref().map(|data| data.len()).unwrap_or(0);
        let bytes = out.as_ref().ok().map(literal_bytes).unwrap_or(0);
        let op = if bodies {
            "fetch-bodies"
        } else {
            "fetch-headers"
        };

        diag::cost!(
            "op={op} mailbox={} started={} elapsed_ms={} items={items} bytes={bytes}",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `STORE`; adds, sets or removes flags on a UID set.
    pub fn store(
        &mut self,
        sequence_set: SequenceSet,
        kind: StoreType,
        flags: Vec<Flag<'static>>,
        opts: ImapMessageStoreOptions,
    ) -> Result<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::store(&mut *self, sequence_set, kind, flags, opts);
        let items = out.as_ref().map(|data| data.len()).unwrap_or(0);

        diag::cost!(
            "op=store mailbox={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `APPEND`; appends `message` to `mailbox`.
    pub fn append(
        &mut self,
        mailbox: ImapMailbox<'static>,
        message: &[u8],
        opts: ImapMessageAppendOptions,
    ) -> Result<ImapMessageAppendOutput, ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&mailbox);
        let bytes = message.len();
        let out = <Inner as ImapClientTrait>::append(&mut *self, mailbox, message, opts);

        diag::cost!(
            "op=append mailbox={} started={} elapsed_ms={} items=1 bytes={bytes}",
            diag::quoted(&name),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `COPY`; copies a UID set into another mailbox.
    pub fn copy(
        &mut self,
        sequence_set: SequenceSet,
        mailbox: ImapMailbox<'static>,
        opts: ImapMessageCopyOptions,
    ) -> Result<ImapCopyUid, ImapClientError> {
        let span = diag::Span::new();
        let target = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::copy(&mut *self, sequence_set, mailbox, opts);
        let items = out.as_ref().map(copied).unwrap_or(0);

        diag::cost!(
            "op=copy mailbox={} to={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            diag::quoted(&target),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `MOVE`; moves a UID set into another mailbox.
    pub fn r#move(
        &mut self,
        sequence_set: SequenceSet,
        mailbox: ImapMailbox<'static>,
        opts: ImapMessageMoveOptions,
    ) -> Result<ImapCopyUid, ImapClientError> {
        let span = diag::Span::new();
        let target = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::r#move(&mut *self, sequence_set, mailbox, opts);
        let items = out.as_ref().map(copied).unwrap_or(0);

        diag::cost!(
            "op=move mailbox={} to={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            diag::quoted(&target),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `EXPUNGE`; every `\Deleted` message of the selected mailbox.
    pub fn expunge(&mut self) -> Result<Vec<NonZeroU32>, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::expunge(&mut *self);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=expunge mailbox={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `UID EXPUNGE` (RFC 4315); the `\Deleted` messages of a UID set alone.
    pub fn uid_expunge(
        &mut self,
        sequence_set: SequenceSet,
    ) -> Result<Vec<NonZeroU32>, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::uid_expunge(&mut *self, sequence_set);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=expunge mailbox={} uid=1 started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `CREATE`; creates `mailbox`.
    pub fn create(&mut self, mailbox: ImapMailbox<'static>) -> Result<(), ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::create(&mut *self, mailbox);

        diag::cost!(
            "op=create mailbox={} started={} elapsed_ms={} items=1 bytes=0",
            diag::quoted(&name),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `DELETE`; deletes `mailbox`.
    pub fn delete(&mut self, mailbox: ImapMailbox<'static>) -> Result<(), ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::delete(&mut *self, mailbox);

        diag::cost!(
            "op=delete mailbox={} started={} elapsed_ms={} items=1 bytes=0",
            diag::quoted(&name),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `RENAME`; renames `from` into `to`.
    pub fn rename(
        &mut self,
        from: ImapMailbox<'static>,
        to: ImapMailbox<'static>,
    ) -> Result<(), ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&from);
        let target = mailbox_name(&to);
        let out = <Inner as ImapClientTrait>::rename(&mut *self, from, to);

        diag::cost!(
            "op=rename mailbox={} to={} started={} elapsed_ms={} items=1 bytes=0",
            diag::quoted(&name),
            diag::quoted(&target),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `SUBSCRIBE`; subscribes to `mailbox`.
    pub fn subscribe(&mut self, mailbox: ImapMailbox<'static>) -> Result<(), ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::subscribe(&mut *self, mailbox);

        diag::cost!(
            "op=subscribe mailbox={} started={} elapsed_ms={} items=1 bytes=0",
            diag::quoted(&name),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `UNSUBSCRIBE`; unsubscribes from `mailbox`.
    pub fn unsubscribe(&mut self, mailbox: ImapMailbox<'static>) -> Result<(), ImapClientError> {
        let span = diag::Span::new();
        let name = mailbox_name(&mailbox);
        let out = <Inner as ImapClientTrait>::unsubscribe(&mut *self, mailbox);

        diag::cost!(
            "op=unsubscribe mailbox={} started={} elapsed_ms={} items=1 bytes=0",
            diag::quoted(&name),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `CLOSE`; expunges the `\Deleted` messages and unselects the mailbox.
    pub fn close(&mut self) -> Result<(), ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::close(&mut *self);

        diag::cost!(
            "op=close mailbox={} started={} elapsed_ms={} items=1 bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `UNSELECT` (RFC 3691); unselects the mailbox without expunging.
    pub fn unselect(&mut self) -> Result<(), ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::unselect(&mut *self);

        diag::cost!(
            "op=unselect mailbox={} started={} elapsed_ms={} items=1 bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `THREAD`; the conversations matching `search_criteria`.
    pub fn thread(
        &mut self,
        algorithm: ThreadingAlgorithm<'static>,
        search_criteria: Vec1<SearchKey<'static>>,
        opts: ImapMessageThreadOptions,
    ) -> Result<Vec<Thread>, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::thread(&mut *self, algorithm, search_criteria, opts);
        let items = out.as_ref().map(Vec::len).unwrap_or(0);

        diag::cost!(
            "op=thread mailbox={} started={} elapsed_ms={} items={items} bytes=0",
            diag::quoted(self.selected_mailbox()),
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `ID` (RFC 2971); the server's own identification.
    pub fn id(
        &mut self,
        opts: ImapServerIdOptions,
    ) -> Result<Option<Vec<(IString<'static>, NString<'static>)>>, ImapClientError> {
        let span = diag::Span::new();
        let out = <Inner as ImapClientTrait>::id(&mut *self, opts);
        let items = out.as_ref().map(|data| data.iter().count()).unwrap_or(0);

        diag::cost!(
            "op=id started={} elapsed_ms={} items={items} bytes=0",
            span.started(),
            span.close(Spent::Network),
        );

        out
    }

    /// `RAW`; the caller-tagged commands sent byte for byte, and the verbatim
    /// answer.
    ///
    /// `bytes` is what the exchange weighed both ways: what was sent plus what
    /// came back, the one line of this channel whose payload is not a literal.
    pub fn raw(&mut self, command: &[u8]) -> Result<String, ImapClientError> {
        let span = diag::Span::new();
        let sent = command.len();
        let out = <Inner as ImapClientTrait>::raw(&mut *self, command);
        let answered = out.as_ref().map(String::len).unwrap_or(0);

        diag::cost!(
            "op=raw started={} elapsed_ms={} items=1 bytes={}",
            span.started(),
            span.close(Spent::Network),
            sent + answered,
        );

        out
    }
}
