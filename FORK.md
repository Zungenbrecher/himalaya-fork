# This fork

A working fork of [pimalaya/himalaya](https://github.com/pimalaya/himalaya),
based on **v2.2.1**, carrying the changes below. The upstream version number is
kept: this is a branch of that tree, not a competing release.

Everything here is recorded in `cairn/` under the repo's own convention
(`cairn/changes/` for proposals, `cairn/log/` for what landed, `cairn/spec/` for
current truth). This file is the human summary.

## Sending: one flow, two steps

The composers prepare a message; `send` delivers it. They are chained, not
duplicated.

```
compose --to a@b.c -s "..." --body-file body.txt | send
reply <ID> --body-file body.txt | send
forward <ID> --to a@b.c --body-file body.txt | send
```

- `compose`, `reply` and `forward` build the message and write it to stdout.
  `compose` builds a fresh one, `reply <ID>` and `forward <ID>` fetch the source
  first. None of them carries a sending flag: no `--send`, no `--save` to a
  mailbox and no `--no-save`.
- `compose --save <ID>` keeps the built message as a local draft, and
  `compose --list` lists the draft ids.
- `send` accepts a raw RFC 5322 message from a path, an inline value or stdin,
  or a local draft under `--draft <ID>`, and forwards it untouched. It is the
  only entry point that delivers a message, and the only one carrying
  `--save` / `--no-save` for the sent copy.
- The account signature is resolved **in code** when the message is built, so a
  composed message carries one without `--signature`.
- `--json` on a composer still prints the decoded template, its body without a
  signature, so an editor can lay the message out and hand it back.

## Composition

| Change | What it does |
|---|---|
| `compose-from-identity` | `From`, `display-name`, `signature` and `signature-delim` come from the account |
| `compose-signature` | `signature` is the text alone; `signature-delim` introduces it (RFC 3676 `-- ` by default) |
| `html-body` | An HTML signature turns the message into `multipart/alternative`; local `file://` images are inlined as `cid:` |
| `image-part-names` | An inlined image part carries its file name in `Content-Type`/`Content-Disposition` |
| `compose-html-body` | `--html-body` / `--html-body-file` writes the caller's HTML as the `text/html` part as it stands, local `file://` images inlined as `cid:`, the signature still composed after it |
| `quote-headline-auto` | A reply or forward derives the `From/Sent/To/Subject` headline from the source |
| `quote-keeps-source-html` | The quote keeps the source's own HTML, and the images its `cid:` names |
| `reply-signature-above-quote` | Every reply reads body → signature → quote; `--posting-style` and its config are removed |

## Search

| Change | What it does |
|---|---|
| `imap-local-index` | A local cache for the IMAP backend |
| `cache-windows` | One cache switch, a hot and a cold window, and an index that answers the filter |
| `cache-context` | What a search may ask of the cache, and what the cache may forget |
| `body-glossary` | The terms a message carries, kept beside the cache |
| `search-surfaces` | Search surfaces, three modes, and an answer that says what it covered |
| `envelope-scan-index` | A metadata search reads the envelopes, and the cache indexes them |
| `last-referenced-prune` | Forgetting a body by the last reference to it |
| `body` search | Answered by the cache's substring matcher |

## Backends

| Change | What it does |
|---|---|
| `feishu` (new module) | Native Feishu mail API adapter, with SMTP fallback when the environment allows it |
| `native-mail-api-adapters` | Native API adapters and operation routing |
| `pimdir-*` | pimdir read model, staged writes, mailbox coverage, paged envelope reads |
| `shared-output-free-of-pimdir` | pimdir details kept out of the shared outputs |

## CLI and diagnostics

| Change | What it does |
|---|---|
| `message-parse` | `message parse`: the read view of a message without an account |
| `message-read-view` | A designed JSON view for `message read`, and a part's bytes on stdout |
| `message-read-invalid-recipients` | The read view lists the address entries it cannot read |
| `read-by-folder-id` | `message read` takes `<FOLDER>/<ID>` pairs, several in one call; a bare id still reads the folder `-f` names, and `-f` is listed by `--help` |
| `account-write` / `account-write-reports` | Account settings written back to the configuration, and reported |
| `debug-mode` | Two channels: what it cost, and what it found |
| `json-error-code` | A JSON error names a stable code when the caller has something to do |
| `plain-output-is-printable` | Control characters kept out of the plain output |
| `config-path-delimiter` / `single-config-path` | `-c` takes paths as repeated flags |
| `imap-default-date-order`, `imap-local-index`, `imap-scan-index` | IMAP listing and cache behaviour |

## Not included

**Embedding is removed.** There is no endpoint, no vector store, no chunking and
no semantic recall. `account embedding` and `imap cache --embed` stay as verbs
and answer that this build carries no embedding. A `body` clause is answered by
the cache's substring matcher.

`[accounts.<name>.imap.cache.embedding]` may still appear in a configuration
file; the table accepts unknown keys, so the block is ignored rather than
rejected.

## Building

```
cargo build --release
```

The repo's `.cargo/config.toml` puts `target-dir` on `D:/cargo-target`, so build
output never lands in the source tree. Change or drop that setting if your
machine has no `D:` drive.
