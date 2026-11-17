# 这个 fork

基于 [pimalaya/himalaya](https://github.com/pimalaya/himalaya) **v2.2.1** 的分支，
保留上游版本号。下面是与上游的差异摘要；完整记录在 `cairn/` 下
（`cairn/changes/` 是提案，`cairn/log/` 是落地记录，`cairn/spec/` 是当前真相）。

## 发信：一条流程，两步

构造归 `compose`，投递归 `send`，两者用管道串起来，不重复。

```
message compose --to a@b.c -s "..." --body-file body.txt | message send
message compose --to a@b.c -s "..." --body-file body.txt | message add --mailbox Drafts
```

- `message compose` 只构造消息并写到 stdout。没有 `--send`、`--save`、
  `--no-save`——除了 stdout 它不碰任何东西。
- `message send` 接收一封完整的 RFC 5322 消息（文件路径 / 内联值 / stdin），
  原样投递，不改一个字节。它是唯一的投递入口。
- 账号签名在**构造时由代码解析并写入**，不需要调用者传 `--signature`。
- `compose --json` 仍输出解码后的模板字段，正文不含签名，供编辑器往返使用。

## 消息构造

| Change | 作用 |
|---|---|
| `compose-from-identity` | `From`、`display-name`、`signature`、`signature-delim` 取自账号 |
| `compose-signature` | `signature` 只存文本，`signature-delim` 负责分隔符（默认 RFC 3676 的 `-- `） |
| `html-body` | 配了 HTML 签名时消息变 `multipart/alternative`；本地 `file://` 图片内嵌为 `cid:` |
| `image-part-names` | 内嵌图片在 `Content-Type`/`Content-Disposition` 里带上文件名 |
| `compose-html-body` | `--html-body` / `--html-body-file` 直接写入调用方的 HTML 作为 `text/html` part，本地 `file://` 图片内嵌为 `cid:`，签名仍由 compose 拼在后面 |
| `quote-headline-auto` | 回复/转发自动生成 `From/Sent/To/Subject` 引用头 |
| `quote-keeps-source-html` | 引用保留原邮件的 HTML，以及它 `cid:` 引用的图片 |
| `reply-signature-above-quote` | 回复固定为「正文 → 签名 → 引用」；`--posting-style` 及其配置被移除 |

## 搜索

| Change | 作用 |
|---|---|
| `imap-local-index` | IMAP 后端的本地缓存 |
| `cache-windows` | 一个缓存开关、热/冷两个窗口、能回答过滤条件的索引 |
| `cache-context` | 搜索能向缓存要什么、缓存能忘什么 |
| `body-glossary` | 消息携带的词项，存在缓存旁边 |
| `search-surfaces` | 搜索面、三种模式，以及说明覆盖范围的回答 |
| `envelope-scan-index` | 元数据搜索直接读信封，缓存为它建索引 |
| `last-referenced-prune` | 按最后一次引用清理正文 |
| `body` 查询 | 由缓存的子串匹配器回答 |

## 后端

| Change | 作用 |
|---|---|
| `feishu`（新模块） | 飞书原生邮件 API 适配器，环境允许时回落 SMTP |
| `native-mail-api-adapters` | 原生 API 适配器与操作路由 |
| `pimdir-*` | pimdir 读模型、暂存写、邮箱覆盖、分页读信封 |
| `shared-output-free-of-pimdir` | 共享输出里不泄漏 pimdir 细节 |

## CLI 与诊断

| Change | 作用 |
|---|---|
| `message-parse` | `message parse`：不需要账号也能得到消息的读视图 |
| `message-read-view` | `message read` 的结构化 JSON 视图，以及单个 part 的字节输出 |
| `message-read-invalid-recipients` | 读视图列出无法解析的地址条目 |
| `read-by-folder-id` | `message read` 接受 `<箱>/<ID>` 对，一次可读多封；裸 id 仍读 `-f` 指的箱，且 `-f` 现在出现在 `--help` 里 |
| `account-write` / `account-write-reports` | 把账号设置写回配置文件，并报告写入了什么 |
| `debug-mode` | 两条诊断通道：花了多少、找到了什么 |
| `json-error-code` | JSON 错误带上稳定错误码 |
| `plain-output-is-printable` | 纯文本输出里过滤控制字符 |
| `config-path-delimiter` / `single-config-path` | `-c` 支持重复传多个路径 |
| `imap-default-date-order`、`imap-local-index`、`imap-scan-index` | IMAP 列表与缓存行为 |

## 不包含

**Embedding 已删除。** 没有 endpoint、没有向量库、没有分块、没有语义检索。
`account embedding` 和 `imap cache --embed` 仍保留为命令，但会明确回答
“本构建不包含 embedding”。`body` 子句由缓存的子串匹配器回答。

配置文件里仍可能出现 `[accounts.<name>.imap.cache.embedding]`：配置表接受未知键，
该块被忽略而不是报错。

## 构建

```
cargo build --release
```

仓库的 `.cargo/config.toml` 把 `target-dir` 指到 `D:/cargo-target`，编译产物不会落进
源码树。没有 D 盘的机器请自行修改或删除该设置。
