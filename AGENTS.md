# AGENTS.md

## Cairn

This repository follows **Cairn**, a language- and tool-agnostic convention for keeping a living spec, reviewable change proposals, and an honest history next to the code. The full format and by-hand guide live at <https://github.com/pimalaya/cairn> (`CAIRN.md` and `GUIDE.md`). No tooling is required: you create and check the structure by reading and following the rules.

If you are an agent working in this repository, do the following **by default, without being asked**.

### 1. Locate the Cairn root

The root is this repository (marked by the `cairn/` directory). All Cairn artifacts live under `cairn/`: `spec/` is current truth (one file per capability), `changes/` holds in-flight proposals, `log/` is the dated history.

### 2. Before non-trivial work, propose

For anything beyond a trivial fix, create `cairn/changes/<change-id>/` (kebab-case) with:

- `proposal.md`: *why* and *what* (frontmatter: `cairn: change`, `id`, `status: active`, `created`).
- `tasks.md`: the checklist.
- `delta.md`: what this changes in the spec (`## ADDED Requirements`, `## MODIFIED Requirements`, `## REMOVED Requirements`).

Let the human review intent **before** you write code. Trivial fixes may skip this and go straight to landing.

### 3. After work lands, fold and log (never skip)

- Fold the change's delta into `cairn/spec/<capability>.md` so the spec always reflects current truth (append ADDED, replace MODIFIED, delete REMOVED). A spec file holds current truth only, no history and no rationale.
- Append a dated entry `cairn/log/YYYY-MM-DD-<change-id>.md` describing what landed and which capabilities moved. Log entries are immutable.
- Set the change `status: landed`.

> **The forcing rule:** a change that affects behaviour is not *done* until the spec is updated and the log entry is written.

### 4. Stay conformant

Check the structure yourself against the strict rules (CAIRN.md §8): a discoverable root, `spec/ changes/ log/` present, every Cairn file carrying a valid `cairn:` type, each change having `proposal.md` and `tasks.md`, kebab-case ids, literal delta headings, and a log entry for every landed change. Everything else (prose, naming, ordering, extra files) is free.

## Everything else

For how this binary is built, where changes belong, and the Pimalaya standards it follows, read `CONTRIBUTING.md` and the `src/main.rs` header (the crate's architecture document). Manual provider test reports live under `cairn/spec/testing/`.

## 不要自造概念

数据模型、字段和术语由人类定义。实现者只实现，不发明。

- 不要凭空提出新的字段、表列或术语（例如曾提过的 `windows` 区间列表）。需要新增概念时，先说清「现有结构为什么不够」，等人确认后再动。
- 不要为了「更精确」而扩大数据结构。claim 这类东西本来就是近似边界；精确化通常意味着再存一份数据（如逐封的缺失标记），那不是改进。
- 一个需求落地前，先确认它落在**已经定义**的结构上。落不进去就停，不要顺手补一个「差不多」的。

这条优先于「把功能做完」：自行补出来的概念，比缺一个功能更难收拾。

## 新词汇必须解释

引入任何新词汇——名词、动词、字段名、概念——时，当场用一句话说明：它是什么、和已有的哪个东西不同、为什么不能用已有的词。

- 不加解释地使用新词，等于让人猜。同一次对话里，如果对方问「这是什么」，就是这条被违反了。
- 同一个概念只用一个词。不要为同一个东西造两个名字，也不要让一个词指两样东西。
- 新词出现在代码里（字段、类型、命令、表名）时，注释里要写下这条解释，不能只留在对话里。
