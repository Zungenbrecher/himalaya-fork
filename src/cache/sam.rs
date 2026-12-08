//! # Suffix automaton blocks
//!
//! A suffix automaton over the plain-text bodies of the newest mail, kept in a
//! fixed budget rather than per folder: five blocks of sixty megabytes each,
//! one held in memory and four on disk, and the oldest dropped when a sixth
//! would be needed.
//!
//! The automaton answers one question exactly — *does this text contain that
//! string* — in time proportional to the pattern rather than to the text, and
//! it answers it for every substring, not only for words. That is what a
//! `body` clause wants and what the trigram index cannot give below three
//! characters.
//!
//! What it does not give is every position: an automaton state knows that a
//! pattern was seen, not where. Locating the matches is a scan of the block's
//! text, which is a couple of megabytes and costs milliseconds — paid only by
//! the blocks the automaton already said contain the pattern.
//!
//! A block holds the plain text of its messages and each subject, with the
//! signature stripped: what someone signs every message with is not what the
//! messages say, and it would otherwise sit in every block for ever.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use pinyin::ToPinyin;

/// The default one block may take, and how many are kept.
const DEFAULT_BLOCK_BYTES: u64 = 60 * 1024 * 1024;
const DEFAULT_BLOCKS: usize = 5;

/// The most a block may take and the most blocks may be kept, whatever the
/// configuration asks for.
///
/// A ceiling rather than a suggestion: the automaton is a fixed budget by
/// design, and one that a typo could turn into a gigabyte would stop being one.
/// A request past either is held at the ceiling and said so.
const MAX_BLOCK_BYTES: u64 = 160 * 1024 * 1024;
const MAX_BLOCKS: usize = 5;

/// What a block file starts with.
///
/// `SAM3` is the appending layout: a header, one record per message as it
/// arrives, and — once the block is sealed — its automaton. `SAM2` files held
/// the whole block in one pass, and are not read by this build.
const MAGIC: &[u8; 4] = b"SAM3";

/// The marker a message record carries.
const RECORD: u8 = 1;

/// The marker the seal section carries.
const SEAL: u8 = 2;

/// How the blocks are sized, as the account declares it.
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct SamConfig {
    /// The most one block may take, `60MB` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_bytes: Option<String>,
    /// The most blocks kept, `5` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks: Option<usize>,
}

impl SamConfig {
    /// The block size this configuration asks for, held at the ceiling.
    pub fn block_bytes(&self) -> u64 {
        let asked = self
            .block_bytes
            .as_deref()
            .and_then(parse_bytes)
            .unwrap_or(DEFAULT_BLOCK_BYTES);

        if asked > MAX_BLOCK_BYTES {
            log::warn!(
                "sam block-bytes {asked} exceeds the {MAX_BLOCK_BYTES} ceiling; using the ceiling"
            );
            return MAX_BLOCK_BYTES;
        }

        asked
    }

    /// How many blocks this configuration keeps, held at the ceiling.
    ///
    /// Zero is how the automaton is turned off: no blocks kept means none
    /// written, and the trigram index answers the searches it would have.
    pub fn blocks(&self) -> usize {
        let asked = self.blocks.unwrap_or(DEFAULT_BLOCKS);

        if asked > MAX_BLOCKS {
            log::warn!("sam blocks {asked} exceeds the {MAX_BLOCKS} ceiling; using the ceiling");
            return MAX_BLOCKS;
        }

        asked
    }

    /// Whether the automaton takes part at all.
    pub fn enabled(&self) -> bool {
        self.blocks() > 0
    }
}

/// Parses `60MB`, `512KB` or a plain byte count.
fn parse_bytes(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
    let value: u64 = digits.parse().ok()?;

    let unit = text[digits.len()..].trim().to_ascii_lowercase();
    match unit.as_str() {
        "" | "b" => Some(value),
        "k" | "kb" => Some(value * 1024),
        "m" | "mb" => Some(value * 1024 * 1024),
        "g" | "gb" => Some(value * 1024 * 1024 * 1024),
        _ => None,
    }
}

/// One message's place in a block.
///
/// The folder travels with the UID because the two are what names a message:
/// a UID is unique inside one folder and nowhere else, and a block holds mail
/// from every folder in the order it arrived.
#[derive(Clone, Debug)]
pub struct SamDoc {
    pub uid: u32,
    pub folder: String,
    /// Where its text starts in the block, and how long it is.
    pub start: u32,
    pub len: u32,
}

/// The text a block stores: every Han character spelled in pinyin.
///
/// One byte per letter against three per character, and it is what lets a query
/// typed in pinyin find the message its Han spelling would have. The cost is
/// that the Han text is not kept — a block cannot answer a question about the
/// characters themselves, only about how they sound. That is the trade the
/// budget buys: a same-size block covers three times the mail.
fn spelled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());

    for character in text.chars() {
        if character.is_ascii() {
            // NOTE: 折成小写。自动机是字节精确匹配，留着原来的大小写就等于
            // 让 `YFAI` 和 `yfai` 互相搜不到 —— 而发件方怎么写没人管得住。
            out.push(character.to_ascii_lowercase());
            continue;
        }

        match character.to_pinyin() {
            Some(pinyin) => {
                out.push_str(pinyin.plain());
                out.push(' ');
            }
            // NOTE: what has no reading — punctuation, symbols, another script —
            // is kept as it is, so a message is not made unsearchable by the
            // one character that has no pinyin.
            None => out.push(character),
        }
    }

    out
}

/// One block: the text of a span of messages, and the automaton over it.
#[derive(Clone, Debug, Default)]
pub struct SamBlock {
    /// The earliest and latest `Date:` the block holds.
    ///
    /// Time rather than UID, because a block spans folders and a UID is unique
    /// inside one folder and nowhere else: two messages from different folders
    /// can carry the same number without being related.
    pub from_date: String,
    pub to_date: String,

    /// The messages, in the order their text was appended.
    pub docs: Vec<SamDoc>,

    /// The text itself: every document's body followed by its subject.
    pub text: Vec<u8>,

    /// The automaton, grown one byte at a time as text arrives.
    ///
    /// `None` on a block read back from disk: that one keeps the packed arrays
    /// below until something appends to it, at which point they are rebuilt into
    /// a builder once and the block goes on growing from there.
    automaton: Option<Builder>,

    /// The file this block was written to, once it has been spilled.
    ///
    /// Kept rather than recomputed from `from_date`: several blocks can start on
    /// the same day, and a name derived from the day alone makes them overwrite
    /// each other.
    file: Option<String>,

    /// Whether the automaton has been written to that file's seal section.
    ///
    /// A block grows by appending one record per message, so the disk keeps up
    /// with memory from the first message; the automaton is what waits for the
    /// seal, because it is derived from the whole text and packing it per
    /// message is the quadratic cost this change removes.
    sealed: bool,

    /// Where the SEAL section starts in this block's file, `0` before the first
    /// seal.
    ///
    /// Kept so a block that grows after being sealed can drop the stale section
    /// instead of appending a second copy of the transition arrays: the arrays
    /// are derived from the whole text, and the old ones no longer describe it.
    seal_at: u64,

    /// The file's size when this block was read as metadata.
    ///
    /// A metadata-only block holds neither text nor transitions, so `bytes()`
    /// would understate it; the file size is what the claim states for it.
    disk_bytes: u64,

    /// State `i`'s longest string length, and the state its suffix links to.
    len: Vec<i32>,
    link: Vec<i32>,
    /// The transitions of state `i`, as a slice of `edges`.
    edge_start: Vec<u32>,
    edges: Vec<(u8, i32)>,
}

impl SamBlock {
    /// An empty block.
    pub fn new() -> Self {
        // NOTE: state 0 is the initial state, whose suffix link is the absent
        // one. Everything is built on top of it.
        Self {
            automaton: Some(Builder::new()),
            ..Self::default()
        }
    }

    /// How many bytes the block takes, in memory: what the budget is spent on.
    ///
    /// The text, the documents, and the automaton as the builder holds it —
    /// twelve bytes a state (`len`, `link`, `edge_start`) plus five an edge. What
    /// reaches the disk is smaller, because a sealed block keeps neither `len`
    /// nor `link`: nothing reads them once the block stops growing.
    pub fn bytes(&self) -> u64 {
        // NOTE: a block read as metadata holds neither text nor transitions;
        // its file size is the only honest answer.
        if self.text.is_empty() && self.disk_bytes > 0 {
            return self.disk_bytes;
        }

        let text = self.text.len() as u64;
        let docs = self.docs.len() as u64 * 12;

        if let Some(automaton) = &self.automaton {
            let states = automaton.len.len() as u64;
            let edges: u64 = automaton.out.iter().map(|out| out.len() as u64).sum();

            return text + states * 12 + edges * 5 + docs;
        }

        let states = self.len.len() as u64;

        text + states * 12 + self.edges.len() as u64 * 5 + docs
    }

    /// Whether appending this text would leave the block past `budget`.
    pub fn would_exceed(&self, budget: u64, text_len: usize) -> bool {
        self.bytes() + text_len as u64 > budget
    }

    /// Appends one document, rebuilding the automaton over the whole block.
    ///
    /// Rebuilding rather than extending online, because the automaton is stored
    /// as flat arrays that a running extend cannot grow in place: a block is a
    /// few megabytes and a rebuild is milliseconds, paid once per message and
    /// only until the block is full.
    pub fn push(&mut self, uid: u32, folder: &str, date: &str, body: &str, subject: &str) -> (u32, u32) {
        let body = spelled(body);
        let subject = spelled(subject);

        let start = self.text.len() as u32;

        // NOTE: new text invalidates the transition arrays written at the last
        // seal. Clearing the flag is what makes the next seal drop that section
        // and write one that describes the block as it now stands.
        self.sealed = false;

        // NOTE: the range is the earliest and latest date the block holds, not
        // the first and last one pushed. A rebuild appends newest first, so a
        // block tracking position would state a range running backwards.
        if self.from_date.is_empty() || date < self.from_date.as_str() {
            self.from_date = date.to_owned();
        }

        self.text.extend_from_slice(body.as_bytes());
        self.text.push(b'\n');
        self.text.extend_from_slice(subject.as_bytes());
        self.text.push(b'\n');

        let len = self.text.len() as u32 - start;
        self.docs.push(SamDoc {
            uid,
            folder: folder.to_owned(),
            start,
            len,
        });

        if date > self.to_date.as_str() {
            self.to_date = date.to_owned();
        }

        // NOTE: 增量喂字节，不再整块重建。后缀自动机的 extend 是摊还 O(1) 的，
        // 整块重建是 O(块大小)，而它原本每条消息发生一次 —— 一块越满越慢，
        // 整体是平方级。那是这个账号 0.9 秒/封、58 分钟才喂 3900 封的来源。
        match &mut self.automaton {
            Some(automaton) => {
                for &byte in &self.text[start as usize..] {
                    automaton.extend(byte);
                }
            }
            // NOTE: 从磁盘读回来的块第一次被追加：把它整个建一次，之后就是增量
            // 的。只有最后一块会走到这里，而且只走一次。
            None => {
                let mut automaton = Builder::new();

                for &byte in &self.text {
                    automaton.extend(byte);
                }

                self.automaton = Some(automaton);
            }
        }

        (start, len)
    }

    /// The flat arrays this block is written as.
    ///
    /// A block being written packs its builder once, here; one read back from
    /// disk already holds them.
    fn packed(&self) -> (Vec<i32>, Vec<i32>, Vec<u32>, Vec<(u8, i32)>) {
        match &self.automaton {
            Some(automaton) => {
                let (edge_start, edges) = automaton.pack();

                (automaton.len.clone(), automaton.link.clone(), edge_start, edges)
            }
            None => (
                self.len.clone(),
                self.link.clone(),
                self.edge_start.clone(),
                self.edges.clone(),
            ),
        }
    }

    fn next(&self, state: i32, byte: u8) -> Option<i32> {
        // NOTE: a block being written walks the builder; one read back from disk
        // walks the packed arrays. Both answer the same question.
        if let Some(automaton) = &self.automaton {
            return automaton
                .out
                .get(state as usize)?
                .iter()
                .find(|(b, _)| *b == byte)
                .map(|(_, to)| *to);
        }

        let start = self.edge_start.get(state as usize)?.to_owned() as usize;
        let end = self.edge_start.get(state as usize + 1)?.to_owned() as usize;

        self.edges[start..end]
            .iter()
            .find(|(b, _)| *b == byte)
            .map(|(_, to)| *to)
    }

    /// Whether the block's text contains `pattern`, in time proportional to the
    /// pattern and not to the text.
    pub fn contains(&self, pattern: &[u8]) -> bool {
        if pattern.is_empty() {
            return false;
        }

        let mut state = 0i32;
        for &byte in pattern {
            let Some(next) = self.next(state, byte) else {
                return false;
            };
            state = next;
        }

        true
    }

    /// The messages whose text contains `pattern`, exactly or one byte short.
    ///
    /// Exact first, through the automaton, in time proportional to the pattern.
    /// Failing that, the pattern is retried with each single byte removed: a
    /// query is as often typed one character too many as it is right, and the
    /// automaton answers each variant for the price of the original. What this
    /// does not catch is a substitution or a missing byte — those would need the
    /// text scanned, which is the cost this index exists to avoid.
    ///
    /// A Han query is spelled the way the block spells its text, so a search
    /// typed in characters finds what was stored in pinyin.
    pub fn search(&self, pattern: &[u8]) -> Vec<(String, u32)> {
        let pattern = spell_pattern(pattern);

        let exact = self.matches(&pattern);
        if !exact.is_empty() {
            return exact;
        }

        if pattern.len() > 3 {
            for at in 0..pattern.len() {
                let mut shorter = pattern.clone();
                shorter.remove(at);

                let hits = self.matches(&shorter);
                if !hits.is_empty() {
                    return hits;
                }
            }
        }

        Vec::new()
    }

    /// The messages holding `pattern` exactly.
    fn matches(&self, pattern: &[u8]) -> Vec<(String, u32)> {
        if !self.contains(pattern) {
            return Vec::new();
        }

        let mut hits: Vec<(String, u32)> = Vec::new();
        let mut at = 0usize;

        while at + pattern.len() <= self.text.len() {
            match find(&self.text[at..], pattern) {
                Some(offset) => {
                    let hit = at + offset;
                    if let Some(doc) = self.doc_at(hit as u32)
                        && hits.last() != Some(&(doc.folder.clone(), doc.uid))
                    {
                        // The folder travels with the UID: a block spans folders
                        // and a UID names a message only beside its folder.
                        hits.push((doc.folder.clone(), doc.uid));
                    }
                    at = hit + 1;
                }
                None => break,
            }
        }

        hits
    }

    fn doc_at(&self, offset: u32) -> Option<&SamDoc> {
        self.docs
            .iter()
            .rev()
            .find(|doc| doc.start <= offset && offset < doc.start + doc.len)
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }

    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The bytes a query is matched as: spelled the way a block spells its text, so
/// a search typed in Han characters finds what was stored in pinyin.
fn spell_pattern(pattern: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(pattern) {
        Ok(text) => spelled(text).into_bytes(),
        Err(_) => pattern.to_vec(),
    }
}

/// The automaton under construction, in the flat arrays a block keeps.
#[derive(Clone, Debug)]
struct Builder {
    len: Vec<i32>,
    link: Vec<i32>,
    /// Each state's transitions, kept per state while the automaton is built.
    ///
    /// A flat `edges` list cannot be appended to: a state's transitions are
    /// found by the half-open range `edge_start[state]..edge_start[state + 1]`,
    /// so appending a transition for an earlier state writes past the boundary
    /// of every state after it. The flat form is produced once, at the end, by
    /// [`Builder::pack`].
    out: Vec<Vec<(u8, i32)>>,
    last: i32,
}

impl Builder {
    fn new() -> Self {
        Self {
            len: vec![0],
            link: vec![-1],
            out: vec![Vec::new()],
            last: 0,
        }
    }

    fn next(&self, state: i32, byte: u8) -> Option<i32> {
        self.out[state as usize]
            .iter()
            .find(|(b, _)| *b == byte)
            .map(|(_, to)| *to)
    }

    fn new_state(&mut self, len: i32, link: i32) -> i32 {
        let id = self.len.len() as i32;
        self.len.push(len);
        self.link.push(link);
        self.out.push(Vec::new());

        id
    }

    fn extend(&mut self, byte: u8) {
        let cur = self.new_state(self.len[self.last as usize] + 1, -1);

        let mut p = self.last;
        while p >= 0 && self.next(p, byte).is_none() {
            self.out[p as usize].push((byte, cur));
            p = self.link[p as usize];
        }

        if p < 0 {
            self.link[cur as usize] = 0;
        } else {
            let q = self.next(p, byte).expect("the edge was just looked up");

            if self.len[p as usize] + 1 == self.len[q as usize] {
                self.link[cur as usize] = q;
            } else {
                // NOTE: `q` splits: a clone keeps its transitions and length,
                // and both it and `cur` link to it.
                let clone = self.new_state(self.len[q as usize], self.link[q as usize]);
                self.out[clone as usize] = self.out[q as usize].clone();

                while p >= 0 && self.next(p, byte) == Some(q) {
                    for edge in &mut self.out[p as usize] {
                        if edge.0 == byte {
                            edge.1 = clone;
                        }
                    }
                    p = self.link[p as usize];
                }

                self.link[q as usize] = clone;
                self.link[cur as usize] = clone;
            }
        }

        self.last = cur;
    }

    /// The flat form a block stores: one range per state, plus its transitions.
    fn pack(&self) -> (Vec<u32>, Vec<(u8, i32)>) {
        let mut edge_start = Vec::with_capacity(self.out.len() + 1);
        let mut edges = Vec::new();

        for state in &self.out {
            edge_start.push(edges.len() as u32);
            edges.extend_from_slice(state);
        }

        edge_start.push(edges.len() as u32);

        (edge_start, edges)
    }
}

/// The blocks of one account, newest last.
pub struct SamStore {
    dir: PathBuf,
    config: SamConfig,
    blocks: Vec<SamBlock>,
    /// Indices into `blocks` whose text and transitions are still on disk.
    ///
    /// Filled by `open_for_append`: a sync needs the dates and the documents of
    /// the older blocks, never their bytes. A search reads them first.
    unloaded: Vec<usize>,
    /// Whether the newest block took anything since it was last written.
    dirty: bool,
}

impl SamStore {
    /// Opens the store of an account, loading what is on disk.
    pub fn open(dir: &Path, config: SamConfig) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("cannot create the sam directory {}", dir.display()))?;

        let mut blocks: Vec<SamBlock> = Vec::new();

        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("sam") {
                continue;
            }

            match load(&path) {
                Ok(mut block) => {
                    // NOTE: 记住它是从哪个文件读出来的，`evict` 才删得对。
                    block.file = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .map(str::to_owned);

                    blocks.push(block);
                }
                Err(err) => {
                    // NOTE: a block that will not read is dropped rather than
                    // failing the run: the automaton is derived state, and the
                    // text it covered is still in the index.
                    eprintln!("dropping unreadable sam block {}: {err}", path.display());
                }
            }
        }

        blocks.sort_by(|a, b| a.from_date.cmp(&b.from_date));

        Ok(Self {
            dir: dir.to_path_buf(),
            config,
            blocks,
            unloaded: Vec::new(),
            dirty: false,
        })
    }

    /// Opens the store to append, reading only the block that can still grow.
    ///
    /// Every older block is read as metadata: the sync path needs their dates and
    /// their documents, not their text. `search` reads the rest before matching,
    /// so an append-mode store is never a partial answer.
    pub fn open_for_append(dir: &Path, config: SamConfig) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("cannot create the sam directory {}", dir.display()))?;

        let mut metas: Vec<(PathBuf, SamBlock)> = Vec::new();

        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("sam") {
                continue;
            }

            match load_meta(&path) {
                Ok(meta) => metas.push((path, meta)),
                Err(err) => {
                    // NOTE: 同一个取舍：读不出来的块丢掉，自动机是派生状态。
                    eprintln!("dropping unreadable sam block {}: {err}", path.display());
                }
            }
        }

        metas.sort_by(|(_, a), (_, b)| a.from_date.cmp(&b.from_date));

        let last = metas.len().saturating_sub(1);
        let mut blocks: Vec<SamBlock> = Vec::with_capacity(metas.len());
        let mut unloaded: Vec<usize> = Vec::new();

        for (index, (path, meta)) in metas.into_iter().enumerate() {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned);

            if index == last {
                match load(&path) {
                    Ok(mut block) => {
                        block.file = name;
                        blocks.push(block);
                        continue;
                    }
                    Err(err) => eprintln!("sam: cannot read the writable block: {err:#}"),
                }
            }

            let mut block = meta;
            block.file = name;
            unloaded.push(blocks.len());
            blocks.push(block);
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            config,
            blocks,
            unloaded,
            dirty: false,
        })
    }

    /// Reads the blocks opened as metadata, before a search walks them.
    fn ensure_loaded(&mut self) -> Result<()> {
        if self.unloaded.is_empty() {
            return Ok(());
        }

        let dir = self.dir.clone();

        for index in std::mem::take(&mut self.unloaded) {
            let Some(name) = self
                .blocks
                .get(index)
                .and_then(|block| block.file.clone())
            else {
                continue;
            };

            match load(&dir.join(&name)) {
                Ok(mut block) => {
                    block.file = Some(name);
                    self.blocks[index] = block;
                }
                Err(err) => eprintln!("sam: cannot read block {name}: {err:#}"),
            }
        }

        Ok(())
    }

    /// Appends one message, spilling and evicting as the budget requires.
    ///
    /// Answers the documents an eviction dropped, so the caller can drop the
    /// bodies that went with them: a block states the window, and a window a
    /// block left is a body the cache no longer owes.
    pub fn push(
        &mut self,
        uid: u32,
        folder: &str,
        date: &str,
        body: &str,
        subject: &str,
    ) -> Result<Vec<(String, u32)>> {
        let budget = self.config.block_bytes();
        let text_len = body.len() + subject.len() + 2;

        if self.blocks.is_empty()
            || self
                .blocks
                .last()
                .is_some_and(|b| b.would_exceed(budget, text_len))
        {
            self.seal()?;
            self.blocks.push(SamBlock::new());
        }

        let dir = self.dir.clone();

        let Some(block) = self.blocks.last_mut() else {
            return Ok(Vec::new());
        };

        let (start, len) = block.push(uid, folder, date, body, subject);

        // NOTE: 每条立即落盘 —— 内存里长了一封，磁盘上就长一条。块满之后的
        // 自动机数组才是封存时才写的部分，因为它是从整块文本摊平出来的。
        let name = match block.file.clone() {
            Some(name) => name,
            None => {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|elapsed| elapsed.as_nanos())
                    .unwrap_or_default();
                let name = format!("{}-{nanos}.sam", block.from_date.replace('-', ""));

                create_block_file(&dir.join(&name), block)?;
                block.file = Some(name.clone());

                name
            }
        };

        append_record(&dir.join(&name), uid, folder, date, start, len, &block.text)?;
        self.dirty = true;

        self.evict()
    }

    /// Seals the newest block: appends its automaton, then marks the file.
    ///
    /// Everything before this point is already on disk — one record per message,
    /// appended as it arrived. What waits for the seal is the automaton, because
    /// it is packed from the whole text and doing that per message is the
    /// quadratic cost this file layout exists to avoid.
    fn seal(&mut self) -> Result<()> {
        let dir = self.dir.clone();

        let Some(block) = self.blocks.last_mut() else {
            return Ok(());
        };

        if block.docs.is_empty() || block.sealed {
            return Ok(());
        }

        let Some(name) = block.file.clone() else {
            return Ok(());
        };

        let at = seal_block(&dir.join(&name), block)?;
        block.seal_at = at;
        block.sealed = true;

        Ok(())
    }

    /// Drops the oldest blocks past the configured count, answering the
    /// documents they held.
    fn evict(&mut self) -> Result<Vec<(String, u32)>> {
        let keep = self.config.blocks();
        let mut evicted = Vec::new();

        while self.blocks.len() > keep {
            let block = self.blocks.remove(0);

            for doc in &block.docs {
                evicted.push((doc.folder.clone(), doc.uid));
            }

            // NOTE: 按这块自己记下的文件名删。用 `from_date` 重算会删到同一天
            // 的另一块 —— 那个名字不唯一。
            if let Some(file) = &block.file {
                let _ = std::fs::remove_file(self.dir.join(file));
            }
        }

        Ok(evicted)
    }

    /// The configuration this store was opened with.
    pub fn config(&self) -> SamConfig {
        self.config.clone()
    }

    /// The blocks the store holds, oldest first.
    pub fn blocks(&self) -> &[SamBlock] {        &self.blocks
    }

    /// The messages whose text contains `pattern`, newest block first.
    ///
    /// `&mut` because a store opened to append carries blocks it has not read
    /// yet: matching reads them first, so the answer covers every block either
    /// way.
    pub fn search(&mut self, pattern: &[u8]) -> Vec<(String, u32)> {
        if let Err(err) = self.ensure_loaded() {
            eprintln!("sam: {err:#}");
        }

        let mut uids = Vec::new();

        for block in self.blocks.iter().rev() {
            uids.extend(block.search(pattern));
        }

        uids
    }
}

impl Drop for SamStore {
    fn drop(&mut self) {
        // NOTE: the hot block is only written when the next one would start, so
        // a run that ends between two spills would otherwise lose everything it
        // took. Every process is short-lived here — one CLI call — so the drop
        // is the last chance the newest block gets.
        if self.dirty {
            let _ = self.seal();
        }
    }
}

/// Starts a block's file: a header, and nothing else yet.
///
/// The file grows from here one record per message, so what the cache holds and
/// what the disk holds stay in step. The automaton is the only part written
/// later, by [`seal_block`].
fn create_block_file(path: &Path, block: &SamBlock) -> Result<()> {
    let mut out = Vec::new();

    out.extend_from_slice(MAGIC);
    out.push(0); // flags: not sealed
    write_str(&mut out, &block.from_date);

    std::fs::write(path, out).with_context(|| format!("cannot create {}", path.display()))
}

/// Appends one message to its block's file.
fn append_record(
    path: &Path,
    uid: u32,
    folder: &str,
    date: &str,
    start: u32,
    len: u32,
    text: &[u8],
) -> Result<()> {
    use std::io::Write as _;

    let mut out = Vec::new();

    out.push(RECORD);
    out.extend_from_slice(&uid.to_le_bytes());
    write_str(&mut out, folder);
    write_str(&mut out, date);
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());

    let from = start as usize;
    let to = from + len as usize;

    if let Some(bytes) = text.get(from..to) {
        out.extend_from_slice(bytes);
    }

    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .with_context(|| format!("cannot append to {}", path.display()))?;

    file.write_all(&out)
        .with_context(|| format!("cannot append to {}", path.display()))
}

/// Appends a block's transitions and marks the file sealed.
///
/// Only `edge_start` and `edges` go down: `len` and `link` exist to grow an
/// automaton, and a sealed block never grows again. Dropping them takes a block
/// from 31 MB to 17.5 MB on this account's mail, and the reader loses nothing —
/// matching walks transitions and never consults either.
///
/// The section starts where the previous one did, so a block that grew after
/// being sealed replaces its stale transitions instead of stacking a second
/// copy behind them. Answers the offset of the section it wrote.
fn seal_block(path: &Path, block: &SamBlock) -> Result<u64> {
    use std::io::{Seek, SeekFrom, Write as _};

    let (_, _, edge_start, edges) = block.packed();

    let mut out = Vec::new();

    out.push(SEAL);
    write_str(&mut out, &block.to_date);
    out.extend_from_slice(&(edge_start.len() as u32).to_le_bytes());
    for value in &edge_start {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&(edges.len() as u32).to_le_bytes());
    for (byte, to) in &edges {
        out.push(*byte);
        out.extend_from_slice(&to.to_le_bytes());
    }

    {
        // NOTE: 一读一写同一个句柄，`set_len` 才切得掉旧的 SEAL 段。以前这里用
        // `append` 打开，任何 `write` 都落到末尾，旧段只能留着 —— 块每长一次，
        // 文件就多一份转移表。
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))?;

        let base = if block.seal_at > 0 {
            block.seal_at
        } else {
            file.metadata()
                .with_context(|| format!("cannot stat {}", path.display()))?
                .len()
        };

        file.set_len(base)
            .with_context(|| format!("cannot truncate {}", path.display()))?;
        file.seek(SeekFrom::Start(base))?;
        file.write_all(&out)
            .with_context(|| format!("cannot append to {}", path.display()))?;
        file.flush().ok();

        // NOTE: 标志位要在写句柄上改。`append` 打开时 `seek` 回去也写不到头部 ——
        // 那个位会一直停在 0，读者于是把封存段当成记录，自动机等于没写。
        file.seek(SeekFrom::Start(4))?;
        file.write_all(&[1])?;
        file.flush().ok();

        Ok(base)
    }
}

fn write_str(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u32).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

/// Reads a block's shape without its text or its transitions.
///
/// The sync path appends to the newest block only; the older ones are needed for
/// their dates, their documents and their file size — never for their bytes.
/// Reading those whole is what kept the automaton off the sync path in the first
/// place, so this walks the records and seeks past every text and transition.
fn load_meta(path: &Path) -> Result<SamBlock> {
    use std::io::{BufReader, Seek, SeekFrom};

    let file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let size = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let mut reader = BufReader::new(file);

    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .with_context(|| format!("cannot read {}", path.display()))?;

    if magic != *MAGIC {
        bail!("not a sam block (or a block from before this format)");
    }

    let mut flags = [0u8; 1];
    reader.read_exact(&mut flags)?;
    let mut sealed = flags[0] & 1 == 1;

    let mut from_date = read_meta_str(&mut reader)?;
    let mut to_date = String::new();
    let mut docs: Vec<SamDoc> = Vec::new();
    let mut seal_at = 0u64;

    loop {
        let mut marker = [0u8; 1];

        match reader.read(&mut marker) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }

        match marker[0] {
            1 => {
                let Ok(uid) = read_meta_u32(&mut reader) else {
                    break;
                };
                let Ok(folder) = read_meta_str(&mut reader) else {
                    break;
                };
                let Ok(date) = read_meta_str(&mut reader) else {
                    break;
                };
                let (Ok(start), Ok(len)) = (read_meta_u32(&mut reader), read_meta_u32(&mut reader))
                else {
                    break;
                };

                if reader.seek(SeekFrom::Current(len as i64)).is_err() {
                    break;
                }

                if from_date.is_empty() || date < from_date {
                    from_date = date.clone();
                }
                if date > to_date {
                    to_date = date;
                }

                docs.push(SamDoc {
                    uid,
                    folder,
                    start,
                    len,
                });
            }
            2 => {
                // NOTE: marker 已经吃掉一个字节，所以段的起点是当前位置减一。
                seal_at = reader
                    .stream_position()
                    .map(|at| at.saturating_sub(1))
                    .unwrap_or(0);

                let Ok(date) = read_meta_str(&mut reader) else {
                    break;
                };
                if date > to_date {
                    to_date = date;
                }

                let Ok(edge_start_count) = read_meta_u32(&mut reader) else {
                    break;
                };
                if reader
                    .seek(SeekFrom::Current(edge_start_count as i64 * 4))
                    .is_err()
                {
                    break;
                }

                let Ok(edge_count) = read_meta_u32(&mut reader) else {
                    break;
                };
                if reader
                    .seek(SeekFrom::Current(edge_count as i64 * 5))
                    .is_err()
                {
                    break;
                }

                sealed = true;
            }
            _ => break,
        }
    }

    Ok(SamBlock {
        from_date,
        to_date,
        docs,
        text: Vec::new(),
        automaton: None,
        file: None,
        sealed,
        seal_at,
        disk_bytes: size,
        len: Vec::new(),
        link: Vec::new(),
        edge_start: Vec::new(),
        edges: Vec::new(),
    })
}

fn read_meta_u32<R: Read>(reader: &mut R) -> Result<u32> {
    let mut bytes = [0u8; 4];
    reader.read_exact(&mut bytes)?;

    Ok(u32::from_le_bytes(bytes))
}

fn read_meta_str<R: Read>(reader: &mut R) -> Result<String> {
    let len = read_meta_u32(reader)? as usize;
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes)?;

    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Reads a block back.
fn load(path: &Path) -> Result<SamBlock> {
    let raw = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut reader = Reader { raw: &raw, at: 0 };

    if reader.take(4)? != MAGIC {
        bail!("not a sam block (or a block from before this format)");
    }

    let mut from_date = String::new();
    let mut to_date = String::new();
    let mut docs: Vec<SamDoc> = Vec::new();
    let mut text: Vec<u8> = Vec::new();
    let mut len: Vec<i32> = Vec::new();
    let mut link: Vec<i32> = Vec::new();
    let mut edge_start: Vec<u32> = Vec::new();
    let mut edges: Vec<(u8, i32)> = Vec::new();
    let mut sealed = false;
    let mut seal_at = 0u64;

    // NOTE: 头部占 5 字节：magic + flags。flags 在封存时被改写，所以读它只是
    // 告诉读者有没有自动机段。
    let flags = reader.take(1)?[0];
    sealed = flags & 1 == 1;

    from_date.push_str(&reader.string()?);

    loop {
        // NOTE: 尾部残缺是正常状态 —— 进程被杀时最后一条记录可能只写了一半。
        // 读不下去就停在这里，前面的记录仍然算数。
        let Some(marker) = reader.maybe_byte() else {
            break;
        };

        match marker {
            1 => {
                let uid = match reader.u32() {
                    Ok(uid) => uid,
                    Err(_) => break,
                };
                let folder = match reader.string() {
                    Ok(folder) => folder,
                    Err(_) => break,
                };
                let date = match reader.string() {
                    Ok(date) => date,
                    Err(_) => break,
                };
                let (Ok(start), Ok(length)) = (reader.u32(), reader.u32()) else {
                    break;
                };
                let Ok(bytes) = reader.take(length as usize) else {
                    break;
                };

                if from_date.is_empty() || date < from_date {
                    from_date = date.clone();
                }
                if date > to_date {
                    to_date = date;
                }

                docs.push(SamDoc {
                    uid,
                    folder,
                    start,
                    len: length,
                });
                text.extend_from_slice(bytes);
            }
            2 => {
                // NOTE: marker 已经吃掉一个字节，所以段的起点是当前位置减一。
                seal_at = reader.pos().saturating_sub(1);

                let Ok(date) = reader.string() else { break };
                if date > to_date {
                    to_date = date;
                }

                // NOTE: 封存段只有转移图。`len` / `link` 是构建期的东西，只读的
                // 块用不到，写下来白占一半空间。
                let Ok(edge_start_count) = reader.u32() else {
                    break;
                };

                edge_start.clear();

                for _ in 0..edge_start_count {
                    match reader.u32() {
                        Ok(value) => edge_start.push(value),
                        Err(_) => break,
                    }
                }

                let Ok(edge_count) = reader.u32() else { break };

                edges.clear();

                for _ in 0..edge_count {
                    let (Some(byte), Ok(to)) = (reader.maybe_byte(), reader.i32()) else {
                        break;
                    };

                    edges.push((byte, to));
                }

                sealed = true;
            }
            _ => break,
        }
    }

    Ok(build_block(
        from_date,
        to_date,
        docs,
        text,
        len,
        link,
        edge_start,
        edges,
        sealed,
        seal_at,
        raw.len() as u64,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_block(
    from_date: String,
    to_date: String,
    docs: Vec<SamDoc>,
    text: Vec<u8>,
    len: Vec<i32>,
    link: Vec<i32>,
    edge_start: Vec<u32>,
    edges: Vec<(u8, i32)>,
    sealed: bool,
    seal_at: u64,
    disk_bytes: u64,
) -> SamBlock {
    SamBlock {
        from_date,
        to_date,
        docs,
        text,
        automaton: None,
        file: None,
        sealed,
        seal_at,
        disk_bytes,
        len,
        link,
        edge_start,
        edges,
    }
}

/// A cursor over a block's bytes.
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Where the cursor stands: the offset of the next byte to be read.
    fn pos(&self) -> u64 {
        self.at as u64
    }

    /// One byte, or `None` at the end — which is where a half-written record
    /// leaves a reader.
    fn maybe_byte(&mut self) -> Option<u8> {
        if self.at >= self.raw.len() {
            return None;
        }

        let byte = self.raw[self.at];
        self.at += 1;

        Some(byte)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.at + n > self.raw.len() {
            bail!("truncated sam block");
        }

        let slice = &self.raw[self.at..self.at + n];
        self.at += n;

        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32(&mut self) -> Result<i32> {
        let bytes = self.take(4)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn string(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        Ok(String::from_utf8_lossy(self.take(len)?).to_string())
    }
}

/// Where an account's blocks live, beside its cache and under its own name.
///
/// The cache root is shared by every account, so the account has to be part of
/// the path: one directory for all of them would have two accounts evicting
/// each other's blocks.
pub fn sam_dir(cache_dir: &Path, account: &str) -> PathBuf {
    cache_dir
        .join("sam")
        .join(crate::imap::cache::sanitize(account))
}

/// The patterns a query asks a block about, cut the way a search is cut.
pub fn patterns(term: &str) -> Vec<Vec<u8>> {
    vec![term.as_bytes().to_vec()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_finds_what_it_holds() {
        let mut block = SamBlock::new();
        block.push(1, "INBOX", "2026-01-01", "the batch failed on ususd-xxsb1066.p", "alert");
        block.push(2, "INBOX", "2026-01-02", "all good today", "ok");

        assert!(block.contains(b"xxsb1066"));
        assert!(block.contains(b"batch failed"));
        assert!(!block.contains(b"nothing here"));
        assert_eq!(block.search(b"xxsb1066"), vec![("INBOX".to_string(), 1)]);
    }

    /// Writes a whole block the way an index pass would: the header, one
    /// record per document, then the sealed transitions.
    fn store(path: &Path, block: &SamBlock) -> Result<()> {
        create_block_file(path, block)?;
        for doc in &block.docs {
            let start = doc.start as usize;
            let text = &block.text[start..start + doc.len as usize];
            append_record(path, doc.uid, &doc.folder, &block.to_date, doc.start, doc.len, text)?;
        }
        seal_block(path, block)?;
        Ok(())
    }

    #[test]
    fn a_block_round_trips() {
        let dir = std::env::temp_dir().join("himalaya-sam-test");
        let _ = std::fs::create_dir_all(&dir);

        let mut block = SamBlock::new();
        block.push(7, "INBOX", "2026-02-02", "hello world", "greeting");

        // NOTE: asked before the block is written, because the automaton and the
        // file are separate failures: for a while the transitions were appended
        // to one flat list, which put every state's range past the boundary of
        // the states after it, and this answered nothing whether or not it had
        // been stored.
        assert!(block.contains(b"hello"), "before store");

        let path = dir.join("test.sam");
        store(&path, &block).unwrap();
        let back = load(&path).unwrap();

        assert_eq!(back.from_date, "2026-02-02");
        assert!(back.contains(b"hello"));
        assert_eq!(back.search(b"world"), vec![("INBOX".to_string(), 7)]);

        let _ = std::fs::remove_file(path);
    }
}
