//! # Local drafts
//!
//! A draft is a message kept on disk, not in a mailbox's `Drafts` folder.
//! It costs no server round-trip to keep one, and `--sync` to that folder is a
//! choice, never the default.

use std::{fs, path::PathBuf};

use anyhow::{Context, Result};

/// The directory local drafts are kept in.
fn dir() -> Result<PathBuf> {
    let dir = dirs::data_dir()
        .context("no data directory for local drafts")?
        .join("himalaya")
        .join("drafts");

    fs::create_dir_all(&dir)
        .with_context(|| format!("create the drafts directory {}", dir.display()))?;

    Ok(dir)
}

/// The path of one draft, `<id>.eml`.
pub fn path(id: &str) -> Result<PathBuf> {
    if id.is_empty() || id.contains('/') || id.contains('\\') {
        anyhow::bail!("a draft id is a bare name, not a path");
    }

    Ok(dir()?.join(format!("{id}.eml")))
}

/// Saves or replaces the draft under `id`, returning its path.
pub fn save(id: &str, raw: &[u8]) -> Result<PathBuf> {
    let path = path(id)?;
    fs::write(&path, raw).with_context(|| format!("write the draft {}", path.display()))?;
    Ok(path)
}

/// Reads a draft back.
pub fn read(id: &str) -> Result<Vec<u8>> {
    let path = path(id)?;
    fs::read(&path).with_context(|| format!("no local draft named `{id}`"))
}

/// Every draft id, sorted.
pub fn list() -> Result<Vec<String>> {
    let mut ids = Vec::new();

    for entry in fs::read_dir(dir()?)? {
        let name = entry?.file_name().to_string_lossy().to_string();

        if let Some(id) = name.strip_suffix(".eml") {
            ids.push(id.to_owned());
        }
    }

    ids.sort();

    Ok(ids)
}

/// Deletes a draft, returning whether it was there to delete.
pub fn delete(id: &str) -> Result<bool> {
    Ok(fs::remove_file(path(id)?).is_ok())
}
