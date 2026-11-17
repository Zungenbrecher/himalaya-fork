//! # Body fetch plan
//!
//! What a body clause may spend on bodies it does not already hold, and
//! which earlier partial answer it continues. The plan rides on the IMAP
//! client for the duration of one search; the cost it leaves unpaid comes
//! back as [`super::provenance::BodyPending`].

/// How one search may spend its body fetch.
#[derive(Clone, Debug, Default)]
pub struct BodyFetchPlan {
    /// Byte ceiling for bodies fetched from the server, `None` for no
    /// ceiling beyond the message one.
    pub max_bytes: Option<u64>,
    /// The id of a pending search to continue, taken from an earlier
    /// answer's `pending.search_id`.
    pub resume: Option<String>,
}

/// Parses `--max-fetch`: `512KB`, `100MB`, `2GB`, or a plain byte count.
///
/// A bare number is bytes rather than messages, the ceiling a caller reads
/// off a cost report being a number of bytes.
pub fn parse_byte_budget(spec: &str) -> Result<u64, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty byte budget".into());
    }

    let split = spec
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(spec.len());
    let (number, unit) = spec.split_at(split);
    let value: u64 = number
        .parse()
        .map_err(|_| format!("`{spec}` is not a byte budget — try `100MB`, `2GB` or a byte count"))?;

    let multiplier: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1024,
        "m" | "mb" => 1024 * 1024,
        "g" | "gb" => 1024 * 1024 * 1024,
        other => return Err(format!("unknown unit `{other}` in `{spec}`")),
    };

    Ok(value.saturating_mul(multiplier))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_reads_bytes_and_units() {
        assert_eq!(parse_byte_budget("100MB").unwrap(), 100 * 1024 * 1024);
        assert_eq!(parse_byte_budget("2gb").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_budget("512").unwrap(), 512);
        assert!(parse_byte_budget("lots").is_err());
        assert!(parse_byte_budget("").is_err());
    }
}
