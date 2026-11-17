use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterErrorKind {
    Unsupported,
    Rejected,
    Unavailable,
    MayHaveApplied,
}

#[derive(Clone, Debug)]
pub struct AdapterError {
    pub kind: AdapterErrorKind,
    pub message: String,
}

impl AdapterError {
    pub fn new(kind: AdapterErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(AdapterErrorKind::Unsupported, message)
    }

    pub fn rejected(message: impl Into<String>) -> Self {
        Self::new(AdapterErrorKind::Rejected, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(AdapterErrorKind::Unavailable, message)
    }

    pub fn may_have_applied(message: impl Into<String>) -> Self {
        Self::new(AdapterErrorKind::MayHaveApplied, message)
    }

    pub fn read_fallback_allowed(&self) -> bool {
        matches!(
            self.kind,
            AdapterErrorKind::Unsupported | AdapterErrorKind::Unavailable
        )
    }

    pub fn write_fallback_allowed(&self) -> bool {
        matches!(
            self.kind,
            AdapterErrorKind::Unsupported | AdapterErrorKind::Rejected
        )
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AdapterError {}

pub type Result<T> = std::result::Result<T, AdapterError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ambiguous_write_never_falls_through() {
        let err = AdapterError::may_have_applied("timeout after send");
        assert!(!err.write_fallback_allowed());
        assert!(!err.read_fallback_allowed());
    }

    #[test]
    fn an_unsupported_operation_can_use_the_next_surface() {
        let err = AdapterError::unsupported("not mapped");
        assert!(err.write_fallback_allowed());
        assert!(err.read_fallback_allowed());
    }
}
