//! What a conversation with the server failed as.
//!
//! The variants are mechanisms, not commands: an action naming its own command
//! adds nothing (`Select` and `Fetch` fail the same three ways), while a
//! mechanism is what decides whether retrying can help, whether the connection
//! is still usable, and whether a person has to act.

use std::io;

use io_imap::client::ImapClientError;

/// Why a conversation with the server did not happen.
///
/// Ordered from the least retryable to the most: a refused credential is not
/// going to start working, a refused command may, and a timed-out one is worth
/// asking again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mechanism {
    /// The connection was never opened: greeting, TLS, or the transport.
    Connect,
    /// The connection opened and the credential was refused. Retrying the same
    /// credential is pointless; the person has to act.
    Auth,
    /// The server answered the command with a refusal — the connection is fine
    /// and the next command may succeed.
    Refused,
    /// The connection is gone. Everything queued on it is gone with it.
    Closed,
    /// The command got no answer in time. Whether the server acted on it is
    /// unknown.
    Timeout,
    /// A failure naming none of the above, kept rather than guessed at.
    Other,
}

impl Mechanism {
    /// One word for event logs, status lines and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Auth => "auth",
            Self::Refused => "refused",
            Self::Closed => "closed",
            Self::Timeout => "timeout",
            Self::Other => "other",
        }
    }

    /// Whether asking the same thing again can plausibly succeed.
    pub fn retryable(self) -> bool {
        matches!(self, Self::Refused | Self::Timeout | Self::Closed)
    }
}

impl std::fmt::Display for Mechanism {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reads an already-wrapped error down to its mechanism.
///
/// A command coroutine's error is wrapped in `anyhow` before an action sees it,
/// and the action must not have to dig through the chain itself. The protocol
/// error and the plain IO error are both looked for, the first one found
/// deciding.
pub fn classify_anyhow(err: &anyhow::Error) -> Mechanism {
    for cause in err.chain() {
        if let Some(imap) = cause.downcast_ref::<ImapClientError>() {
            return classify(imap);
        }

        if let Some(io) = cause.downcast_ref::<io::Error>() {
            return match io.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Mechanism::Timeout,

                io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::NotConnected => Mechanism::Closed,

                io::ErrorKind::ConnectionRefused
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable => Mechanism::Connect,

                _ => Mechanism::Other,
            };
        }
    }

    Mechanism::Other
}

/// Reads a protocol error down to the mechanism that produced it.
///
/// The classification follows the error type rather than its message: the
/// greeting and session-opening coroutines are the connection, the SASL
/// coroutines are the credential, an IO error is whichever socket condition
/// caused it, and every remaining command coroutine is the server refusing.
pub fn classify(err: &ImapClientError) -> Mechanism {
    match err {
        ImapClientError::Greeting(_) | ImapClientError::SessionOpen(_) => Mechanism::Connect,

        ImapClientError::Login(_)
        | ImapClientError::AuthLogin(_)
        | ImapClientError::AuthPlain(_)
        | ImapClientError::AuthAnonymous(_)
        | ImapClientError::AuthOAuthBearer(_)
        | ImapClientError::AuthXOAuth2(_) => Mechanism::Auth,

        ImapClientError::Io(err) => match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Mechanism::Timeout,

            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected => Mechanism::Closed,

            io::ErrorKind::ConnectionRefused
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable => Mechanism::Connect,

            _ => Mechanism::Other,
        },

        _ => Mechanism::Refused,
    }
}
