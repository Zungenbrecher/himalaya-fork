//! What a delivery failed as.
//!
//! SMTP is the one mechanism where "it failed" is two facts, not one. A refusal
//! before the message body is sent means nothing left the machine and retrying
//! is safe. A failure inside `DATA` means the server may already have accepted
//! the message, and retrying can send it twice. The two are told apart here
//! because no caller can tell them apart from the text of an error.

use anyhow::Error;
use io_smtp::client::SmtpClientError;
use io_smtp::message::SmtpMessageSendError;

use crate::imap::link::Mechanism;

/// What came of a delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendFailure {
    /// The message did not leave, and the mechanism says why.
    NotSent(Mechanism),
    /// The `DATA` stage failed. The server may have accepted the message:
    /// retrying can deliver it twice, so a person has to check first.
    Ambiguous,
}

impl SendFailure {
    /// Whether sending again is safe without asking anybody.
    pub fn retry_safe(self) -> bool {
        matches!(self, Self::NotSent(mechanism) if mechanism.retryable())
    }

    /// Why it failed, for a log line or an error message.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ambiguous => "ambiguous",
            Self::NotSent(mechanism) => mechanism.as_str(),
        }
    }
}

/// Reads a delivery error down to whether the message may have left.
///
/// `MailFrom` and `RcptTo` are before the body, so nothing was transmitted.
/// Anything inside `Data` is ambiguous by construction: the server is reading
/// the body, and whether it kept it is what the failure hides.
pub fn classify_send(err: &Error) -> SendFailure {
    for cause in err.chain() {
        let Some(smtp) = cause.downcast_ref::<SmtpClientError>() else {
            continue;
        };

        return match smtp {
            SmtpClientError::MessageSend(inner) => match inner {
                SmtpMessageSendError::MailFrom(_) | SmtpMessageSendError::RcptTo(_) => {
                    SendFailure::NotSent(Mechanism::Refused)
                }
                SmtpMessageSendError::Data(_) => SendFailure::Ambiguous,
            },

            SmtpClientError::Mail(_) | SmtpClientError::Rcpt(_) => {
                SendFailure::NotSent(Mechanism::Refused)
            }
            SmtpClientError::Data(_) => SendFailure::Ambiguous,

            SmtpClientError::AuthLogin(_)
            | SmtpClientError::AuthPlain(_)
            | SmtpClientError::AuthAnonymous(_)
            | SmtpClientError::AuthOAuthBearer(_)
            | SmtpClientError::AuthXOAuth2(_) => SendFailure::NotSent(Mechanism::Auth),

            SmtpClientError::SmtpGreeting(_)
            | SmtpClientError::SessionOpen(_)
            | SmtpClientError::Tls(_) => SendFailure::NotSent(Mechanism::Connect),

            SmtpClientError::Io(err) => match err.kind() {
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                    SendFailure::NotSent(Mechanism::Timeout)
                }
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::NotConnected => SendFailure::NotSent(Mechanism::Closed),
                std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::AddrNotAvailable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::HostUnreachable => SendFailure::NotSent(Mechanism::Connect),
                _ => SendFailure::NotSent(Mechanism::Other),
            },

            _ => SendFailure::NotSent(Mechanism::Other),
        };
    }

    SendFailure::NotSent(Mechanism::Other)
}
