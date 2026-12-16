use std::fmt;

/// Why something failed, in terms the application can word for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// No TCP connection (down, wrong address, firewall).
    Unreachable,
    /// The TLS certificate was not accepted (unknown or changed).
    Certificate,
    /// The BMC refused the user name / password.
    AuthFailed,
    /// The BMC is blocking us or the account (too many failed logins).
    LockedOut,
    /// The console or media slot is held by someone else.
    Busy,
    /// The BMC's session table is full; a session has to end first.
    SessionLimit,
    /// Another user must grant access and did not, or denied it.
    AccessDenied,
    /// The function exists but a BMC setting has it switched off.
    DisabledOnBmc,
    /// The BMC wants a licence for this function.
    LicenceRequired,
    /// This driver / variant does not have the function.
    Unsupported,
    /// The BMC answered something the driver does not understand.
    Protocol,
    /// No answer in time.
    Timeout,
    /// The connection broke.
    Disconnected,
    /// A local problem: file not found, port in use, ...
    Local,
}

/// A driver error: a kind for the UI and technical detail for the log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct Error {
    pub kind: ErrorKind,
    /// Technical English. Must never contain a password or session token.
    pub detail: String,
}

impl ErrorKind {
    pub const ALL: [ErrorKind; 14] = [
        ErrorKind::Unreachable,
        ErrorKind::Certificate,
        ErrorKind::AuthFailed,
        ErrorKind::LockedOut,
        ErrorKind::Busy,
        ErrorKind::SessionLimit,
        ErrorKind::AccessDenied,
        ErrorKind::DisabledOnBmc,
        ErrorKind::LicenceRequired,
        ErrorKind::Unsupported,
        ErrorKind::Protocol,
        ErrorKind::Timeout,
        ErrorKind::Disconnected,
        ErrorKind::Local,
    ];

    /// Stable lower-case name, for logs, audit lines and exit codes.
    pub fn name(self) -> &'static str {
        match self {
            ErrorKind::Unreachable => "unreachable",
            ErrorKind::Certificate => "certificate",
            ErrorKind::AuthFailed => "auth-failed",
            ErrorKind::LockedOut => "locked-out",
            ErrorKind::Busy => "busy",
            ErrorKind::SessionLimit => "session-limit",
            ErrorKind::AccessDenied => "access-denied",
            ErrorKind::DisabledOnBmc => "disabled-on-bmc",
            ErrorKind::LicenceRequired => "licence-required",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::Protocol => "protocol",
            ErrorKind::Timeout => "timeout",
            ErrorKind::Disconnected => "disconnected",
            ErrorKind::Local => "local",
        }
    }

    /// True when a login must not be repeated automatically.
    pub fn is_auth_failure(self) -> bool {
        matches!(self, ErrorKind::AuthFailed | ErrorKind::LockedOut)
    }
}

impl Error {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    pub fn unsupported(what: &str) -> Self {
        Self::new(ErrorKind::Unsupported, format!("{what} is not supported"))
    }

    pub fn protocol(detail: impl Into<String>) -> Self {
        Self::new(ErrorKind::Protocol, detail)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}
