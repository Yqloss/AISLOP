use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VelvetError {
    InvalidLength,
    InvalidMagic,
    InvalidVersion,
    InvalidPadding,
    AuthFailed,
    WeakKey,
    SkippedLimitExceeded,
    InvalidInput,
    InvalidUtf8,
    InvalidBase64,
    InvalidHex,
    RngError,
    MissingSessionState,
    UnsupportedCommand,
    InvalidJson,
}

impl fmt::Display for VelvetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VelvetError::InvalidLength => write!(f, "invalid length"),
            VelvetError::InvalidMagic => write!(f, "invalid magic bytes"),
            VelvetError::InvalidVersion => write!(f, "unsupported protocol version"),
            VelvetError::InvalidPadding => write!(f, "invalid padding"),
            VelvetError::AuthFailed => write!(f, "AEAD authentication failed"),
            VelvetError::WeakKey => write!(f, "weak or all-zero X25519 shared secret"),
            VelvetError::SkippedLimitExceeded => write!(f, "ratchet skipped message limit exceeded"),
            VelvetError::InvalidInput => write!(f, "invalid input"),
            VelvetError::InvalidUtf8 => write!(f, "invalid UTF-8"),
            VelvetError::InvalidBase64 => write!(f, "invalid base64"),
            VelvetError::InvalidHex => write!(f, "invalid hex"),
            VelvetError::RngError => write!(f, "CSPRNG read error"),
            VelvetError::MissingSessionState => write!(f, "missing ratchet session state"),
            VelvetError::UnsupportedCommand => write!(f, "unsupported command byte"),
            VelvetError::InvalidJson => write!(f, "invalid JSON"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for VelvetError {}
