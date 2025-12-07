use std::{error::Error, fmt::Display};

#[derive(Debug)]
pub enum AuthError {
    InvalidTokenBytes,
    InvalidSignature,
    InvalidKey,
    InvalidVerifierBytes,
    InvalidChallenge,
    TokenExpired,
    EncryptionError,
    Other(String),
}

impl<'r> Error for AuthError {}
impl<'r> Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            &Self::InvalidTokenBytes => write!(f, "Invalid token bytes"),
            &Self::InvalidSignature => write!(f, "Invalid signature"),
            &Self::InvalidKey => write!(f, "Invalid key (expected length: 32)"),
            &Self::InvalidVerifierBytes => write!(f, "Invalid verifier bytes"),
            &Self::InvalidChallenge => write!(f, "Invalid challenge"),
            &Self::TokenExpired => write!(f, "Token expired"),
            &Self::EncryptionError => write!(f, "Encryption error"),
            Self::Other(err) => write!(f, "Other: {err}"),
        }
    }
}
