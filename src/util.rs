use std::time::{SystemTime, UNIX_EPOCH};

use crate::AuthError;

pub fn get_time() -> Result<u64, AuthError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| AuthError::Other(err.to_string()))?
        .as_secs())
}
