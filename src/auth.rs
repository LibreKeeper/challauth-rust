//! # Challenge-based authentication utilities.
//!
//! ## Scheme
//! 1. Server stores user's verifier (PHC string of argon2 hash).
//! 2. Upon login user requests random challenge, which later on is saved by the server and assigned to the requesting user.
//! 3. User calculates `Hmac<Sha256>(data: challenge, salt: verifier.hash)`. Hex-encoded `HMAC` result if authentication secret.
//! 4. User requests login by sending generated auth secret.
//! 5. Server performs check by calculating the same authentication secret based on the verifier assigned to that user and stored in the database.
//! 6. Server compares self-generated authentication secret to the secret provided by the user.
//! 7. If those secrets match, authentication is successfull.
//!
//! ## Example
//! ```
//! use rand_core::OsRng;
//! use challauth::auth;
//!
//! let mut rand = OsRng;
//! let challenge = auth::generate_challenge(&mut rand).unwrap();
//! let verifier = "$argon2id$v=19$m=19456,t=2,p=1$bXktcmFuZG9tLXN1cGVyLXNlY3JldC1zYWx0$DbxoIv/2qI1PXUDHgybC0xUk/EEO9nFaEjJAXf8OKxQ";
//!
//! let response = auth::calculate_response(&challenge, &verifier).unwrap();
//!
//! auth::verify(&response, &challenge, &verifier).unwrap();
//! ```

use argon2::PasswordHash;
use hmac::{Hmac, Mac};
use rand_core::TryRngCore;
use sha2::Sha256;

use crate::AuthError;

/// Create random hex-encoded authentication challenge.
/// Raw output length is random between 65 and 128 (hex-encoded challenge is double the length of the raw one).
pub fn generate_challenge<U>(rand: &mut U) -> Result<String, AuthError>
where
    U: TryRngCore,
{
    // Randomize the length
    let length = rand
        .try_next_u32()
        .map_err(|_| AuthError::Other("Random challenge length generation failure".to_string()))?
        as usize
        % 64
        + 65;

    // Create vector with that size and fill it with random bytes
    let mut challenge: Vec<u8> = vec![0u8; length];
    rand.try_fill_bytes(&mut challenge)
        .map_err(|_| AuthError::Other("Random challenge generation failure".to_string()))?;

    // Hex encode challenge
    Ok(hex::encode(challenge))
}

/// Check if authentication `response` was generated with specified `verifier` based on original `challenge`.
pub fn verify<T, D, U>(response: T, challenge: D, verifier: U) -> Result<(), AuthError>
where
    T: AsRef<[u8]>,
    D: AsRef<[u8]>,
    U: AsRef<[u8]>,
{
    // Compare generated hash with hash provided by user
    match calculate_response(challenge, verifier)?
        .eq(str::from_utf8(response.as_ref()).map_err(|_| AuthError::InvalidChallenge)?)
    {
        true => Ok(()),
        false => Err(AuthError::InvalidChallenge),
    }
}

/// Calculate response for a `challenge` using provided `verifier`.
pub fn calculate_response<T, D>(challenge: T, verifier: D) -> Result<String, AuthError>
where
    T: AsRef<[u8]>,
    D: AsRef<[u8]>,
{
    // Parse PHC argon2 string and extract raw hash
    let verifier =
        str::from_utf8(verifier.as_ref()).map_err(|_| AuthError::InvalidVerifierBytes)?;
    let verifier = match PasswordHash::new(verifier) {
        Ok(v) if v.hash.is_some() => v.hash.unwrap(),
        _ => return Err(AuthError::InvalidVerifierBytes),
    };

    // Create Hmac with verifier as a key
    let mut challenger = Hmac::<Sha256>::new_from_slice(verifier.as_bytes())
        .map_err(|_| AuthError::InvalidVerifierBytes)?;

    // Set hasher data to original challenge
    challenger.update(
        hex::decode(challenge.as_ref())
            .map_err(|_| AuthError::InvalidChallenge)?
            .as_slice(),
    );

    // Finalize hash and hex-encode it
    Ok(hex::encode(challenger.finalize().into_bytes().as_slice()))
}
