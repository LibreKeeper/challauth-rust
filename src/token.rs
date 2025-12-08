use std::fmt::Display;

use ascon_aead::{AsconAead128, AsconAead128Key, AsconAead128Nonce, aead::Aead};
use ed25519_dalek::{
    SECRET_KEY_LENGTH, SIGNATURE_LENGTH, Signature, SigningKey, ed25519::signature::SignerMut,
};
use hmac::digest::KeyInit;
use rand_core::TryRngCore;

use crate::{AuthError, util};

/// # `challauth`'s token factory and parser.
///
/// ## Token contains:
/// - its expiration timestamp in seconds,
/// - Ascon128 nonce and Ascon128 encrypted credential,
/// - Ed25519 signature of combined expiration date and encrypted data.
///
/// ## Raw encoded token format:
/// ```c
/// struct Token {
///     struct Data     data_field; // See `Fields` section.
///     uint8_t         signature_field[64]; // Ed25519 signature of whole data field.
/// }
/// ```
/// 
/// ## Example
/// ```
/// use rand_core::{OsRng, TryRngCore};
/// use challauth::Token;
/// 
/// let mut rand = OsRng;
/// let mut key = [0u8; 32];
/// rand.try_fill_bytes(&mut key).unwrap();
/// 
/// let token = Token::new("my-secret-credential", 30 * 24 * 60 * 60, 256, &key, &mut rand).unwrap();
/// let str = token.encode_to_hex();
/// 
/// let token = Token::parse_hex(&str, &key, false).unwrap();
/// assert_eq!(token.credential_utf8(&key).unwrap(), "my-secret-credential");
/// ```
///
/// ## Additional information
/// Raw encoded token is then encoded to hex format for authentication purposes.
/// 
/// Token must be at least 196 bytes long (in raw).
#[derive(Debug, Clone)]
pub struct Token {
    /// Token's expiration date in seconds.
    pub expires: u64,
    /// Token's data field containing data in following format:
    /// ```c
    /// struct Data {
    ///     uint64_t    expiration;
    ///     uint8_t     ascon128_nonce[16];
    ///     uint8_t     ascon128_encrypted_credential[] {
    ///         uint64_t    credential_length;
    ///         uint8_t     credential[credential_length];
    ///         uint8_t     random_padding_data[pad_to_length];
    ///     };
    ///     uint8_t     ascon128_encrypted_datas_auth_tag[16];
    /// };
    /// ```
    pub data: Vec<u8>,
    /// Contains Ed25519 signature of `data` field content.
    pub signature: Vec<u8>,
}

impl Token {
    /// Parse and verify raw token bytes' authenticity.
    /// If `omit_timestamp_check` is set to `true`, expiration won't be checked.
    pub fn parse<T>(
        token: T,
        key: &[u8; SECRET_KEY_LENGTH],
        omit_timestamp_check: bool,
    ) -> Result<Self, AuthError>
    where
        T: AsRef<[u8]>,
    {
        let token = token.as_ref();

        // if token's length is lower than 196, fail for safety issues (prevent buffer overflow)
        if token.len() < 196 {
            return Err(AuthError::InvalidTokenBytes);
        }

        // data length is token length - ed25519 signature length
        let data_length = token.len() - SIGNATURE_LENGTH;

        // extract data field
        let data = token[..data_length].to_vec();

        // first 8 bytes is expiration timestamp
        let expires = u64::from_le_bytes(
            data[..8]
                .try_into()
                .map_err(|_| AuthError::InvalidTokenBytes)?,
        );

        // last 64 bytes is ed25519 signature
        let signature = token[data_length..(data_length + SIGNATURE_LENGTH)].to_vec();

        // construct token and verify its authenticity
        let token = Self {
            expires,
            data,
            signature,
        };
        token.verify(key, omit_timestamp_check)?;

        Ok(token)
    }

    /// Parse and verify authenticity of hex-encoded token.
    /// If `omit_timestamp_check` is set to `true`, expiration won't be checked.
    pub fn parse_hex<T>(
        token: T,
        key: &[u8; SECRET_KEY_LENGTH],
        omit_timestamp_check: bool,
    ) -> Result<Self, AuthError>
    where
        T: AsRef<[u8]>,
    {
        Self::parse(
            hex::decode(token).map_err(|_| AuthError::InvalidTokenBytes)?,
            key,
            omit_timestamp_check,
        )
    }

    /// Create new token containing login `credential` and its `duration` in seconds (expiry date is set to `currentTime()` + `duration`).
    ///
    /// Final token length can be padded to specific amount of bytes (parameter `pad_length`).
    /// If padding length is lower than raw token length, padding will not occur and the only random data in that token is going to be ascon128 nonce.
    ///
    /// Example:
    /// ```
    /// use challauth::Token;
    /// use rand_core::OsRng;
    ///
    /// let key: [u8; 32] = [0u8; 32];
    /// let duration = (30 * 24 * 60 * 60) as u64;
    ///
    /// let mut rand = OsRng;
    /// let token = Token::new("user-id-to-be-stored", duration, 256, &key, &mut rand).unwrap();
    /// ```
    pub fn new<T, U>(
        credential: T,
        duration: u64,
        pad_length: usize,
        key: &[u8; SECRET_KEY_LENGTH],
        rand: &mut U,
    ) -> Result<Self, AuthError>
    where
        T: AsRef<[u8]>,
        U: TryRngCore,
    {
        let credential = credential.as_ref();

        // Get credential length
        let creds_length = credential.len();

        // Construct cipher data content
        let mut data: Vec<u8> = vec![];

        // Append credential length as 8 byte integer (uint64_t)
        data.extend(creds_length.to_le_bytes() as [u8; 8]);

        // Append credential's bytes
        data.extend(credential);

        // Calculate amount of bytes to be padded
        let pad: i64 = pad_length as i64
            - creds_length as i64           // Credential length
            - SIGNATURE_LENGTH as i64       // Signature length
            - 8                             // Timestamp field length
            - 8                             // Credential field length
            - 16                            // Nonce length
            - 16; // Auth tag length

        // If pad is greater than 0, generate random bytes there to fill token data
        if pad > 0 {
            data.extend(vec![0u8; pad as usize]);
            rand.try_fill_bytes(&mut data[8 + creds_length..])
                .map_err(|_| AuthError::Other("Random data generation failed".to_string()))?;
        }

        // Construct ascon128 key and random nonce
        let ascon_key = AsconAead128Key::from_slice(&key[..16]);
        let mut nonce = [0u8; 16];
        rand.try_fill_bytes(&mut nonce)
            .map_err(|_| AuthError::Other("Nonce generation failure".to_string()))?;
        let nonce = AsconAead128Nonce::from_slice(&nonce);
        let cipher = AsconAead128::new(ascon_key);

        // Encrypt credential
        let credential = cipher
            .encrypt(nonce, data.as_slice())
            .map_err(|_| AuthError::EncryptionError)?;

        // Get token expiration date (time() + duration)
        let expires = util::get_time()? + duration;
        let expires_le: [u8; 8] = expires.to_le_bytes();

        // Create data field
        let mut data = Vec::<u8>::new();
        // Append 8 byte integer of expiration timestamp, nonce and encrypted credential
        data.extend(expires_le);
        data.extend(nonce);
        data.extend(credential);

        // Construct Token struct and sign data
        Self::sign(&data, expires, key)
    }

    /// Create token from already generated and encrypted token's `data`.
    pub fn sign<T>(data: T, expires: u64, key: &[u8; SECRET_KEY_LENGTH]) -> Result<Self, AuthError>
    where
        T: AsRef<[u8]>,
    {
        let data = data.as_ref().to_vec();

        // Sign data with Ed25519
        let mut key = SigningKey::from_bytes(key);
        let signature = key.sign(&data).to_vec();

        // Return Token struct
        Ok(Self {
            expires,
            data,
            signature,
        })
    }

    /// Verify authenticity of token's signature and check for its expiration (only when `omit_timestamp_check` is set to `false`).
    pub fn verify(
        &self,
        key: &[u8; SECRET_KEY_LENGTH],
        omit_timestamp_check: bool,
    ) -> Result<(), AuthError> {
        // Check timestamp if chosen to
        if !omit_timestamp_check && util::get_time()? >= self.expires {
            return Err(AuthError::TokenExpired);
        }

        // Verify signature of data field
        let key = SigningKey::from_bytes(key);
        let signature =
            Signature::from_slice(&self.signature).map_err(|_| AuthError::InvalidSignature)?;

        key.verify(&self.data, &signature)
            .map_err(|_| AuthError::InvalidSignature)
    }

    /// Decrypt credential stored by the token.
    pub fn credential(&self, key: &[u8; SECRET_KEY_LENGTH]) -> Result<Vec<u8>, AuthError> {
        // Slice data to obtain nonce and encrypted credential
        let nonce = &self.data[8..24];
        let data = &self.data[24..];

        // Set up Ascon128
        let key = AsconAead128Key::from_slice(&key[..16]);
        let nonce = AsconAead128Nonce::from_slice(nonce);
        let cipher = AsconAead128::new(key);

        // Decrypt credential
        let decrypted = cipher
            .decrypt(nonce, data)
            .map_err(|_| AuthError::InvalidTokenBytes)?;

        // Get credential length (first 8 bytes are uint64_t of its length)
        let credential_length = u64::from_le_bytes(
            decrypted[..8]
                .try_into()
                .map_err(|_| AuthError::InvalidTokenBytes)?,
        ) as usize;

        // Slice decrypted data from 9th byte until credential_length (rest of decrypted data is random content)
        Ok(decrypted[8..credential_length + 8].to_vec())
    }

    /// Decrypt credential stored by the token and decode it to `UTF-8`.
    pub fn credential_utf8(&self, key: &[u8; SECRET_KEY_LENGTH]) -> Result<String, AuthError> {
        Ok(String::from_utf8(self.credential(key)?)
            .map_err(|err| AuthError::Other(err.to_string()))?)
    }

    /// Encode token to raw format
    pub fn encode(&self) -> Vec<u8> {
        let mut out: Vec<u8> = vec![];
        out.extend(&self.data);
        out.extend(&self.signature);

        out
    }

    /// Encode token to hex format
    pub fn encode_to_hex(&self) -> String {
        hex::encode(self.encode())
    }
}

impl Display for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

/// Token verification and creation utility (see `Token` for more information).
/// ```
/// use challauth::{TokenFactory, TEST_TOKEN};
/// use rand_core::OsRng;
///
/// let key: [u8; 32] = [
///    78, 4, 250, 3, 54, 126, 87, 233, 200, 189, 67, 78, 34, 134, 178, 45,
///    78, 4, 250, 3, 54, 126, 87, 233, 200, 189, 67, 78, 34, 134, 178, 90
/// ];
///
/// let token_factory = TokenFactory::new(&key, 30 * 24 * 60 * 60, 256, OsRng).unwrap();
/// assert_eq!(token_factory.verify(&TEST_TOKEN, true).unwrap(), "my-credential");
///
/// let new_token = token_factory.generate("my-second-credential").unwrap();
/// assert_eq!(token_factory.verify(&new_token, false).unwrap(), "my-second-credential");
/// ```
pub struct TokenFactory<U>
where
    U: TryRngCore + Copy,
{
    pub key: [u8; SECRET_KEY_LENGTH],
    pub default_duration: u64,
    pub pad_to_length: usize,
    pub rand: U,
}

impl<U> TokenFactory<U>
where
    U: TryRngCore + Copy,
{
    /// Create new token factory.
    pub fn new<T>(
        key: T,
        default_duration: u64,
        pad_to_length: usize,
        rand: U,
    ) -> Result<Self, AuthError>
    where
        T: AsRef<[u8]>,
    {
        let key: [u8; SECRET_KEY_LENGTH] =
            key.as_ref().try_into().map_err(|_| AuthError::InvalidKey)?;

        Ok(TokenFactory {
            key,
            default_duration,
            pad_to_length,
            rand,
        })
    }

    /// Verify hex-encoded challauth token and decrypt utf8 credential stored by it.
    pub fn verify<T>(&self, token_hex: T, omit_timestamp_check: bool) -> Result<String, AuthError>
    where
        T: AsRef<[u8]>,
    {
        let token = Token::parse_hex(token_hex, &self.key, omit_timestamp_check)?;

        token.credential_utf8(&self.key)
    }

    /// Generate new hex-encoded token and override default duration
    pub fn generate_and_override_duration<T>(
        &self,
        credential: T,
        duration: u64,
    ) -> Result<String, AuthError>
    where
        T: AsRef<[u8]>,
    {
        let mut rand = self.rand;

        let token = Token::new(
            credential,
            duration,
            self.pad_to_length,
            &self.key,
            &mut rand,
        )?;
        Ok(token.encode_to_hex())
    }

    /// Generate new hex-encoded token with default duration
    pub fn generate<T>(&self, credential: T) -> Result<String, AuthError>
    where
        T: AsRef<[u8]>,
    {
        let mut rand = self.rand;

        let token = Token::new(
            credential,
            self.default_duration,
            self.pad_to_length,
            &self.key,
            &mut rand,
        )?;
        Ok(token.encode_to_hex())
    }
}
