use std::{error::Error, thread::sleep, time::Duration};

use rand_core::OsRng;

use crate::{AuthError, Token, TokenFactory, auth, TEST_TOKEN};

const TEST_CHALLENGE: &'static str =    "7e19777bac71296190ae077e1cec601a84a1808e9e176a7a4e0486f35d7ab0802e7abbad422c52ecfeecaa072abceb4a2d24e4e06881276ef3f899bf89ca2a45bc01aae2b9fe7384d3ecc27b7bd9d4ddfcdad8518c1d0ef4f7389ea4da1c3718777d";
const TEST_VERIFIER: &'static str =     "$argon2id$v=19$m=19456,t=2,p=1$bXktcmFuZG9tLXN1cGVyLXNlY3JldC1zYWx0$DbxoIv/2qI1PXUDHgybC0xUk/EEO9nFaEjJAXf8OKxQ";
const TEST_REPONSE: &'static str =      "87b696f99bdc7c41ab588c61570bc01c552f84cceaefe085fd6a923b7973308d";
const TOKEN_SECRET: [u8; 32] =          [
    78, 4, 250, 3, 54, 126, 87, 233, 200, 189, 67, 78, 34, 134, 178, 45, 78, 4, 250, 3, 54, 126,
    87, 233, 200, 189, 67, 78, 34, 134, 178, 90,
];

#[test]
fn token_generation() -> Result<(), Box<dyn Error>> {
    let token = Token::new(
        "my-credential",
        30 * 24 * 60 * 60,
        256,
        &TOKEN_SECRET,
        &mut OsRng,
    )?;
    let hex = token.encode_to_hex();
    println!("Token (hex):\t{}", &hex);
    println!("Length (raw):\t{}", hex.len() / 2);

    assert_eq!(token.credential_utf8(&TOKEN_SECRET)?, "my-credential");

    Ok(())
}

#[test]
fn token_parsing_and_verification() -> Result<(), Box<dyn Error>> {
    let token = Token::parse_hex(&TEST_TOKEN, &TOKEN_SECRET, true)?;

    assert_eq!(token.credential_utf8(&TOKEN_SECRET)?, "my-credential");

    let token_invalid = TEST_TOKEN.replace("7", "b");
    match Token::parse_hex(&token_invalid, &TOKEN_SECRET, true).unwrap_err() {
        AuthError::InvalidSignature => (),
        e => panic!("{e}"),
    };

    Ok(())
}

#[test]
fn token_timestamp_test() -> Result<(), Box<dyn Error>> {
    let token = Token::new("my-credential", 0, 256, &TOKEN_SECRET, &mut OsRng)?;
    sleep(Duration::from_secs(2));

    match token.verify(&TOKEN_SECRET, false).unwrap_err() {
        AuthError::TokenExpired => Ok(()),
        e => panic!("{e}"),
    }
}

#[test]
fn token_factory_test() -> Result<(), Box<dyn Error>> {
    let mut rand = OsRng;
    let mut factory = TokenFactory::new(&TOKEN_SECRET, 30 * 24 * 60 * 60, 256, &mut rand)?;

    assert_eq!(factory.verify(&TEST_TOKEN, true)?, "my-credential");

    let token = factory.generate("my-second-credential")?;
    assert_eq!(factory.verify(&token, false)?, "my-second-credential");

    Ok(())
}

#[test]
fn challenge_verification_test() -> Result<(), Box<dyn Error>> {
    let mut rand = OsRng;
    let challenge = auth::generate_challenge(&mut rand)?;
    let verifier = TEST_VERIFIER;
    let response = auth::calculate_response(&challenge, &verifier)?;

    println!("v: {verifier}\nc: {challenge}\nr: {response}");

    auth::verify(&response, &challenge, &verifier)?;

    Ok(())
}

#[test]
fn pregenerated_challenge_verification_test() {
    auth::verify(&TEST_REPONSE, &TEST_CHALLENGE, &TEST_VERIFIER).unwrap();
}