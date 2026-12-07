//! RS256 bearer-token verification over `azuniverse-identity` (ADR-0011, ADR-0083 Track F).
//!
//! The crate splits the compact JWS, reads the JWKS, verifies the signature and checks
//! the issuer, audience and time window. Azuifer pins it to RS256, so `none`, HMAC,
//! ES256 and P-256 keys can be selected neither by a token nor by a key set, and maps
//! its refusals back to Azuifer's diagnostic wording.

use azuniverse_identity::{
    AllowedAlgorithms, ConfigError, JwtError, ValidationMode, Validator, ValidatorConfig,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::sync::Arc;

pub use azuniverse_identity::{KeySet, Rejected as Refusal};

/// Entra signs Azure Storage access tokens with RS256 only.
const ALGORITHMS: AllowedAlgorithms = AllowedAlgorithms::rs256_only();

/// `Validator::new` refuses a `jwks` validator without a key, but a remote JWKS
/// arrives after startup. The validator is built with this key, then emptied.
const PLACEHOLDER: &[u8] = br#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#;

/// Reads the RSA signature keys of a JWKS document. Other key types and encryption
/// keys are skipped; a document without a usable key is an error.
pub fn parse_jwks(document: &[u8]) -> Result<KeySet, &'static str> {
    KeySet::from_jwks_with_algorithms(document, ALGORITHMS).map_err(|error| match error {
        JwtError::NoUsableKeys => "the JWKS contains no RSA signature key",
        JwtError::InvalidKeyMaterial => key_material_reason(document),
        other => other.reason(),
    })
}

/// The crate reports both refusals of an RSA key as invalid material; name the
/// first refused key's problem as Azuifer always has.
fn key_material_reason(document: &[u8]) -> &'static str {
    let set: serde_json::Value = serde_json::from_slice(document).unwrap_or_default();
    let signing_rsa = set["keys"].as_array().into_iter().flatten().filter(|key| {
        key["kty"] == "RSA" && key["use"].as_str().is_none_or(|usage| usage == "sig")
    });
    for key in signing_rsa {
        let (Some(n), Some(e)) = (key["n"].as_str(), key["e"].as_str()) else {
            return "an RSA key in the JWKS lacks `n` or `e`";
        };
        if URL_SAFE_NO_PAD.decode(n).is_err() || URL_SAFE_NO_PAD.decode(e).is_err() {
            break;
        }
    }
    "an RSA key in the JWKS is not base64url"
}

/// A validator for `basic` (claims only) or RS256 `jwks` mode. A `jwks` validator
/// starts without keys; install them with [`Validator::replace_keys`].
pub fn validator(jwks: bool, issuers: &[String]) -> Result<Validator, &'static str> {
    let config = ValidatorConfig {
        mode: if jwks {
            ValidationMode::Jwks
        } else {
            ValidationMode::Basic
        },
        issuers: issuers.to_vec(),
        allowed_algorithms: ALGORITHMS,
        ..ValidatorConfig::default()
    };
    let keys = if jwks {
        parse_jwks(PLACEHOLDER)?
    } else {
        KeySet::default()
    };
    // Validation always passes the request's instant, so this clock is never read.
    let validator =
        Validator::new(config, keys, Arc::new(azuniverse_clock::SystemClock)).map_err(|error| {
            match error {
                ConfigError::JwksRequiresIssuer => "--oauth jwks requires --oauth-issuer",
                _ => "the JWKS contains no RSA signature key",
            }
        })?;
    validator.replace_keys(KeySet::default());
    Ok(validator)
}

/// Azuifer's wording for a refused token.
pub fn reason(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::Jwt(JwtError::UnsupportedAlgorithm) => "the token is not signed with RS256",
        other => other.reason(),
    }
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_helpers {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::{
        rand::SystemRandom,
        signature::{RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents},
    };

    // A throwaway 2048-bit key used only by tests; it protects nothing. It is stored
    // as Base64 PKCS#8 DER so that secret scanners do not mistake it for a real key.
    const TEST_KEY: &str = include_str!("../../../tests/data/rs256-test-key.pk8.b64");

    pub fn test_key() -> RsaKeyPair {
        let der = base64::engine::general_purpose::STANDARD
            .decode(TEST_KEY.trim())
            .unwrap();
        RsaKeyPair::from_pkcs8(&der).unwrap()
    }

    pub fn jwks(kid: &str) -> String {
        let public = RsaPublicKeyComponents::<Vec<u8>>::from(test_key().public());
        format!(
            r#"{{"keys":[{{"kty":"RSA","use":"sig","kid":"{kid}","n":"{}","e":"{}"}}]}}"#,
            URL_SAFE_NO_PAD.encode(public.n),
            URL_SAFE_NO_PAD.encode(public.e),
        )
    }

    pub fn sign(header: &str, claims: &str) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let key = test_key();
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::{jwks, sign};
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const ISSUER: &str = "https://sts.windows.net/t/";
    const HEADER: &str = r#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#;
    const CLAIMS: &str =
        r#"{"iss":"https://sts.windows.net/t/","aud":["a","b"],"exp":2000000000,"oid":"o"}"#;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_900_000_000)
    }

    fn jwks_validator(keys: KeySet) -> Validator {
        let validator = validator(true, &[ISSUER.to_owned()]).unwrap();
        validator.replace_keys(keys);
        validator
    }

    /// The signature outcome of `token`; its claims are valid for every key set.
    fn verify(token: &str, keys: KeySet) -> Result<(), JwtError> {
        match jwks_validator(keys).validate_at_with(token, now(), |_| true) {
            Ok(_) => Ok(()),
            Err(Refusal::Jwt(error)) => Err(error),
            Err(other) => panic!("unexpected refusal: {other}"),
        }
    }

    #[test]
    fn rs256_signature_verifies_against_the_matching_key() {
        let token = sign(HEADER, CLAIMS);
        let principal = jwks_validator(parse_jwks(jwks("k1").as_bytes()).unwrap())
            .validate_at_with(&token, now(), |audience| audience == "b")
            .unwrap();
        assert_eq!(principal.oid.as_deref(), Some("o"));
    }

    #[test]
    fn a_tampered_payload_or_foreign_key_is_rejected() {
        let token = sign(HEADER, CLAIMS);
        let (head, rest) = token.split_once('.').unwrap();
        let (_, signature) = rest.split_once('.').unwrap();
        let forged = format!(
            "{head}.{}.{signature}",
            URL_SAFE_NO_PAD.encode(CLAIMS.replace("\"o\"", "\"admin\""))
        );
        let keys = || parse_jwks(jwks("k1").as_bytes()).unwrap();
        assert_eq!(verify(&forged, keys()), Err(JwtError::BadSignature));
        let other = parse_jwks(jwks("other").as_bytes()).unwrap();
        assert_eq!(verify(&token, other), Err(JwtError::UnknownKey));
    }

    #[test]
    fn only_rs256_is_accepted_and_named_in_the_refusal() {
        for alg in ["none", "HS256", "RS384", "ES256"] {
            let token = sign(&format!(r#"{{"alg":"{alg}","kid":"k1"}}"#), CLAIMS);
            let keys = parse_jwks(jwks("k1").as_bytes()).unwrap();
            assert_eq!(
                verify(&token, keys),
                Err(JwtError::UnsupportedAlgorithm),
                "{alg}"
            );
        }
        assert_eq!(
            reason(Refusal::Jwt(JwtError::UnsupportedAlgorithm)),
            "the token is not signed with RS256"
        );
    }

    #[test]
    fn a_token_without_kid_tries_every_key() {
        let token = sign(r#"{"alg":"RS256"}"#, CLAIMS);
        let keys = parse_jwks(jwks("anything").as_bytes()).unwrap();
        assert_eq!(verify(&token, keys), Ok(()));
    }

    #[test]
    fn a_validator_without_installed_keys_knows_no_key() {
        let token = sign(HEADER, CLAIMS);
        assert_eq!(verify(&token, KeySet::default()), Err(JwtError::UnknownKey));
    }

    #[test]
    fn malformed_tokens_do_not_parse() {
        let basic = validator(false, &[]).unwrap();
        for token in [
            "",
            "a.b",
            "a.b.c.d",
            "!!.!!.!!",
            &"x".repeat(azuniverse_identity::MAX_TOKEN_BYTES + 1),
        ] {
            assert_eq!(
                basic.validate_at_with(token, now(), |_| true).err(),
                Some(Refusal::Jwt(JwtError::Malformed)),
                "{token:.20}"
            );
        }
        let not_json = URL_SAFE_NO_PAD.encode("nope");
        assert!(
            basic
                .validate_at_with(&format!("{not_json}.{not_json}."), now(), |_| true)
                .is_err()
        );
    }

    #[test]
    fn jwks_keeps_only_rsa_signature_keys_with_azuifer_wording() {
        for (document, reason) in [
            (
                r#"{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"},
                    {"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"}]}"#,
                "the JWKS contains no RSA signature key",
            ),
            (r#"{"keys":[]}"#, "the JWKS contains no RSA signature key"),
            ("{}", "invalid JWKS document"),
            (
                r#"{"keys":[{"kty":"RSA","n":"AQAB"}]}"#,
                "an RSA key in the JWKS lacks `n` or `e`",
            ),
            (
                r#"{"keys":[{"kty":"RSA","use":"sig","n":"!","e":"AQAB"}]}"#,
                "an RSA key in the JWKS is not base64url",
            ),
            (
                r#"{"keys":[{"kty":"RSA","n":"!","e":"AQAB"},{"kty":"RSA","n":"AQAB"}]}"#,
                "an RSA key in the JWKS is not base64url",
            ),
            (
                r#"{"keys":[{"kty":"RSA","use":"enc"},{"kty":"RSA","n":"AQAB","e":null}]}"#,
                "an RSA key in the JWKS lacks `n` or `e`",
            ),
        ] {
            assert_eq!(
                parse_jwks(document.as_bytes()).err(),
                Some(reason),
                "{document}"
            );
        }
    }

    /// A well-formed P-256 key is not a trust anchor and ES256 is refused even when
    /// the JWKS publishes the signing key, although `azuniverse-identity` accepts
    /// both by default (ADR-0083 Track F).
    #[test]
    fn a_valid_p256_key_never_verifies_an_es256_token() {
        use ring::{
            rand::SystemRandom,
            signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
        };
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let point = key.public_key().as_ref();
        let ec = format!(
            r#"{{"kty":"EC","crv":"P-256","use":"sig","kid":"ec","x":"{}","y":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(&point[1..33]),
            URL_SAFE_NO_PAD.encode(&point[33..65])
        );
        assert_eq!(
            parse_jwks(format!(r#"{{"keys":[{ec}]}}"#).as_bytes()).err(),
            Some("the JWKS contains no RSA signature key")
        );
        let rsa = jwks("k1");
        let mixed = rsa.replacen("]}", &format!(",{ec}]}}"), 1);
        let keys = || parse_jwks(mixed.as_bytes()).unwrap();
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"ec"}"#),
            URL_SAFE_NO_PAD.encode(CLAIMS)
        );
        let signature = key.sign(&rng, input.as_bytes()).unwrap();
        let es256 = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
        assert_eq!(verify(&es256, keys()), Err(JwtError::UnsupportedAlgorithm));
        // A key set installed later is filtered the same way.
        let all = KeySet::from_jwks(mixed.as_bytes()).unwrap();
        assert_eq!(verify(&es256, all), Err(JwtError::UnsupportedAlgorithm));
        let relabelled = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"ec"}"#),
            es256.split_once('.').unwrap().1
        );
        assert_eq!(verify(&relabelled, keys()), Err(JwtError::UnknownKey));
    }

    #[test]
    fn hostile_tokens_and_key_sets_are_answered_without_panic() {
        let keyed = jwks_validator(parse_jwks(jwks("k").as_bytes()).unwrap());
        let token = sign(
            r#"{"alg":"RS256","kid":"k"}"#,
            r#"{"aud":["a"],"exp":1e30,"roles":["r"]}"#,
        );
        crate::hostile_sweep::sweep(&[token.as_str()], (".", "="), move |text| {
            let _ = keyed.validate_at_with(text, now(), |_| true);
        });
        let document = jwks("k");
        crate::hostile_sweep::sweep(&[document.as_str()], ("[", "]"), |text| {
            let _ = parse_jwks(text.as_bytes());
        });
        let nested = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
        let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"aud":{nested}}}"#));
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
        let basic = validator(false, &[]).unwrap();
        assert!(
            basic
                .validate_at_with(&format!("{header}.{claims}.AAAA"), now(), |_| true)
                .is_err()
        );
        assert!(parse_jwks(format!(r#"{{"keys":{nested}}}"#).as_bytes()).is_err());
    }
}
