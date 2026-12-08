//! Removes credentials from text before it reaches a log, span, metric, or exporter (ADR-0007).
//!
//! The redactor is `azuniverse_trace::Redactor` (ADR-0083 Track K). It masks configured account
//! keys in their raw, Base64 and percent-encoded forms, the values of credential names such as
//! `sig`, `token` and `popreceipt` (also when the name is percent-encoded), and the credential
//! after a `SharedKey`, `SharedKeyLite` or `Bearer` scheme, with `REDACTED`.

pub use azuniverse_trace::Redactor;
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef+/";

    fn redactor() -> Redactor {
        Redactor::new([KEY])
    }

    #[test]
    fn masks_sas_signatures_and_keeps_other_parameters() {
        let query = "sv=2023-11-03&se=2030-01-01T00%3A00%3A00Z&sp=r&sig=ab%2Bc%2F%3D&comp=list";
        assert_eq!(
            redactor().text(query),
            "sv=2023-11-03&se=2030-01-01T00%3A00%3A00Z&sp=r&sig=REDACTED&comp=list"
        );
        assert_eq!(redactor().text("SIG=abc"), "SIG=REDACTED");
        assert_eq!(
            redactor().text("design=abc&sig="),
            "design=abc&sig=REDACTED"
        );
    }

    #[test]
    fn masks_queue_pop_receipts_without_hiding_visibility_timeouts() {
        for name in ["popreceipt", "PopReceipt", "pop%72eceipt"] {
            assert_eq!(
                redactor().query(&format!("{name}=cG9w%2B%2F%3D&visibilitytimeout=30")),
                format!("{name}=REDACTED&visibilitytimeout=30")
            );
        }
    }

    #[test]
    fn credential_privacy_regression_masks_cpk_assignments_and_headers() {
        for separator in ["=", ": ", ":\t"] {
            let input = format!("x-ms-encryption-key{separator}synthetic-cpk-value");
            assert_eq!(
                redactor().text(&input),
                format!("x-ms-encryption-key{separator}REDACTED")
            );
        }
        assert_eq!(
            redactor().text("x-ms-encryption-key-sha256=public-digest"),
            "x-ms-encryption-key-sha256=public-digest"
        );
    }

    #[test]
    fn masks_account_keys_in_every_encoding() {
        let encoded = STANDARD.encode(KEY);
        let percent = utf8_percent_encode(&encoded, NON_ALPHANUMERIC).to_string();
        let text = redactor().text(&format!("key {encoded} and {percent}"));
        assert!(
            !text.contains(&encoded) && !text.contains(&percent),
            "{text}"
        );
        assert_eq!(text, "key REDACTED and REDACTED");
    }

    #[test]
    fn debugging_the_redactor_does_not_expose_configured_keys() {
        let encoded = STANDARD.encode(KEY);
        let percent = utf8_percent_encode(&encoded, NON_ALPHANUMERIC).to_string();
        let debug = format!("{:?}", redactor());
        assert!(!debug.contains(&encoded) && !debug.contains(&percent));
    }

    #[test]
    fn masks_authorization_credentials() {
        assert_eq!(
            redactor().text("Authorization: SharedKey devstoreaccount1:c2lnbmF0dXJl rest"),
            "Authorization: SharedKey REDACTED rest"
        );
        assert_eq!(
            redactor().text("bearer eyJhbGci.payload.sig"),
            "bearer REDACTED"
        );
        assert_eq!(
            redactor().text("copy https://x/y?sv=1&sig=abc&sr=b"),
            "copy https://x/y?sv=1&sig=REDACTED&sr=b"
        );
    }

    /// Inputs that `azuniverse-trace` 0.1.0 or 0.2.0 left partly unmasked (ADR-0083 Tracks H
    /// and K). From 0.2.1 a credential chained inside a masked value is masked with it.
    #[test]
    fn credentials_shared_redactors_leaked_stay_masked() {
        let redactor = Redactor::new([&b""[..]]).masking(["cachebust"]);
        for (input, expected) in [
            (
                "Authorization: SharedKey <SECRET",
                "Authorization: SharedKey REDACTED",
            ),
            ("bearer\tSharedKey SECRET", "bearer\tREDACTED"),
            ("SharedKey acct:SECRET>rest", "SharedKey REDACTED"),
            ("Bearer SECRET&x=1", "Bearer REDACTED"),
            ("%token=SECRET", "%token=REDACTED"),
            ("%access_token:SECRET", "%access_token:REDACTED"),
            ("accountkey= :-SharedKeyLite SECRET", "accountkey= REDACTED"),
            ("sig\t=cachebust:\tSECRET", "sig\t=REDACTED"),
            ("pop%72eceipt=%bearer SECRET", "pop%72eceipt=REDACTED"),
        ] {
            assert_eq!(redactor.text(input), expected, "{input:?}");
            assert!(!redactor.query(input).contains("SECRET"), "{input:?}");
        }
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        assert_eq!(
            redactor().text("GET comp=list /devstoreaccount1/c"),
            "GET comp=list /devstoreaccount1/c"
        );
        assert_eq!(Redactor::new([&b""[..]]).text("abc"), "abc");
    }

    #[test]
    fn listed_query_parameters_are_masked_like_sig() {
        let redactor = Redactor::new([&b""[..]]).masking(["CacheBust"]);
        assert_eq!(
            redactor.text("comp=list&cachebust=VALUE&x=1"),
            "comp=list&cachebust=REDACTED&x=1"
        );
        assert_eq!(
            redactor.query("comp=list&cache%62ust=VALUE"),
            "comp=list&cache%62ust=REDACTED"
        );
        assert_eq!(
            Redactor::new([&b""[..]]).text("cachebust=VALUE"),
            "cachebust=VALUE",
            "without the list nothing is masked"
        );
    }
}
