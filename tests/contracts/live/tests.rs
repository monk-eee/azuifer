use super::*;
use crate::contracts::{Cassette, reviewed_sas};

#[test]
fn live_drift_is_reported_even_when_both_services_change_together() -> Result<()> {
    let baseline = reviewed_sas()?;
    let actual = |drift| {
        let mut observed = serde_json::to_value(&baseline)?;
        if drift {
            observed["exchanges"][1]["content_length"] = serde_json::json!(99);
        }
        Cassette::load(&serde_json::to_vec(&observed)?)
    };
    for (azure, local) in [(true, false), (false, true), (true, true)] {
        let error = check_drift(&baseline, actual(azure), actual(local), Cassette::compare)
            .expect_err("a mismatch on either side must fail");
        let message = format!("{error:#}");
        assert_eq!(
            message.contains("Azure drift against the reviewed cassette"),
            azure
        );
        assert_eq!(
            message.contains("Azuifer drift against the reviewed cassette"),
            local
        );
        assert!(message.contains("Range:"));
    }
    Ok(())
}

#[test]
fn live_target_inputs_do_not_allow_urls_or_command_arguments() {
    assert!(valid_account("account123"));
    assert!(!valid_account("example.com"));
    assert!(!valid_account("--debug"));
    assert!(!valid_account("account?sig=secret"));
    assert!(valid_resource_group("dev-test_01"));
    assert!(!valid_resource_group("--help"));
    assert!(!valid_resource_group("dev&echo"));
}
