//! FileREST credential edge cases that must be refused as `AuthenticationFailed` (403)
//! before any operation runs.

use super::*;

const EXPIRY: &str = "2099-01-01T00:00:00Z";

fn refused(emulator: &Emulator, target: &str, headers: &[(&str, &str)]) {
    let mut all = vec![("x-ms-version", VERSION)];
    all.extend_from_slice(headers);
    let reply = emulator.send_raw("GET", target, &all);
    assert_eq!(reply.status, 403, "{target} {headers:?}: {}", reply.text());
    expect_error(reply, 403, "AuthenticationFailed");
}

#[test]
fn malformed_or_contradictory_sas_credentials_are_refused() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "docs");
    let base =
        format!("/{ACCOUNT}/docs?restype=directory&comp=list&sv={VERSION}&sr=s&sp=r&se={EXPIRY}");

    // A correctly signed SAS works; the same token with a delegation-only field does not,
    // because `sduoid` and `skdutid` only mean something to a delegated SAS.
    let sas = service_sas("rl", EXPIRY, "docs", "");
    let valid = format!("/{ACCOUNT}/docs?restype=directory&comp=list&{sas}");
    expect(
        emulator.send_raw("GET", &valid, &[("x-ms-version", VERSION)]),
        200,
    );
    for stray in ["sduoid=u", "skdutid=t"] {
        refused(&emulator, &format!("{valid}&{stray}"), &[]);
    }
    // A user-delegation SAS is bound to a bearer token; one the server cannot validate fails.
    refused(
        &emulator,
        &format!("{base}&skoid=11111111-2222-3333-4444-555555555555&sduoid=u&sig=AAAA"),
        &[("authorization", "Bearer not-a-token")],
    );
    // A delegated SAS is a service SAS: account-SAS scoping fields are refused.
    for account_field in ["ss=f", "srt=sco"] {
        refused(
            &emulator,
            &format!("{base}&skoid=11111111-2222-3333-4444-555555555555&{account_field}&sig=AAAA"),
            &[],
        );
    }
    // A SAS naming a stored policy the share does not have.
    refused(&emulator, &format!("{base}&si=missing&sig=AAAA"), &[]);
}

#[test]
fn a_shared_key_request_with_no_date_at_all_is_refused() {
    let emulator = Emulator::start(None, &[]);
    refused(
        &emulator,
        &format!("/{ACCOUNT}?comp=list"),
        &[("authorization", &format!("SharedKey {ACCOUNT}:AAAA"))],
    );
}
