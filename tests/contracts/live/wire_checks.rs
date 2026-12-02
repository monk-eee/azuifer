use super::{Record, Source, run_live, save_azure, wire};
use anyhow::Result;

fn live_wire(case: wire::Case) -> Result<()> {
    run_live(
        case.service(),
        || wire::reviewed(case),
        |client, _, endpoint, bearer| wire::observe(client, endpoint, bearer, Source::Azure, case),
        || wire::local(case),
        wire::Cassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::Wire(azure))
        },
    )
}

fn capture_hns(case: wire::Case) -> Result<()> {
    match std::env::var_os(super::CAPTURE) {
        Some(flag) if flag == "1" => {
            super::dfs_checks::with_azure_hns(|_, client, _, blob, dfs, bearer| {
                let azure = wire::observe_hns(client, blob, dfs, bearer, Source::Azure, case)?;
                azure.validate()?;
                save_azure(Record::Wire(&azure))
            })
        }
        _ => anyhow::bail!("set AZUIFER_CONTRACT_CAPTURE=1 to capture this case"),
    }
}

macro_rules! register_live_checks {
    ($run:ident, $reason:literal; $($case:ident: $replay:ident, $live:ident;)+) => {
        $(
            #[test]
            #[ignore = $reason]
            fn $live() -> Result<()> {
                $run(wire::Case::$case)
            }
        )+
    };
}

wire::wire_case_tests!(register_live_checks, live_wire, capture_hns);
