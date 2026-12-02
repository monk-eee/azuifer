use super::{
    Cassette, Service, Source, account, batch, catalog, delegation, dfs_live, flat_blob, mutations,
    observe_blob, observe_local, query, queue_messages, request_errors, reviewed_sas, sas_reads,
    service_reads, table_entities, wire, with_local,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{ErrorKind, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use uuid::Uuid;

const SUBSCRIPTION: &str = "AZUIFER_LIVE_STORAGE_SUBSCRIPTION";
const RESOURCE_GROUP: &str = "AZUIFER_LIVE_STORAGE_RESOURCE_GROUP";
const ACCOUNT: &str = "AZUIFER_LIVE_STORAGE_ACCOUNT";
const SECOND_ACCOUNT: &str = "AZUIFER_LIVE_STORAGE_ACCOUNT2";
const OPT_IN_TAG: &str = "azuifer-contract-tests";
const CAPTURE: &str = "AZUIFER_CONTRACT_CAPTURE";

struct LiveTarget {
    subscription: String,
    resource_group: String,
    account: String,
}

impl LiveTarget {
    fn configured() -> Result<Self> {
        let required = |name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .with_context(|| format!("{name} must select a dedicated Azure test target"))
        };
        let subscription = Uuid::parse_str(&required(SUBSCRIPTION)?)
            .map_err(|_| anyhow!("{SUBSCRIPTION} must be a subscription UUID"))?
            .hyphenated()
            .to_string();
        let resource_group = required(RESOURCE_GROUP)?;
        let account = required(ACCOUNT)?;
        ensure!(
            valid_resource_group(&resource_group),
            "{RESOURCE_GROUP} is not a supported resource group name"
        );
        ensure!(
            valid_account(&account),
            "{ACCOUNT} must be a public Azure Storage account name"
        );
        Ok(Self {
            subscription,
            resource_group,
            account,
        })
    }

    fn verified_endpoint(&self, service: Service) -> Result<Url> {
        let raw = az(
            &[
                "storage",
                "account",
                "show",
                "--subscription",
                &self.subscription,
                "--resource-group",
                &self.resource_group,
                "--name",
                &self.account,
            ],
            "verify dedicated storage account",
        )?;
        let info: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|_| anyhow!("Azure CLI returned invalid storage account metadata"))?;
        let service = service.name();
        let endpoint = format!("https://{}.{service}.core.windows.net/", self.account);
        ensure!(
            info["tags"][OPT_IN_TAG].as_str() == Some("true"),
            "the selected account is not tagged {OPT_IN_TAG}=true"
        );
        ensure!(
            info["primaryEndpoints"][service].as_str() == Some(endpoint.as_str()),
            "the selected account does not use a public Azure {service} HTTPS endpoint"
        );
        Ok(Url::parse(&endpoint)?)
    }

    fn verified_hns_endpoints(&self) -> Result<(Url, Url)> {
        let raw = az(
            &[
                "storage",
                "account",
                "show",
                "--subscription",
                &self.subscription,
                "--resource-group",
                &self.resource_group,
                "--name",
                &self.account,
            ],
            "verify dedicated HNS storage account",
        )?;
        let info: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|_| anyhow!("Azure CLI returned invalid storage account metadata"))?;
        ensure!(
            info["tags"][OPT_IN_TAG].as_str() == Some("true"),
            "the selected account is not tagged {OPT_IN_TAG}=true"
        );
        ensure!(
            info["isHnsEnabled"].as_bool() == Some(true),
            "the selected account does not have hierarchical namespace enabled"
        );
        let blob = format!("https://{}.blob.core.windows.net/", self.account);
        let dfs = format!("https://{}.dfs.core.windows.net/", self.account);
        ensure!(
            info["primaryEndpoints"]["blob"].as_str() == Some(blob.as_str())
                && info["primaryEndpoints"]["dfs"].as_str() == Some(dfs.as_str()),
            "the selected HNS account does not expose public Azure Blob and DFS HTTPS endpoints"
        );
        Ok((Url::parse(&blob)?, Url::parse(&dfs)?))
    }

    fn create_unlocked_immutability_policy(&self, container: &str) -> Result<String> {
        let raw = az(
            &[
                "storage",
                "container",
                "immutability-policy",
                "create",
                "--subscription",
                &self.subscription,
                "--resource-group",
                &self.resource_group,
                "--account-name",
                &self.account,
                "--container-name",
                container,
                "--period",
                "1",
            ],
            "create unlocked container immutability policy",
        )?;
        let info: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|_| anyhow!("Azure CLI returned invalid immutability policy metadata"))?;
        info["etag"]
            .as_str()
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned)
            .context("immutability policy response omitted etag")
    }

    fn delete_unlocked_immutability_policy(&self, container: &str, etag: &str) -> Result<()> {
        az(
            &[
                "storage",
                "container",
                "immutability-policy",
                "delete",
                "--subscription",
                &self.subscription,
                "--resource-group",
                &self.resource_group,
                "--account-name",
                &self.account,
                "--container-name",
                container,
                "--if-match",
                etag,
            ],
            "delete unlocked container immutability policy",
        )?;
        Ok(())
    }

    fn bearer(&self) -> Result<String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Token {
            access_token: String,
        }
        let raw = az(
            &[
                "account",
                "get-access-token",
                "--subscription",
                &self.subscription,
                "--resource",
                "https://storage.azure.com/",
            ],
            "acquire Azure Storage data-plane credential",
        )?;
        let token: Token = serde_json::from_slice(&raw)
            .map_err(|_| anyhow!("Azure CLI did not return a usable Storage credential"))?;
        ensure!(
            !token.access_token.is_empty(),
            "Azure CLI returned an empty Storage credential"
        );
        Ok(token.access_token)
    }
}

fn valid_account(name: &str) -> bool {
    (3..=24).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn valid_resource_group(name: &str) -> bool {
    (1..=90).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn az(arguments: &[&str], phase: &'static str) -> Result<Vec<u8>> {
    let invoke = |executable| {
        Command::new(executable)
            .args(arguments)
            .args(["--only-show-errors", "--output", "json"])
            .env("AZURE_CORE_COLLECT_TELEMETRY", "no")
            .stdin(Stdio::null())
            .output()
    };
    let output = match invoke("az") {
        Err(error) if cfg!(windows) && error.kind() == ErrorKind::NotFound => invoke("az.cmd"),
        result => result,
    }
    .map_err(|error| anyhow!("{phase}: Azure CLI could not start ({:?})", error.kind()))?;
    // Azure CLI diagnostics may contain account names or URLs.
    ensure!(
        output.status.success(),
        "{phase}: Azure CLI failed ({:?}); check the selected subscription, login and RBAC",
        output.status.code()
    );
    Ok(output.stdout)
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Record<'a> {
    Sas(&'a Cassette),
    Delegation(&'a delegation::KeyCassette),
    InvalidWindows(&'a delegation::WindowCassette),
    BlobMutation(&'a mutations::MutationCassette),
    SasRead(&'a sas_reads::SasReadCassette),
    AccountRead(&'a account::AccountCassette),
    RequestRejection(&'a request_errors::Rejection),
    Batch(&'a batch::BatchCassette),
    Query(&'a query::QueryCassette),
    Catalog(&'a catalog::CatalogCassette),
    ServiceRead(&'a service_reads::ServiceReadCassette),
    QueueMessages(&'a queue_messages::MessageCassette),
    TableEntities(&'a table_entities::EntityCassette),
    FlatBlob(&'a flat_blob::Cassette),
    Wire(&'a wire::Cassette),
    Dfs(&'a dfs_live::Cassette),
}

pub(super) fn save(cassette: Record<'_>, directory: &Path) -> Result<PathBuf> {
    fs::create_dir_all(directory)
        .context("could not create the ignored cassette output directory")?;
    let scenario = match cassette {
        Record::Sas(_) => "blob-user-delegation-sas-read-only",
        Record::Delegation(_) => "blob-get-user-delegation-key",
        Record::InvalidWindows(_) => "blob-delegation-key-invalid-windows",
        Record::BlobMutation(cassette) => cassette.case.file_stem(),
        Record::SasRead(cassette) => cassette.case.file_stem(),
        Record::AccountRead(_) => account::CASE,
        Record::RequestRejection(cassette) => cassette.case.file_stem(),
        Record::Batch(_) => batch::CASE,
        Record::Query(_) => query::CASE,
        Record::Catalog(cassette) => cassette.case.file_stem(),
        Record::ServiceRead(cassette) => cassette.case.file_stem(),
        Record::QueueMessages(cassette) => cassette.case.file_stem(),
        Record::TableEntities(cassette) => cassette.case.file_stem(),
        Record::FlatBlob(cassette) => cassette.case.file_stem(),
        Record::Wire(cassette) => cassette.case.file_stem(),
        Record::Dfs(cassette) => cassette.case.file_stem(),
    };
    let name = format!("{scenario}-{}.json", Uuid::new_v4().simple());
    let target = directory.join(name);
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(file.as_file_mut(), &cassette)?;
    writeln!(file)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(&target)
        .context("could not save the normalized Azure cassette")?;
    Ok(target)
}

fn with_azure<T>(
    service: Service,
    observe: impl FnOnce(&Client, &str, &Url, &str) -> Result<T>,
) -> Result<T> {
    let target = LiveTarget::configured()?;
    let endpoint = target.verified_endpoint(service)?;
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| anyhow!("could not initialize the Azure HTTPS client"))?;
    let bearer = target.bearer()?;
    observe(&client, &target.account, &endpoint, &bearer)
}

fn save_azure(cassette: Record<'_>) -> Result<()> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("dist")
        .join("azure-contracts");
    let path = save(cassette, &directory)?;
    println!(
        "Saved Azure candidate (not an approved baseline) to {}",
        path.display()
    );
    Ok(())
}

fn check_drift<T>(
    baseline: &T,
    azure: Result<T>,
    local: Result<T>,
    compare: fn(&T, &T) -> Result<()>,
) -> Result<()> {
    let check = |side, result: Result<T>| {
        let actual = result.with_context(|| format!("{side} observation failed"))?;
        compare(baseline, &actual)
            .with_context(|| format!("{side} drift against the reviewed cassette"))
    };
    match (check("Azure", azure), check("Azuifer", local)) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(azure), Err(local)) => Err(anyhow!("{azure:#}\n{local:#}")),
    }
}

fn run_live<T>(
    service: Service,
    reviewed: impl FnOnce() -> Result<T>,
    azure: impl FnOnce(&Client, &str, &Url, &str) -> Result<T>,
    local: impl FnOnce() -> Result<T>,
    compare: fn(&T, &T) -> Result<()>,
    capture: impl FnOnce(&T) -> Result<()>,
) -> Result<()> {
    match std::env::var_os(CAPTURE) {
        Some(flag) if flag == "1" => return capture(&with_azure(service, azure)?),
        Some(_) => {
            return Err(anyhow!(
                "unset {CAPTURE} for checks or set it to 1 to capture"
            ));
        }
        None => (),
    }
    let baseline = reviewed()?;
    check_drift(&baseline, with_azure(service, azure), local(), compare)?;
    println!("Azure and Azuifer each matched the reviewed cassette");
    Ok(())
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_sas_contract() -> Result<()> {
    run_live(
        Service::Blob,
        reviewed_sas,
        |client, account, endpoint, bearer| {
            observe_blob(client, account, endpoint, bearer, Source::Azure)
        },
        observe_local,
        Cassette::compare,
        |azure| {
            ensure!(
                azure.seeded_blob_was_read(),
                "Azure did not return the seeded blob via the read-only SAS; no cassette written"
            );
            save_azure(Record::Sas(azure))
        },
    )
}

fn live_sas_read(case: sas_reads::Case) -> Result<()> {
    run_live(
        Service::Blob,
        || sas_reads::reviewed(case),
        |client, account, endpoint, bearer| {
            sas_reads::observe(client, account, endpoint, bearer, Source::Azure, case)
        },
        || sas_reads::observe_local(case),
        sas_reads::SasReadCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::SasRead(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_sas_container_listing() -> Result<()> {
    live_sas_read(sas_reads::Case::ContainerList)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_sas_response_overrides() -> Result<()> {
    live_sas_read(sas_reads::Case::ResponseOverrides)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_delegation_key_contract() -> Result<()> {
    run_live(
        Service::Blob,
        delegation::reviewed_key,
        |client, _, endpoint, bearer| delegation::observe(client, endpoint, bearer, Source::Azure),
        || {
            with_local(|client, endpoint, bearer| {
                delegation::observe(client, endpoint, bearer, Source::Synthetic)
            })
        },
        delegation::KeyCassette::compare,
        |azure| save_azure(Record::Delegation(azure)),
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_delegation_window_contract() -> Result<()> {
    run_live(
        Service::Blob,
        delegation::reviewed_windows,
        |client, _, endpoint, bearer| {
            delegation::observe_invalid_windows(client, endpoint, bearer, Source::Azure)
        },
        || {
            with_local(|client, endpoint, bearer| {
                delegation::observe_invalid_windows(client, endpoint, bearer, Source::Synthetic)
            })
        },
        delegation::WindowCassette::compare,
        |azure| save_azure(Record::InvalidWindows(azure)),
    )
}

fn live_mutation(case: mutations::Case) -> Result<()> {
    run_live(
        Service::Blob,
        || mutations::reviewed(case),
        |client, _, endpoint, bearer| {
            mutations::observe(client, endpoint, bearer, Source::Azure, case)
        },
        || mutations::observe_local(case),
        mutations::MutationCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::BlobMutation(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_conditional_overwrite() -> Result<()> {
    live_mutation(mutations::Case::ConditionalOverwrite)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_staged_block_commit() -> Result<()> {
    live_mutation(mutations::Case::StagedBlockCommit)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_lease_guard() -> Result<()> {
    live_mutation(mutations::Case::LeaseGuard)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_snapshot_recovery() -> Result<()> {
    live_mutation(mutations::Case::SnapshotRecovery)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_append_position() -> Result<()> {
    live_mutation(mutations::Case::AppendPosition)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_sparse_page_writes() -> Result<()> {
    live_mutation(mutations::Case::SparsePageWrites)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_range_checksums() -> Result<()> {
    live_mutation(mutations::Case::RangeChecksums)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_metadata_properties() -> Result<()> {
    live_mutation(mutations::Case::MetadataProperties)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_conditional_reads() -> Result<()> {
    live_mutation(mutations::Case::ConditionalReads)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_conditional_delete() -> Result<()> {
    live_mutation(mutations::Case::ConditionalDelete)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_container_lifecycle() -> Result<()> {
    live_mutation(mutations::Case::ContainerLifecycle)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_container_lease() -> Result<()> {
    live_mutation(mutations::Case::ContainerLease)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_finite_lease() -> Result<()> {
    live_mutation(mutations::Case::FiniteLease)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_set_tier() -> Result<()> {
    live_mutation(mutations::Case::SetTier)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_completed_copy() -> Result<()> {
    live_mutation(mutations::Case::CompletedCopy)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_account_reads() -> Result<()> {
    run_live(
        Service::Blob,
        account::reviewed,
        |client, _, endpoint, bearer| account::observe(client, endpoint, bearer, Source::Azure),
        account::observe_local,
        account::AccountCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::AccountRead(azure))
        },
    )
}

fn check_live_rejection(case: request_errors::Case) -> Result<()> {
    run_live(
        case.service(),
        || request_errors::reviewed(case),
        |client, _, endpoint, bearer| {
            request_errors::observe(client, endpoint, bearer, Source::Azure, case)
        },
        || request_errors::observe_local(case),
        request_errors::Rejection::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::RequestRejection(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_wave_2_queue_put_limits() -> Result<()> {
    check_live_rejection(request_errors::Case::QueueVisibility)?;
    check_live_rejection(request_errors::Case::QueueMessageTooLarge)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_wave_2_table_atom_boundary() -> Result<()> {
    check_live_rejection(request_errors::Case::TableAtomAccept)?;
    check_live_rejection(request_errors::Case::TableAtomFormat)?;
    check_live_rejection(request_errors::Case::TableAtomContent)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_wave_2_table_incomplete_filter() -> Result<()> {
    check_live_rejection(request_errors::Case::TableIncompleteFilter)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_batch_empty_envelope() -> Result<()> {
    check_live_rejection(request_errors::Case::EmptyBatch)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_batch_truncated_part() -> Result<()> {
    check_live_rejection(request_errors::Case::TruncatedBatch)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_batch_mixed_results() -> Result<()> {
    run_live(
        Service::Blob,
        batch::reviewed,
        |client, _, endpoint, bearer| batch::observe(client, endpoint, bearer, Source::Azure),
        batch::observe_local,
        batch::BatchCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::Batch(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_query_avro() -> Result<()> {
    run_live(
        Service::Blob,
        query::reviewed,
        |client, _, endpoint, bearer| query::observe(client, endpoint, bearer, Source::Azure),
        query::observe_local,
        query::QueryCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::Query(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_query_malformed_xml() -> Result<()> {
    check_live_rejection(request_errors::Case::MalformedQueryXml)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_invalid_system_container_name() -> Result<()> {
    check_live_rejection(request_errors::Case::InvalidSystemContainerName)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_block_list_selectors() -> Result<()> {
    live_mutation(mutations::Case::BlockListSelectors)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_page_resize_sequence() -> Result<()> {
    live_mutation(mutations::Case::PageResizeSequence)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_mutation_append_sealing() -> Result<()> {
    live_mutation(mutations::Case::AppendSealing)
}

fn live_queue_messages(case: queue_messages::Case) -> Result<()> {
    run_live(
        Service::Queue,
        || queue_messages::reviewed(case),
        |client, _, endpoint, bearer| {
            queue_messages::observe(client, endpoint, bearer, Source::Azure, case)
        },
        || queue_messages::local(case),
        queue_messages::MessageCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::QueueMessages(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_deep_queue_receipts() -> Result<()> {
    live_queue_messages(queue_messages::Case::Receipts)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_deep_queue_visibility() -> Result<()> {
    live_queue_messages(queue_messages::Case::Visibility)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_deep_queue_expiration() -> Result<()> {
    live_queue_messages(queue_messages::Case::Expiration)
}

fn live_table_entities(case: table_entities::Case) -> Result<()> {
    run_live(
        Service::Table,
        || table_entities::reviewed(case),
        |client, _, endpoint, bearer| {
            table_entities::observe(client, endpoint, bearer, Source::Azure, case)
        },
        || table_entities::local(case),
        table_entities::EntityCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::TableEntities(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_deep_table_lifecycle() -> Result<()> {
    live_table_entities(table_entities::Case::Lifecycle)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_deep_table_upsert() -> Result<()> {
    live_table_entities(table_entities::Case::Upsert)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_deep_table_query() -> Result<()> {
    live_table_entities(table_entities::Case::Query)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_deep_table_transactions() -> Result<()> {
    live_table_entities(table_entities::Case::Transactions)
}

fn live_flat_blob(case: flat_blob::Case) -> Result<()> {
    run_live(
        Service::Blob,
        || flat_blob::reviewed(case),
        |client, account, endpoint, bearer| {
            flat_blob::observe(client, account, endpoint, bearer, Source::Azure, case)
        },
        || flat_blob::local(case),
        flat_blob::Cassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::FlatBlob(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_flat_blob_from_url() -> Result<()> {
    live_flat_blob(flat_blob::Case::FromUrl)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_flat_blob_incremental_copy() -> Result<()> {
    live_flat_blob(flat_blob::Case::IncrementalCopy)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_flat_blob_sas_windows() -> Result<()> {
    live_flat_blob(flat_blob::Case::SasWindows)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_flat_blob_rename_boundary() -> Result<()> {
    live_flat_blob(flat_blob::Case::RenameBoundary)
}

fn live_service_reads(case: service_reads::Case) -> Result<()> {
    run_live(
        case.service(),
        || service_reads::reviewed(case),
        |client, _, endpoint, bearer| {
            service_reads::observe(client, endpoint, bearer, Source::Azure, case)
        },
        || service_reads::observe_local(case),
        service_reads::ServiceReadCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::ServiceRead(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_read_only_settings_queue() -> Result<()> {
    live_service_reads(service_reads::Case::Queue)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_read_only_settings_table() -> Result<()> {
    live_service_reads(service_reads::Case::Table)
}

fn live_catalog(case: catalog::Case) -> Result<()> {
    run_live(
        case.service(),
        || catalog::reviewed(case),
        |client, _, endpoint, bearer| {
            catalog::observe(client, endpoint, bearer, Source::Azure, case)
        },
        || catalog::observe_local(case),
        catalog::CatalogCassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::Catalog(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_catalog_queue_lifecycle() -> Result<()> {
    live_catalog(catalog::Case::QueueLifecycle)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_catalog_table_lifecycle() -> Result<()> {
    live_catalog(catalog::Case::TableLifecycle)
}

#[cfg(test)]
mod tests;

mod blob_rm;
mod dfs_checks;
mod share;
mod wire_checks;
pub(super) use blob_rm::{VLW_CONTAINER, container_rm, second_blob_endpoint};
pub(super) use share::{SecondAccount, account_key, share_rm};
