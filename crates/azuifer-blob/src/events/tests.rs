use super::*;
use azuifer_core::domain::{BlobKey, BlobPath, ContainerKey, ContainerName};

fn key(account: &str, container: &str, name: &str) -> BlobKey {
    BlobKey {
        container: ContainerKey {
            account: AccountName::parse(account).unwrap(),
            name: ContainerName::parse(container).unwrap(),
        },
        path: BlobPath::parse(name.to_owned()).unwrap(),
    }
}

#[test]
fn filters_follow_azure_subject_and_type_rules() {
    let account = AccountName::parse("devstoreaccount1").unwrap();
    let subject = "/blobServices/default/containers/Images/blobs/Cat.PNG";
    let mut subscription = Subscription::new("http://127.0.0.1:1/".into(), EventSchema::EventGrid);
    subscription.subject_begins_with = Some("/blobServices/default/containers/images/".into());
    subscription.subject_ends_with = Some(".png".into());
    assert!(subscription.matches(&account, EventType::BlobCreated, subject));
    subscription.subject_case_sensitive = true;
    assert!(!subscription.matches(&account, EventType::BlobCreated, subject));
    subscription.subject_case_sensitive = false;
    subscription.included_event_types = vec![EventType::BlobDeleted];
    assert!(!subscription.matches(&account, EventType::BlobCreated, subject));
    assert!(subscription.matches(&account, EventType::BlobDeleted, subject));
    subscription.account = Some(AccountName::parse("other").unwrap());
    assert!(!subscription.matches(&account, EventType::BlobDeleted, subject));
}

#[test]
fn names_parse_as_azure_spells_them() {
    assert_eq!(
        EventSchema::parse("CloudEventSchemaV1_0"),
        Some(EventSchema::CloudEvents)
    );
    assert_eq!(EventSchema::parse("cloudevents"), None);
    assert_eq!(
        EventType::parse("Microsoft.Storage.BlobDeleted"),
        Some(EventType::BlobDeleted)
    );
    assert_eq!(EventType::parse("Microsoft.Storage.BlobTierChanged"), None);
}

#[test]
fn urls_encode_the_name_and_keep_directories() {
    let key = key("devstoreaccount1", "photos", "2024/my cat?.png");
    assert_eq!(
        event_url("http://127.0.0.1:10000/devstoreaccount1/", &key),
        "http://127.0.0.1:10000/devstoreaccount1/photos/2024/my%20cat%3F.png"
    );
}
