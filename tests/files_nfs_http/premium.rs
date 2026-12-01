use super::*;

#[test]
fn premium_share_properties_follow_quota_and_survive_old_tier_metadata_on_restart() {
    let disk = tempfile::tempdir().unwrap();
    let server = Emulator::start(Some(disk.path()));
    let target = format!("/{ACCOUNT}/premium?restype=share");
    expect(
        server.send(
            "PUT",
            &target,
            &[
                ("x-ms-enabled-protocols", "NFS"),
                ("x-ms-share-quota", "100"),
            ],
            b"",
        ),
        201,
    );
    for (quota, iops, ingress, egress, bandwidth) in [
        ("100", "3100", "44", "66", "110"),
        ("1024", "4024", "81", "122", "203"),
        ("102400", "102400", "4136", "6204", "10340"),
    ] {
        expect(
            server.send(
                "PUT",
                &format!("{target}&comp=properties"),
                &[("x-ms-share-quota", quota)],
                b"",
            ),
            200,
        );
        let properties = expect(server.send("GET", &target, &[], b""), 200);
        for (name, value) in [
            ("x-ms-access-tier", "Premium"),
            ("x-ms-share-quota", quota),
            ("x-ms-share-provisioned-iops", iops),
            ("x-ms-share-provisioned-ingress-mbps", ingress),
            ("x-ms-share-provisioned-egress-mbps", egress),
            ("x-ms-share-provisioned-bandwidth-mibps", bandwidth),
            ("x-ms-share-paid-bursting-enabled", "false"),
        ] {
            assert_eq!(properties.header(name), value);
        }
        assert!(properties.body.is_empty());
        assert!(properties.lacks("x-ms-access-tier-change-time"));
        assert_eq!(
            properties.header("x-ms-share-next-allowed-quota-downgrade-time"),
            properties.header("last-modified")
        );
        let listing = expect(
            server.send(
                "GET",
                &format!("/{ACCOUNT}?comp=list&prefix=premium"),
                &[],
                b"",
            ),
            200,
        );
        for (name, value) in [
            ("AccessTier", "Premium"),
            ("Quota", quota),
            ("ProvisionedIops", iops),
            ("ProvisionedBandwidthMiBps", bandwidth),
            ("ProvisionedIngressMBps", ingress),
            ("ProvisionedEgressMBps", egress),
            ("PaidBurstingEnabled", "false"),
            ("DefaultEncryptionScope", "$account-encryption-key"),
            ("DenyEncryptionScopeOverride", "false"),
        ] {
            assert_eq!(tags(&listing, name), [value], "{}", listing.text());
        }
        let rejected = expect(
            server.send(
                "PUT",
                &format!("{target}&comp=properties"),
                &[("x-ms-access-tier", "Hot"), ("x-ms-share-quota", "50")],
                b"",
            ),
            400,
        );
        assert_eq!(rejected.header("x-ms-error-code"), "InvalidHeaderValue");
        let unchanged = expect(server.send("GET", &target, &[], b""), 200);
        assert_eq!(unchanged.header("etag"), properties.header("etag"));
        assert_eq!(unchanged.header("x-ms-share-quota"), quota);
    }
    let before = expect(server.send("GET", &target, &[], b""), 200);
    smb_share(&server, "standard");
    let standard = expect(
        server.send(
            "GET",
            &format!("/{ACCOUNT}/standard?restype=share"),
            &[],
            b"",
        ),
        200,
    );
    assert_eq!(standard.header("x-ms-access-tier"), "TransactionOptimized");
    assert!(standard.lacks("x-ms-share-provisioned-iops"));
    expect(
        server.send(
            "PUT",
            &format!("/{ACCOUNT}/bad-tier?restype=share"),
            &[
                ("x-ms-enabled-protocols", "NFS"),
                ("x-ms-access-tier", "Cool"),
            ],
            b"",
        ),
        400,
    );
    expect(
        server.send(
            "GET",
            &format!("/{ACCOUNT}/bad-tier?restype=share"),
            &[],
            b"",
        ),
        404,
    );
    drop(server);
    {
        let db =
            rusqlite::Connection::open(disk.path().join("file").join("metadata.sqlite3")).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE shares SET access_tier='TransactionOptimized' WHERE name='premium'",
                []
            )
            .unwrap(),
            1
        );
    }
    let restarted = Emulator::start(Some(disk.path()));
    let after = expect(restarted.send("GET", &target, &[], b""), 200);
    assert_eq!(after.header("etag"), before.header("etag"));
    assert_eq!(after.header("x-ms-access-tier"), "Premium");
    assert_eq!(after.header("x-ms-share-provisioned-iops"), "102400");
    assert_eq!(
        after.header("x-ms-share-provisioned-bandwidth-mibps"),
        "10340"
    );
}
