//! HTTP protocol tests for Blob snapshot/version SAS scopes (`sr=bs`, `sr=bv`) and
//! User Delegation SAS bindings (`sduoid`, `skdutid`, `srh`, `srq`) (ADR-0058).

use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::time::UNIX_EPOCH;

fn hmac_sign(key: &[u8], text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(text.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn iso_offset(offset_secs: i64) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + CLOCK_OFFSET.get() as i64
        + offset_secs;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + i64::from(mo <= 2);
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn service_sas(name: &str, sr: &str, sp: &str, selector: &str) -> String {
    let se = iso_offset(3600);
    let canonical = format!("/blob/{ACCOUNT}/container/{name}");
    let signed =
        format!("{sp}\n\n{se}\n{canonical}\n\n\n\n{VERSION}\n{sr}\n{selector}\n\n\n\n\n\n");
    let sig = hmac_sign(&KEY, &signed);
    format!(
        "sv={VERSION}&sr={sr}&sp={sp}&se={}&sig={}",
        encode(&se),
        encode(&sig)
    )
}

fn unsigned_jwt(oid: &str, tid: &str, roles: Option<&str>) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + CLOCK_OFFSET.get()
        + 3600;
    let roles_part = match roles {
        Some(r) => format!(r#","roles":[{r}]"#),
        None => String::new(),
    };
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"iss":"https://sts.windows.net/{tid}/","aud":"https://storage.azure.com","oid":"{oid}","tid":"{tid}","exp":{exp}{roles_part}}}"#
    ));
    format!("{header}.{claims}.")
}

struct Udk {
    oid: String,
    tid: String,
    start: String,
    expiry: String,
    service: String,
    version: String,
    delegated_user_tid: Option<String>,
    key: Vec<u8>,
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].to_owned())
}

fn request_udk(server: &Emulator, bearer: &str, delegated_user_tid: Option<&str>) -> Udk {
    let start = iso_offset(-60);
    let expiry = iso_offset(3600);
    let dut = delegated_user_tid
        .map(|tid| format!("<DelegatedUserTid>{tid}</DelegatedUserTid>"))
        .unwrap_or_default();
    let body = format!("<KeyInfo><Start>{start}</Start><Expiry>{expiry}</Expiry>{dut}</KeyInfo>");
    let resp = server
        .client
        .post(format!(
            "{}/{ACCOUNT}/?restype=service&comp=userdelegationkey",
            server.blob
        ))
        .header("authorization", format!("Bearer {bearer}"))
        .header("x-ms-version", VERSION)
        .header("content-length", body.len())
        .body(body)
        .send()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let xml = resp.text().unwrap();
    Udk {
        oid: extract_tag(&xml, "SignedOid").unwrap(),
        tid: extract_tag(&xml, "SignedTid").unwrap(),
        start: extract_tag(&xml, "SignedStart").unwrap(),
        expiry: extract_tag(&xml, "SignedExpiry").unwrap(),
        service: extract_tag(&xml, "SignedService").unwrap(),
        version: extract_tag(&xml, "SignedVersion").unwrap(),
        delegated_user_tid: extract_tag(&xml, "SignedDelegatedUserTid"),
        key: STANDARD
            .decode(extract_tag(&xml, "Value").unwrap())
            .unwrap(),
    }
}

struct DelegationSasSpec<'a> {
    sv: &'a str,
    sr: &'a str,
    sp: &'a str,
    blob: &'a str,
    selector: &'a str,
    sduoid: &'a str,
    srh_pairs: &'a [(&'a str, &'a str)],
    srq_pairs: &'a [(&'a str, &'a str)],
}

fn delegation_sas(udk: &Udk, spec: &DelegationSasSpec<'_>) -> String {
    let se = iso_offset(1800);
    let canonical = format!("/blob/{ACCOUNT}/container/{}", spec.blob);
    let skdutid = udk.delegated_user_tid.as_deref().unwrap_or("");
    let srh_canon: String = spec
        .srh_pairs
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect();
    let srq_canon: String = spec
        .srq_pairs
        .iter()
        .map(|(k, v)| format!("\n{k}:{v}"))
        .collect();

    let mut fields = vec![
        spec.sp,
        "",
        &se,
        &canonical,
        &udk.oid,
        &udk.tid,
        &udk.start,
        &udk.expiry,
        &udk.service,
        &udk.version,
        "",
        "",
        "",
    ];
    if spec.sv >= "2025-07-05" {
        fields.extend([skdutid, spec.sduoid]);
    }
    fields.extend(["", "", spec.sv, spec.sr]);
    if spec.sv >= "2020-02-10" {
        fields.push(spec.selector);
    }
    if spec.sv >= "2020-12-06" {
        fields.push("");
    }
    if spec.sv >= "2026-04-06" {
        fields.extend([srh_canon.as_str(), srq_canon.as_str()]);
    }
    fields.extend(["", "", "", "", ""]);
    let sig = hmac_sign(&udk.key, &fields.join("\n"));

    let mut params = vec![
        format!("sv={}", spec.sv),
        format!("sr={}", spec.sr),
        format!("sp={}", spec.sp),
        format!("se={}", encode(&se)),
        format!("skoid={}", encode(&udk.oid)),
        format!("sktid={}", encode(&udk.tid)),
        format!("skt={}", encode(&udk.start)),
        format!("ske={}", encode(&udk.expiry)),
        format!("sks={}", udk.service),
        format!("skv={}", udk.version),
    ];
    if !skdutid.is_empty() {
        params.push(format!("skdutid={}", encode(skdutid)));
    }
    if !spec.sduoid.is_empty() {
        params.push(format!("sduoid={}", encode(spec.sduoid)));
    }
    if !spec.srh_pairs.is_empty() {
        let keys: Vec<String> = spec.srh_pairs.iter().map(|(k, _)| encode(k)).collect();
        params.push(format!("srh={}", keys.join(",")));
    }
    if !spec.srq_pairs.is_empty() {
        let keys: Vec<String> = spec.srq_pairs.iter().map(|(k, _)| encode(k)).collect();
        params.push(format!("srq={}", keys.join(",")));
    }
    params.push(format!("sig={}", encode(&sig)));
    params.join("&")
}

fn sas_call(
    server: &Emulator,
    method: Method,
    path_and_query: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Response {
    let mut req = server
        .client
        .request(method, format!("{}{path_and_query}", server.blob))
        .header("x-ms-version", VERSION);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if !body.is_empty() {
        req = req.body(body.to_vec());
    }
    req.send().unwrap()
}

fn sas_status(server: &Emulator, method: Method, path: &str, headers: &[(&str, &str)]) -> u16 {
    sas_call(server, method, path, headers, b"")
        .status()
        .as_u16()
}

#[test]
fn snapshot_and_version_service_sas_enforce_exact_scope_and_permissions() {
    // 1. Snapshot SAS (`sr=bs`) on a non-versioned account with soft delete + AllowPermanentDelete.
    let snap_server = Emulator::memory();
    snap_server.create_container();
    let policy_xml = "<StorageServiceProperties><DeleteRetentionPolicy>\
        <Enabled>true</Enabled><Days>7</Days><AllowPermanentDelete>true</AllowPermanentDelete>\
        </DeleteRetentionPolicy></StorageServiceProperties>";
    assert_eq!(
        snap_server
            .send(
                Method::PUT,
                &format!("/{ACCOUNT}?restype=service&comp=properties"),
                &[],
                policy_xml.as_bytes()
            )
            .status(),
        202
    );
    assert_eq!(snap_server.put("s.txt", &[], b"snap-v1").status(), 201);
    let s1 = snap_server.snapshot("s.txt");
    assert_eq!(snap_server.put("s.txt", &[], b"live-v2").status(), 201);
    let s2 = snap_server.snapshot("s.txt");

    let s1_all = service_sas("s.txt", "bs", "rcwdyi", &s1);
    let s1_q = format!("snapshot={}&{s1_all}", encode(&s1));
    let s_path = blob("s.txt");

    // Allowed snapshot operations: GET, HEAD, metadata, Set Tier, Set/Delete Immutability, Legal Hold, Copy source.
    let get = sas_call(
        &snap_server,
        Method::GET,
        &format!("{s_path}?{s1_q}"),
        &[],
        b"",
    );
    assert_eq!(get.status(), 200);
    assert_eq!(get.bytes().unwrap().as_ref(), b"snap-v1");
    assert_eq!(
        sas_status(&snap_server, Method::HEAD, &format!("{s_path}?{s1_q}"), &[]),
        200
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::GET,
            &format!("{s_path}?comp=metadata&{s1_q}"),
            &[]
        ),
        200
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::PUT,
            &format!("{s_path}?comp=tier&{s1_q}"),
            &[("x-ms-access-tier", "Cool")]
        ),
        200
    );
    let until = http_date_in(3600);
    assert_eq!(
        sas_status(
            &snap_server,
            Method::PUT,
            &format!("{s_path}?comp=immutabilityPolicies&{s1_q}"),
            &[
                ("x-ms-immutability-policy-until-date", &until),
                ("x-ms-immutability-policy-mode", "Unlocked"),
            ],
        ),
        200
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::DELETE,
            &format!("{s_path}?comp=immutabilityPolicies&{s1_q}"),
            &[]
        ),
        200
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::PUT,
            &format!("{s_path}?comp=legalhold&{s1_q}"),
            &[("x-ms-legal-hold", "true")]
        ),
        200
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::PUT,
            &format!("{s_path}?comp=legalhold&{s1_q}"),
            &[("x-ms-legal-hold", "false")]
        ),
        200
    );

    // Copy Blob from snapshot using sr=bs SAS URL!
    let src_url = format!("{}{s_path}?{s1_q}", snap_server.blob);
    assert_eq!(
        snap_server
            .send(
                Method::PUT,
                &blob("copied-snap.txt"),
                &[("x-ms-copy-source", &src_url)],
                b""
            )
            .status(),
        202
    );
    assert_eq!(
        snap_server
            .send(Method::GET, &blob("copied-snap.txt"), &[], b"")
            .bytes()
            .unwrap()
            .as_ref(),
        b"snap-v1"
    );

    // Refusals for sr=bs: base blob (no snapshot), wrong snapshot, versionid, List Blobs.
    assert_eq!(
        sas_status(
            &snap_server,
            Method::GET,
            &format!("{s_path}?{s1_all}"),
            &[]
        ),
        403
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::GET,
            &format!("{s_path}?snapshot={}&{s1_all}", encode(&s2)),
            &[]
        ),
        403
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::GET,
            &format!("{s_path}?versionid={}&{s1_all}", encode(&s1)),
            &[]
        ),
        403
    );
    assert_eq!(
        sas_status(
            &snap_server,
            Method::GET,
            &format!(
                "{CONTAINER}?restype=container&comp=list&snapshot={}&{s1_all}",
                encode(&s1)
            ),
            &[],
        ),
        403
    );
    // Soft-delete snapshot with sp=d, then permanent-delete with sp=y.
    let s1_del = service_sas("s.txt", "bs", "d", &s1);
    assert_eq!(
        sas_status(
            &snap_server,
            Method::DELETE,
            &format!("{s_path}?snapshot={}&{s1_del}", encode(&s1)),
            &[]
        ),
        202
    );
    let s1_perm = service_sas("s.txt", "bs", "y", &s1);
    assert_eq!(
        sas_status(
            &snap_server,
            Method::DELETE,
            &format!(
                "{s_path}?snapshot={}&deletetype=permanent&{s1_perm}",
                encode(&s1)
            ),
            &[]
        ),
        202
    );

    // 2. Version SAS (`sr=bv`) on a versioned account: sp=x deletes version (sp=d refused!), sp=t reads/writes tags.
    let ver_server = Emulator::versioned();
    ver_server.create_container();
    assert_eq!(
        ver_server
            .send(
                Method::PUT,
                &format!("/{ACCOUNT}?restype=service&comp=properties"),
                &[],
                policy_xml.as_bytes()
            )
            .status(),
        202
    );
    let r1 = ver_server.put("v.txt", &[], b"ver-1");
    assert_eq!(r1.status(), 201);
    let v1 = header(&r1, "x-ms-version-id");
    let r2 = ver_server.put("v.txt", &[], b"ver-2");
    assert_eq!(r2.status(), 201);
    let v2 = header(&r2, "x-ms-version-id");

    let v1_all = service_sas("v.txt", "bv", "rwti", &v1);
    let v1_q = format!("versionid={}&{v1_all}", encode(&v1));

    // Read, Set/Get Tags, Set Tier, Immutability, Legal Hold, Copy source all succeed on v1.
    assert_eq!(
        sas_call(
            &ver_server,
            Method::GET,
            &format!("{}?{v1_q}", blob("v.txt")),
            &[],
            b""
        )
        .bytes()
        .unwrap()
        .as_ref(),
        b"ver-1"
    );
    let tags_xml = b"<Tags><TagSet><Tag><Key>k</Key><Value>v1</Value></Tag></TagSet></Tags>";
    assert_eq!(
        sas_call(
            &ver_server,
            Method::PUT,
            &format!("{}?comp=tags&{v1_q}", blob("v.txt")),
            &[("content-length", &tags_xml.len().to_string())],
            tags_xml
        )
        .status(),
        204
    );
    let got_tags = sas_call(
        &ver_server,
        Method::GET,
        &format!("{}?comp=tags&{v1_q}", blob("v.txt")),
        &[],
        b"",
    );
    assert_eq!(got_tags.status(), 200);
    assert!(got_tags.text().unwrap().contains("<Value>v1</Value>"));

    let v1_src = format!("{}{}?{v1_q}", ver_server.blob, blob("v.txt"));
    assert_eq!(
        ver_server
            .send(
                Method::PUT,
                &blob("copied-ver.txt"),
                &[("x-ms-copy-source", &v1_src)],
                b""
            )
            .status(),
        202
    );
    assert_eq!(
        ver_server
            .send(Method::GET, &blob("copied-ver.txt"), &[], b"")
            .bytes()
            .unwrap()
            .as_ref(),
        b"ver-1"
    );

    // Wrong version / missing version / snapshot rejected with 403.
    let v_path = blob("v.txt");
    assert_eq!(
        sas_status(&ver_server, Method::GET, &format!("{v_path}?{v1_all}"), &[]),
        403
    );
    assert_eq!(
        sas_status(
            &ver_server,
            Method::GET,
            &format!("{v_path}?versionid={}&{v1_all}", encode(&v2)),
            &[]
        ),
        403
    );

    // Deleting a blob version requires sp=x (Delete version), NOT sp=d!
    let v1_d_only = service_sas("v.txt", "bv", "d", &v1);
    assert_eq!(
        sas_status(
            &ver_server,
            Method::DELETE,
            &format!("{v_path}?versionid={}&{v1_d_only}", encode(&v1)),
            &[]
        ),
        403
    );
    let v1_x = service_sas("v.txt", "bv", "x", &v1);
    assert_eq!(
        sas_status(
            &ver_server,
            Method::DELETE,
            &format!("{v_path}?versionid={}&{v1_x}", encode(&v1)),
            &[]
        ),
        202
    );
    // Permanent delete of soft-deleted version requires sp=y (sp=x refused!).
    assert_eq!(
        sas_status(
            &ver_server,
            Method::DELETE,
            &format!(
                "{v_path}?versionid={}&deletetype=permanent&{v1_x}",
                encode(&v1)
            ),
            &[]
        ),
        403
    );
    let v1_y = service_sas("v.txt", "bv", "y", &v1);
    assert_eq!(
        sas_status(
            &ver_server,
            Method::DELETE,
            &format!(
                "{v_path}?versionid={}&deletetype=permanent&{v1_y}",
                encode(&v1)
            ),
            &[]
        ),
        202
    );
}

#[test]
fn user_delegation_sas_supports_bs_bv_user_binding_and_srh_srq() {
    let server = Emulator::start(
        None,
        &["--oauth", "basic", "--versioning-accounts", ACCOUNT],
    );
    server.create_container();
    let r1 = server.put("d.txt", &[], b"delegated-v1");
    assert_eq!(r1.status(), 201);
    let v1 = header(&r1, "x-ms-version-id");
    assert_eq!(server.put("d.txt", &[], b"delegated-v2").status(), 201);

    let issuer_tid = "11111111-1111-1111-1111-111111111111";
    let issuer_oid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let end_user_oid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    let cross_tid = "22222222-2222-2222-2222-222222222222";
    let d_path = blob("d.txt");

    let issuer_jwt = unsigned_jwt(issuer_oid, issuer_tid, None);
    let udk = request_udk(&server, &issuer_jwt, None);
    assert_eq!(udk.delegated_user_tid, None);

    // 1. User Delegation SAS with sr=bv.
    let bv_sas = delegation_sas(
        &udk,
        &DelegationSasSpec {
            sv: VERSION,
            sr: "bv",
            sp: "r",
            blob: "d.txt",
            selector: &v1,
            sduoid: "",
            srh_pairs: &[],
            srq_pairs: &[],
        },
    );
    let bv_ok = sas_call(
        &server,
        Method::GET,
        &format!("{d_path}?versionid={}&{bv_sas}", encode(&v1)),
        &[],
        b"",
    );
    assert_eq!(bv_ok.status(), 200);
    assert_eq!(bv_ok.bytes().unwrap().as_ref(), b"delegated-v1");
    assert_eq!(
        sas_status(&server, Method::GET, &format!("{d_path}?{bv_sas}"), &[]),
        403
    );

    // 2. User-bound Delegation SAS (`sduoid` + `skdutid` from `<DelegatedUserTid>`, sv=2025-07-05).
    let cross_udk = request_udk(&server, &issuer_jwt, Some(cross_tid));
    assert_eq!(cross_udk.delegated_user_tid.as_deref(), Some(cross_tid));
    let bound_sas = delegation_sas(
        &cross_udk,
        &DelegationSasSpec {
            sv: "2025-07-05",
            sr: "b",
            sp: "r",
            blob: "d.txt",
            selector: "",
            sduoid: end_user_oid,
            srh_pairs: &[],
            srq_pairs: &[],
        },
    );
    let url = format!("{d_path}?{bound_sas}");
    // Missing Bearer, wrong oid, and wrong tenant all rejected with 403.
    assert_eq!(sas_status(&server, Method::GET, &url, &[]), 403);
    let wrong_oid_jwt = unsigned_jwt("cccccccc-cccc-cccc-cccc-cccccccccccc", cross_tid, None);
    assert_eq!(
        sas_status(
            &server,
            Method::GET,
            &url,
            &[("authorization", &format!("Bearer {wrong_oid_jwt}"))]
        ),
        403
    );
    let wrong_tid_jwt = unsigned_jwt(end_user_oid, issuer_tid, None);
    assert_eq!(
        sas_status(
            &server,
            Method::GET,
            &url,
            &[("authorization", &format!("Bearer {wrong_tid_jwt}"))]
        ),
        403
    );

    // Matching oid + cross-tenant tid succeeds, and SAS sp=r still blocks PUT.
    let good_user_jwt = unsigned_jwt(end_user_oid, cross_tid, None);
    let good_auth = format!("Bearer {good_user_jwt}");
    let ok_bound = sas_call(
        &server,
        Method::GET,
        &url,
        &[("authorization", &good_auth)],
        b"",
    );
    assert_eq!(ok_bound.status(), 200);
    assert_eq!(ok_bound.bytes().unwrap().as_ref(), b"delegated-v2");
    assert_eq!(
        sas_call(
            &server,
            Method::PUT,
            &url,
            &[
                ("authorization", &good_auth),
                ("x-ms-blob-type", "BlockBlob"),
                ("content-length", "1")
            ],
            b"x"
        )
        .status(),
        403
    );
    // Ordinary non-sduoid SAS + Bearer still rejected with 403.
    assert_eq!(
        sas_status(
            &server,
            Method::GET,
            &format!("{d_path}?versionid={}&{bv_sas}", encode(&v1)),
            &[("authorization", &good_auth)]
        ),
        403
    );

    // 3. Dynamic Signed Request Headers (`srh`) and Signed Request Query Parameters (`srq`, sv=2026-04-06).
    let dyn_sas = delegation_sas(
        &udk,
        &DelegationSasSpec {
            sv: "2026-04-06",
            sr: "b",
            sp: "r",
            blob: "d.txt",
            selector: "",
            sduoid: "",
            srh_pairs: &[("foo", "123"), ("bar", "456")],
            srq_pairs: &[("operation", "update"), ("identifier", "abcd")],
        },
    );
    let dyn_url = format!("{d_path}?operation=update&identifier=abcd&{dyn_sas}");
    let dyn_ok = sas_call(
        &server,
        Method::GET,
        &dyn_url,
        &[("foo", "123"), ("bar", "456")],
        b"",
    );
    assert_eq!(dyn_ok.status(), 200);
    assert_eq!(dyn_ok.bytes().unwrap().as_ref(), b"delegated-v2");

    // Missing or tampered signed header -> 403.
    assert_eq!(
        sas_status(&server, Method::GET, &dyn_url, &[("foo", "123")]),
        403
    );
    assert_eq!(
        sas_status(
            &server,
            Method::GET,
            &dyn_url,
            &[("foo", "123"), ("bar", "999")]
        ),
        403
    );
    // Missing or tampered signed query parameter -> 403.
    let dyn_hdrs = [("foo", "123"), ("bar", "456")];
    assert_eq!(
        sas_status(
            &server,
            Method::GET,
            &format!("{d_path}?operation=update&{dyn_sas}"),
            &dyn_hdrs
        ),
        403
    );
    assert_eq!(
        sas_status(
            &server,
            Method::GET,
            &format!("{d_path}?operation=update&identifier=evil&{dyn_sas}"),
            &dyn_hdrs
        ),
        403
    );
    // Unsigned extra unknown query parameter still refused with 501.
    assert_eq!(
        sas_status(
            &server,
            Method::GET,
            &format!("{dyn_url}&bogus=1"),
            &dyn_hdrs
        ),
        501
    );

    // Percent-encoded comma in srq key (`day%2Cid` -> `day,id`) and multi-value header (`foo: 123,789`).
    let edge_sas = delegation_sas(
        &udk,
        &DelegationSasSpec {
            sv: "2026-04-06",
            sr: "b",
            sp: "r",
            blob: "d.txt",
            selector: "",
            sduoid: "",
            srh_pairs: &[("foo", "123,789"), ("bar", "456")],
            srq_pairs: &[("day,id", "mon123")],
        },
    );
    let edge_resp = server
        .client
        .get(format!(
            "{}{}?day%2Cid=mon123&{edge_sas}",
            server.blob,
            blob("d.txt")
        ))
        .header("x-ms-version", VERSION)
        .header("foo", "123")
        .header("bar", "456")
        .header("foo", "789")
        .send()
        .unwrap();
    assert_eq!(edge_resp.status(), 200);
}
