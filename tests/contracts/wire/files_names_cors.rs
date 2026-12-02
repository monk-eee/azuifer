//! FileREST journeys behind recording-plan rows F-31 (names with U-FFFE and U-FFFF) and F-32
//! (File service CORS: Set File Service Properties, preflight and response headers).

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use anyhow::Result;
use reqwest::Method;
use std::{thread, time::Duration};

const MANAGEMENT: &str = "2024-11-04";
const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const OPTIONS: Method = Method::OPTIONS;

const DIRECTORY: &str = "d\u{FFFE}";
const FILE: &str = "f\u{FFFF}";
const ORIGIN: &str = "https://azuifer-cors.example.test";
const DENIED: &str = "https://evil-cors.example.test";
const PROPERTIES_PATH: &str = "?restype=service&comp=properties";
const CORS_RULE: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><Cors><CorsRule><AllowedOrigins>https://azuifer-cors.example.test</AllowedOrigins><AllowedMethods>GET,PUT</AllowedMethods><MaxAgeInSeconds>60</MaxAgeInSeconds><ExposedHeaders>x-ms-meta-*</ExposedHeaders><AllowedHeaders>x-ms-meta-*,x-ms-version</AllowedHeaders></CorsRule></Cors></StorageServiceProperties>";
const NO_CORS: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><Cors /></StorageServiceProperties>";
const CORS_HEADERS: &[&str] = &[
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "access-control-expose-headers",
    "access-control-allow-credentials",
    "vary",
];

const CREATED: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-file-id"],
    exact: &["content-length"],
    body: Expect::Empty,
};
const LISTED: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};
const ACCEPTED: Show<'static> = Show {
    present: &[],
    exact: &[],
    body: Expect::Empty,
};
const PREFLIGHT: Show<'static> = Show {
    present: &[],
    exact: CORS_HEADERS,
    body: Expect::Empty,
};
const DECORATED: Show<'static> = Show {
    present: &[],
    exact: &[
        "access-control-allow-origin",
        "access-control-expose-headers",
        "access-control-allow-credentials",
        "vary",
        "content-type",
    ],
    body: Expect::Opaque,
};
const SETTINGS: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::LeavesWith(&["Version", "Enabled", "IncludeAPIs", "Days"]),
};

impl Probe<'_> {
    /// Row F-31: names that XML cannot carry are percent-encoded in listings, and only there.
    pub(super) fn encoded_names(&mut self) -> Result<()> {
        let keyed = |call: Call| call.intent(None).shared_key();
        self.step(
            "Create Directory with U-FFFE in its name",
            keyed(Call::new(PUT, &format!("/{DIRECTORY}?restype=directory"))),
            CREATED,
        )?;
        self.step(
            "Create File with U-FFFF in its name",
            keyed(
                Call::new(PUT, &format!("/{DIRECTORY}/{FILE}"))
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            CREATED,
        )?;
        self.step(
            "Create File with an ASCII name",
            keyed(
                Call::new(PUT, &format!("/{DIRECTORY}/plain.txt"))
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            CREATED,
        )?;
        self.step(
            "List Directories and Files of the share root",
            keyed(Call::new(GET, "?restype=directory&comp=list")),
            LISTED,
        )?;
        self.step(
            "List Directories and Files of the directory with a U-FFFF prefix",
            keyed(Call::new(
                GET,
                &format!("/{DIRECTORY}?restype=directory&comp=list&prefix=f%EF%BF%BF"),
            )),
            LISTED,
        )?;
        self.step(
            "List Directories and Files of the directory",
            keyed(Call::new(
                GET,
                &format!("/{DIRECTORY}?restype=directory&comp=list"),
            )),
            LISTED,
        )?;
        Ok(())
    }

    fn preflight(&self, origin: Option<&str>, method: Option<&str>, headers: Option<&str>) -> Call {
        let mut call = Call::new(OPTIONS, "/cors-probe").intent(None).anonymous();
        for (name, value) in [
            ("origin", origin),
            ("access-control-request-method", method),
            ("access-control-request-headers", headers),
        ] {
            if let Some(value) = value {
                call = call.header(name, value);
            }
        }
        call
    }

    /// Row F-32: CORS rules of the File service, set with a bearer token, answered anonymously.
    pub(super) fn service_cors(&mut self) -> Result<()> {
        // Azure leaves service management to Azure Resource Manager before 2024-11-04.
        let service = |call: Call| call.account().version(MANAGEMENT);
        self.step(
            "Set File Service Properties with one CORS rule",
            service(
                Call::new(PUT, PROPERTIES_PATH)
                    .header("content-type", "application/xml")
                    .body(CORS_RULE.as_bytes()),
            ),
            ACCEPTED,
        )?;
        // A new rule takes a few seconds to reach the preflight handler.
        for _ in 0..20 {
            let probe =
                self.fetch(self.preflight(Some(ORIGIN), Some("GET"), Some("x-ms-meta-trace")))?;
            if probe.status == 200 {
                break;
            }
            thread::sleep(Duration::from_secs(2));
        }
        self.step(
            "Preflight File Request that matches the rule",
            self.preflight(Some(ORIGIN), Some("GET"), Some("x-ms-meta-trace")),
            PREFLIGHT,
        )?;
        self.step(
            "Preflight File Request from a denied origin",
            self.preflight(Some(DENIED), Some("GET"), None),
            PREFLIGHT,
        )?;
        self.step(
            "Preflight File Request for a denied method",
            self.preflight(Some(ORIGIN), Some("DELETE"), None),
            PREFLIGHT,
        )?;
        self.step(
            "Preflight File Request with a denied request header",
            self.preflight(Some(ORIGIN), Some("GET"), Some("x-denied")),
            PREFLIGHT,
        )?;
        self.step(
            "Preflight File Request without an Origin",
            self.preflight(None, Some("GET"), None),
            PREFLIGHT,
        )?;
        self.step(
            "Preflight File Request without a request method",
            self.preflight(Some(ORIGIN), None, None),
            PREFLIGHT,
        )?;
        self.step(
            "List Shares with an Origin",
            Call::new(GET, "?comp=list&maxresults=1")
                .account()
                .intent(None)
                .shared_key()
                .header("origin", ORIGIN),
            DECORATED,
        )?;
        self.step(
            "Set File Service Properties restores the empty rules",
            service(
                Call::new(PUT, PROPERTIES_PATH)
                    .header("content-type", "application/xml")
                    .body(NO_CORS.as_bytes()),
            ),
            ACCEPTED,
        )?;
        self.step(
            "Get File Service Properties shows no rules",
            Call::new(GET, PROPERTIES_PATH)
                .account()
                .intent(None)
                .shared_key(),
            SETTINGS,
        )?;
        Ok(())
    }
}
