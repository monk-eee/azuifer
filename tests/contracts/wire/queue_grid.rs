//! The Queue authorization grid (recording-plan row Q-13): each operation once with every
//! credential the manifest advertises for it that no earlier journey recorded.

use super::{
    Show,
    probe::{BASELINE, Call, Probe},
    queue_keys::{MESSAGE, escape},
};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Method;
use sha2::Sha256;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const POST: Method = Method::POST;
const DELETE: Method = Method::DELETE;

const NO_PROPERTIES: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><Logging><Version>1.0</Version><Read>false</Read><Write>false</Write><Delete>false</Delete><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></Logging><HourMetrics><Version>1.0</Version><Enabled>false</Enabled><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></HourMetrics><MinuteMetrics><Version>1.0</Version><Enabled>false</Enabled><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></MinuteMetrics><Cors /></StorageServiceProperties>";
const ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>grid</Id><AccessPolicy><Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";

/// The credentials of the grid. Bearer is the default of a `Call`.
#[derive(Clone, Copy)]
enum Auth {
    Key,
    Lite,
    Account,
    Service,
}

impl Auth {
    fn label(self) -> &'static str {
        match self {
            Self::Key => "Shared Key",
            Self::Lite => "Shared Key Lite",
            Self::Account => "Account SAS",
            Self::Service => "Service SAS",
        }
    }
}

const KEYED: [Auth; 3] = [Auth::Key, Auth::Lite, Auth::Account];

impl Probe<'_> {
    /// An Account SAS for the Queue service with every permission and resource type, so the
    /// credential itself is never what an operation is refused for.
    fn queue_account_sas(&self) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let (sp, se) = ("rwdlacup", "2099-01-01T00:00:00Z");
        let to_sign = format!("{account}\n{sp}\nq\nsco\n\n{se}\n\n\n{BASELINE}\n\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
        Ok(format!(
            "sv={BASELINE}&ss=q&srt=sco&sp={sp}&se={}&sig={sig}",
            escape(se)
        ))
    }

    /// `call` signed, or carrying a SAS, as `auth`.
    fn queue_grid_call(&self, auth: Auth, call: Call) -> Result<Call> {
        Ok(match auth {
            Auth::Key => call.shared_key(),
            Auth::Lite => call.shared_key_lite(),
            Auth::Account => call.with_sas(&self.queue_account_sas()?),
            Auth::Service => call.with_sas(&self.queue_sas(Some("raup"), None)?),
        })
    }

    /// A message left invisible for two minutes, as its ID and receipt (unrecorded setup).
    fn leased_message(&self) -> Result<(String, String)> {
        self.setup(
            Call::blob(POST, "/messages").body(MESSAGE.as_bytes()),
            201,
            "seed a message",
        )?;
        let reply = self.fetch(Call::blob(GET, "/messages?visibilitytimeout=120"))?;
        ensure!(
            reply.status == 200,
            "lease a message: HTTP {}",
            reply.status
        );
        let id = reply.element("MessageId").context("no MessageId")?;
        let receipt = reply.element("PopReceipt").context("no PopReceipt")?;
        Ok((id, escape(&receipt)))
    }

    /// Row Q-13: the service-level operations, and Create and Delete Queue.
    pub(super) fn queue_grid_service(&mut self) -> Result<()> {
        let plain = Show::default();
        let properties = "?restype=service&comp=properties";
        for auth in KEYED {
            let call = Call::blob(PUT, properties)
                .account()
                .body(NO_PROPERTIES.as_bytes());
            let call = self.queue_grid_call(auth, call)?;
            self.step(
                &format!("Set Queue Service Properties with {}", auth.label()),
                call,
                plain,
            )?;
        }
        for auth in KEYED {
            let call = self.queue_grid_call(auth, Call::blob(GET, properties).account())?;
            self.step(
                &format!("Get Queue Service Properties with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        let list = format!("?comp=list&prefix={}", self.share());
        for auth in KEYED {
            let call = self.queue_grid_call(auth, Call::blob(GET, &list).account())?;
            self.step(
                &format!("List Queues with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        for (queue, auth) in [("-a", Auth::Key), ("-b", Auth::Lite), ("-c", Auth::Account)] {
            let create = self.queue_grid_call(auth, Call::blob(PUT, queue))?;
            self.step(
                &format!("Create Queue with {}", auth.label()),
                create,
                plain,
            )?;
            let delete = self.queue_grid_call(auth, Call::blob(DELETE, queue))?;
            self.step(
                &format!("Delete Queue with {}", auth.label()),
                delete,
                plain,
            )?;
        }
        Ok(())
    }

    /// Row Q-14: queue metadata and access policies, and a preflight carrying a bearer token.
    pub(super) fn queue_grid_metadata_acl(&mut self) -> Result<()> {
        let plain = Show::default();
        let metadata = "?comp=metadata";
        for auth in KEYED {
            let call = Call::blob(PUT, metadata).header("x-ms-meta-grid", "one");
            let call = self.queue_grid_call(auth, call)?;
            self.step(
                &format!("Set Queue Metadata with {}", auth.label()),
                call,
                plain,
            )?;
        }
        let read = Show::empty_body(&["x-ms-approximate-messages-count"], &["x-ms-meta-grid"]);
        for auth in [Auth::Key, Auth::Lite, Auth::Account, Auth::Service] {
            let call = self.queue_grid_call(auth, Call::blob(GET, metadata))?;
            self.step(
                &format!("Get Queue Metadata with {}", auth.label()),
                call,
                read,
            )?;
        }
        let acl = "?comp=acl";
        for auth in [Auth::Lite, Auth::Account] {
            let call = self.queue_grid_call(auth, Call::blob(GET, acl))?;
            self.step(
                &format!("Get Queue ACL with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        for auth in [Auth::Lite, Auth::Account] {
            let call = self.queue_grid_call(auth, Call::blob(PUT, acl).body(ACL.as_bytes()))?;
            self.step(&format!("Set Queue ACL with {}", auth.label()), call, plain)?;
        }
        self.step(
            "Set Queue ACL with a bearer token",
            Call::blob(PUT, acl).body(ACL.as_bytes()),
            plain,
        )?;
        self.step(
            "Preflight Queue Request with a bearer token",
            Call::blob(Method::OPTIONS, "/messages")
                .header("origin", "https://grid.example")
                .header("access-control-request-method", "GET"),
            plain,
        )?;
        Ok(())
    }

    /// Row Q-15: Put, Peek and Get Messages.
    pub(super) fn queue_grid_read(&mut self) -> Result<()> {
        for auth in KEYED {
            let call =
                self.queue_grid_call(auth, Call::blob(POST, "/messages").body(MESSAGE.as_bytes()))?;
            self.step(
                &format!("Put Message with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        for auth in KEYED {
            let call = self.queue_grid_call(auth, Call::blob(GET, "/messages?peekonly=true"))?;
            self.step(
                &format!("Peek Messages with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        for auth in [Auth::Key, Auth::Lite, Auth::Account, Auth::Service] {
            self.setup(
                Call::blob(POST, "/messages").body(MESSAGE.as_bytes()),
                201,
                "seed a message",
            )?;
            let call = self.queue_grid_call(auth, Call::blob(GET, "/messages?numofmessages=1"))?;
            self.step(
                &format!("Get Messages with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        Ok(())
    }

    /// Row Q-16: Update, Delete and Clear Messages.
    pub(super) fn queue_grid_write(&mut self) -> Result<()> {
        let plain = Show::default();
        let updated = Show::empty_body(&["x-ms-popreceipt", "x-ms-time-next-visible"], &[]);
        for auth in [Auth::Key, Auth::Lite, Auth::Account, Auth::Service] {
            let (id, receipt) = self.leased_message()?;
            let path = format!("/messages/{id}?popreceipt={receipt}&visibilitytimeout=30");
            let call =
                self.queue_grid_call(auth, Call::blob(PUT, &path).body(MESSAGE.as_bytes()))?;
            self.step(
                &format!("Update Message with {}", auth.label()),
                call,
                updated,
            )?;
        }
        for auth in [Auth::Key, Auth::Lite, Auth::Account, Auth::Service] {
            let (id, receipt) = self.leased_message()?;
            let path = format!("/messages/{id}?popreceipt={receipt}");
            let call = self.queue_grid_call(auth, Call::blob(DELETE, &path))?;
            self.step(
                &format!("Delete Message with {}", auth.label()),
                call,
                plain,
            )?;
        }
        for auth in KEYED {
            let call = self.queue_grid_call(auth, Call::blob(DELETE, "/messages"))?;
            self.step(
                &format!("Clear Messages with {}", auth.label()),
                call,
                plain,
            )?;
        }
        Ok(())
    }
}
