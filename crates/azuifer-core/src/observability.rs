//! Structured, default-redacting observability powered by Microsoft Oxidizer `observed`
//! and `data_privacy` (ADR-0078 Phase 2).
//!
//! Typed `#[observed::event(...)]` structs route through a process-wide [`observed::Sink`].
//! Every field without an explicit `#[unredacted]` marker is redacted through Azuifer's
//! [`data_privacy::RedactionEngine`] before reaching any processor.
//!
//! [`TracingBridgeProcessor`] forwards redacted `observed` events into the active `tracing`
//! subscriber so `--log-format json|text`, `--log-file`, `--silent`, `--debug`, and
//! `tracing-opentelemetry` spans keep their exact wire and CLI contracts.

use crate::privacy::MASK;
use data_privacy::{
    DataClass, RedactionEngine,
    simple_redactor::{SimpleRedactor, SimpleRedactorMode},
};
use observed::{
    FlushError, Severity, Sink, Value, emit, event,
    metadata::EventDescription,
    processing::{EventProcessor, EventView},
};
use std::{
    borrow::Cow,
    ops::ControlFlow,
    sync::{Arc, OnceLock, PoisonError, RwLock},
};
use tick::SimpleClock;

/// Operational metadata that never carries customer data or credentials.
pub const PUBLIC_DATA: DataClass = DataClass::new("azuifer", "public");

/// Secret or user-controlled data that must always be redacted before export.
pub const SENSITIVE_DATA: DataClass = DataClass::new("azuifer", "secret");

/// Builds Azuifer's default-redacting engine: every classified or fallback field renders as
/// `REDACTED` unless explicitly marked `#[unredacted]` on the event struct.
#[must_use]
pub fn redaction_engine() -> RedactionEngine {
    let replace = SimpleRedactor::with_mode(SimpleRedactorMode::Insert(Cow::Borrowed(MASK)));
    RedactionEngine::builder()
        .add_class_redactor(SENSITIVE_DATA, replace.clone())
        .set_fallback_redactor(replace)
        .build()
}

/// Event processor that runs every `observed` field through [`RedactionEngine`] and forwards
/// the redacted record into the active `tracing` subscriber.
pub struct TracingBridgeProcessor {
    redaction: RedactionEngine,
}

impl TracingBridgeProcessor {
    /// Creates a bridge processor backed by Azuifer's default-redacting engine.
    #[must_use]
    pub fn new() -> Self {
        Self {
            redaction: redaction_engine(),
        }
    }
}

impl Default for TracingBridgeProcessor {
    fn default() -> Self {
        Self::new()
    }
}

fn format_value(value: &Value) -> String {
    match value {
        Value::Bool(v) => v.to_string(),
        Value::I64(v) => v.to_string(),
        Value::U64(v) => v.to_string(),
        Value::F64(v) => v.to_string(),
        Value::String(text) => text.as_str().to_owned(),
        other => format!("{other:?}"),
    }
}

impl EventProcessor for TracingBridgeProcessor {
    fn is_interested(&self, description: &EventDescription) -> bool {
        description.log().is_some()
    }

    fn process(&self, event: &EventView<'_>) {
        let severity = event.severity().unwrap_or(Severity::Info);
        let body = event
            .body()
            .map(Cow::into_owned)
            .unwrap_or_else(|| event.name().to_owned());
        let mut fields: Vec<(&'static str, String)> = Vec::new();
        let _ = event.visit_fields(&mut |descriptor, get| {
            if descriptor.log().is_some() {
                let value = get(&self.redaction);
                fields.push((descriptor.field_name(), format_value(&value)));
            }
            ControlFlow::Continue(())
        });

        // Preserve exact structured fields asserted by compatibility-mode log tests.
        if event.name() == "azuifer.compat.ignored" {
            let field = |key: &str| -> &str {
                fields
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("")
            };
            tracing::warn!(
                event = event.name(),
                service = field("service"),
                request_id = field("request_id"),
                kind = field("kind"),
                name = field("name"),
                compatibility_mode = field("compatibility_mode"),
                "{body}"
            );
            return;
        }

        let detail = fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");

        match (severity, detail.is_empty()) {
            (Severity::Error | Severity::Fatal, true) => {
                tracing::error!(event = event.name(), "{body}");
            }
            (Severity::Error | Severity::Fatal, false) => {
                tracing::error!(event = event.name(), fields = %detail, "{body}");
            }
            (Severity::Warn, true) => {
                tracing::warn!(event = event.name(), "{body}");
            }
            (Severity::Warn, false) => {
                tracing::warn!(event = event.name(), fields = %detail, "{body}");
            }
            (Severity::Info, true) => {
                tracing::info!(event = event.name(), "{body}");
            }
            (Severity::Info, false) => {
                tracing::info!(event = event.name(), fields = %detail, "{body}");
            }
            (Severity::Debug, true) => {
                tracing::debug!(event = event.name(), "{body}");
            }
            (Severity::Debug, false) => {
                tracing::debug!(event = event.name(), fields = %detail, "{body}");
            }
            (Severity::Trace, true) => {
                tracing::trace!(event = event.name(), "{body}");
            }
            (Severity::Trace, false) => {
                tracing::trace!(event = event.name(), fields = %detail, "{body}");
            }
            (_, true) => {
                tracing::info!(event = event.name(), "{body}");
            }
            (_, false) => {
                tracing::info!(event = event.name(), fields = %detail, "{body}");
            }
        }
    }

    fn flush(&self) -> Result<(), FlushError> {
        Ok(())
    }
}

/// Builds an [`observed::Sink`] from the supplied processors using the system clock.
#[must_use]
pub fn build_sink(processors: Vec<Arc<dyn EventProcessor>>) -> Sink {
    Sink::builder("azuifer")
        .clock(SimpleClock::new_system())
        .processors(processors)
        .build()
}

/// Builds the default process sink forwarding redacted `observed` events into `tracing`.
#[must_use]
pub fn default_sink() -> Sink {
    build_sink(vec![Arc::new(TracingBridgeProcessor::new())])
}

fn global_sink() -> &'static RwLock<Sink> {
    static SINK: OnceLock<RwLock<Sink>> = OnceLock::new();
    SINK.get_or_init(|| RwLock::new(default_sink()))
}

/// Returns a clone of the process-wide `observed::Sink`.
#[must_use]
pub fn sink() -> Sink {
    global_sink()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Replaces the process-wide `observed::Sink` (called at telemetry startup).
pub fn install_sink(new_sink: Sink) {
    *global_sink()
        .write()
        .unwrap_or_else(PoisonError::into_inner) = new_sink;
}

/// Ensures Seismograph runtime recording stays disabled unless explicitly opted in.
pub fn disable_seismograph_recording() {
    seismograph::recorder(seismograph::recorder::Configuration::default());
}

/// Builds an OpenTelemetry [`opentelemetry_sdk::logs::SdkLoggerProvider`] registered with
/// Oxidizer's `observed_destination_stdout` log destination for structured stdout export.
pub fn build_stdout_logger_provider()
-> observed_destination_core::DestinationResult<opentelemetry_sdk::logs::SdkLoggerProvider> {
    use observed_destination_core::LoggerProviderBuilderExt as _;
    Ok(opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .register(observed_destination_stdout::stdout_logs())?
        .build())
}

/// Event processor that runs every `observed` field through [`RedactionEngine`] and emits a
/// redacted OpenTelemetry log record into an [`opentelemetry_sdk::logs::SdkLoggerProvider`].
pub struct OtelLogBridgeProcessor {
    provider: opentelemetry_sdk::logs::SdkLoggerProvider,
    redaction: RedactionEngine,
}

impl OtelLogBridgeProcessor {
    /// Creates an OpenTelemetry log processor backed by `provider` and Azuifer's redaction engine.
    #[must_use]
    pub fn new(provider: opentelemetry_sdk::logs::SdkLoggerProvider) -> Self {
        Self {
            provider,
            redaction: redaction_engine(),
        }
    }
}

impl EventProcessor for OtelLogBridgeProcessor {
    fn is_interested(&self, description: &EventDescription) -> bool {
        description.log().is_some()
    }

    fn process(&self, event: &EventView<'_>) {
        use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _};
        let logger = self.provider.logger("azuifer");
        let mut record = logger.create_log_record();
        record.set_event_name(event.name());
        if let Some(body) = event.body() {
            record.set_body(AnyValue::from(body.into_owned()));
        }
        let _ = event.visit_fields(&mut |descriptor, get| {
            if descriptor.log().is_some() {
                let rendered = format_value(&get(&self.redaction));
                record.add_attribute(descriptor.field_name(), rendered);
            }
            ControlFlow::Continue(())
        });
        logger.emit(record);
    }

    fn flush(&self) -> Result<(), FlushError> {
        let _ = self.provider.force_flush();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Typed, default-redacting `observed` events
// ---------------------------------------------------------------------------

#[event("azuifer.compat.ignored")]
#[warning("compatibility mode ignored an unknown request name")]
pub struct CompatIgnoredEvent<'a> {
    #[unredacted]
    pub service: &'static str,
    #[unredacted]
    pub request_id: &'a str,
    #[unredacted]
    pub kind: &'static str,
    #[unredacted]
    pub name: &'a str,
    #[unredacted]
    pub compatibility_mode: &'static str,
}

#[event("azuifer.extent.cleanup_deferred")]
#[warning("content cleanup deferred until recovery")]
pub struct ExtentCleanupDeferredEvent {
    #[unredacted]
    pub kind: String,
}

#[event("azuifer.fault.injected")]
#[warning("injected fault")]
pub struct FaultInjectedEvent<'a> {
    #[unredacted]
    pub service: &'static str,
    #[unredacted]
    pub rule_id: u64,
    #[unredacted]
    pub status: u64,
    #[unredacted]
    pub code: &'a str,
    #[unredacted]
    pub delay_ms: u64,
}

#[event("azuifer.fault.delay")]
#[info("injected delay")]
pub struct FaultDelayEvent {
    #[unredacted]
    pub service: &'static str,
    #[unredacted]
    pub rule_id: u64,
    #[unredacted]
    pub delay_ms: u64,
}

#[event("azuifer.oauth.rejected")]
#[info("bearer token rejected")]
pub struct OAuthRejectedEvent {
    #[unredacted]
    pub reason: &'static str,
}

#[event("azuifer.oauth.jwks_miss_refresh_failed")]
#[warning("could not refresh the JWKS after a key miss; keeping the previous keys")]
pub struct OAuthJwksMissRefreshFailedEvent {
    #[unredacted]
    pub error: String,
}

#[event("azuifer.oauth.jwks_refresh_failed")]
#[warning("could not refresh the JWKS; keeping the previous keys")]
pub struct OAuthJwksRefreshFailedEvent {
    #[unredacted]
    pub error: String,
}

#[event("azuifer.tls.accept_failed")]
#[warning("could not accept a connection")]
pub struct TlsAcceptFailedEvent {
    #[unredacted]
    pub error: String,
}

#[event("azuifer.tls.handshake_failed")]
#[debug("TLS handshake failed")]
pub struct TlsHandshakeFailedEvent {
    #[unredacted]
    pub peer: String,
    #[unredacted]
    pub error: String,
}

#[event("azuifer.tls.handshake_timeout")]
#[debug("TLS handshake timed out")]
pub struct TlsHandshakeTimeoutEvent {
    #[unredacted]
    pub peer: String,
}

#[event("azuifer.version.override")]
#[warning("serving a newer API version with the baseline's behavior")]
pub struct ApiVersionOverrideEvent<'a> {
    #[unredacted]
    pub service: &'static str,
    #[unredacted]
    pub requested_api_version: &'a str,
    #[unredacted]
    pub effective_api_version: &'a str,
}

#[event("azuifer.wire.header_encode_failed")]
#[error("could not encode response header")]
pub struct HeaderEncodeErrorEvent {
    #[unredacted]
    pub header: &'static str,
}

#[event("azuifer.wire.timestamp_out_of_range")]
#[error("metadata timestamp is outside the HTTP date range")]
pub struct TimestampRangeErrorEvent;

#[event("azuifer.server.listening")]
#[info("listening")]
pub struct ListeningEvent {
    #[unredacted]
    pub service: &'static str,
    #[unredacted]
    pub address: String,
}

#[event("azuifer.server.no_delay_failed")]
#[warning("could not turn off delayed sending for a connection; answers may take longer")]
pub struct NoDelayFailedEvent {
    #[unredacted]
    pub error: String,
}

#[event("azuifer.server.dev_key_non_loopback")]
#[warning(
    "serving the well-known public development Shared Key on a non-loopback interface; use only inside an isolated container or private development network"
)]
pub struct DevKeyNonLoopbackEvent {
    #[unredacted]
    pub account: &'static str,
}

#[event("azuifer.server.dev_key_any_origin")]
#[warning(
    "a CORS rule that allows every website (AllowedOrigins * or a pattern such as https://*) is in use together with the public development key: any website you visit can read, change and delete this data; set AZUIFER_ACCOUNT_KEY or name the origins"
)]
pub struct DevKeyAnyOriginEvent {
    #[unredacted]
    pub service: &'static str,
}

#[event("azuifer.server.admin_non_loopback")]
#[warning(
    "admin control enabled on a non-loopback listener; publish the admin port on 127.0.0.1 only"
)]
pub struct AdminNonLoopbackEvent {
    #[unredacted]
    pub control: &'static str,
    #[unredacted]
    pub admin: String,
}

#[event("azuifer.server.generated_certificate")]
#[info("using the generated development certificate")]
pub struct GeneratedCertificateEvent {
    #[unredacted]
    pub certificate: String,
}

#[event("azuifer.server.external_copy_enabled")]
#[info("copies from allowlisted external hosts are enabled")]
pub struct ExternalCopyEnabledEvent;

#[event("azuifer.account.service_disabled")]
#[info("request for an account not enabled on this service")]
pub struct AccountServiceDisabledEvent {
    #[unredacted]
    pub service: &'static str,
}

#[event("azuifer.admin_reset.reseed_failed")]
#[error("failed to reseed service after reset")]
pub struct AdminResetReseedFailedEvent {
    #[unredacted]
    pub service: &'static str,
    #[unredacted]
    pub error: String,
}

#[event("azuifer.admin_reset.completed")]
#[info("admin live reset completed")]
pub struct AdminResetCompletedEvent {
    #[unredacted]
    pub services: String,
    #[unredacted]
    pub reseeded: bool,
    #[unredacted]
    pub faults_cleared: bool,
    #[unredacted]
    pub clock_reset: bool,
}

#[event("azuifer.checkpoints.failed")]
#[error("checkpoint operation failed")]
pub struct CheckpointFailedEvent {
    #[unredacted]
    pub error: String,
}

#[event("azuifer.checkpoints.recovered_restore")]
#[warning("recovered interrupted checkpoint restore")]
pub struct CheckpointRecoveredRestoreEvent;

#[event("azuifer.seed.skipped")]
#[debug("skipping container seeds for account with neither blob nor dfs active")]
pub struct SeedSkippedEvent<'a> {
    #[unredacted]
    pub account: &'a str,
    #[unredacted]
    pub count: u64,
}

#[event("azuifer.seed.created")]
#[info("seeded resource")]
pub struct SeedCreatedEvent<'a> {
    #[unredacted]
    pub kind: &'static str,
    #[unredacted]
    pub account: &'a str,
    #[unredacted]
    pub name: &'a str,
}

#[event("azuifer.seed.preserved")]
#[debug("seeded resource already exists; preserving state")]
pub struct SeedPreservedEvent<'a> {
    #[unredacted]
    pub kind: &'static str,
    #[unredacted]
    pub account: &'a str,
    #[unredacted]
    pub name: &'a str,
}

#[event("azuifer.telemetry.otlp_flush_incomplete")]
#[warning("the OTLP exporters did not flush completely")]
pub struct OtlpFlushIncompleteEvent;

/// Emits a typed `observed` event through Azuifer's active process sink.
pub fn record<E: observed::Event>(event: E) {
    let sink = sink();
    emit!(sink, event);
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_privacy::Sensitive;
    use observed_destination_core::LoggerProviderBuilderExt as _;
    use observed_destination_memory::memory_logs;
    use opentelemetry_sdk::logs::{InMemoryLogExporter, SdkLoggerProvider};

    #[event("azuifer.test.secret_guard")]
    #[info("checking redaction")]
    struct SecretGuardEvent {
        #[unredacted]
        service: &'static str,
        token: Sensitive<&'static str>,
    }

    #[test]
    fn typed_events_redact_sensitive_fields_before_reaching_memory_destination() {
        let exporter = InMemoryLogExporter::default();
        let provider = SdkLoggerProvider::builder()
            .register(memory_logs(exporter.clone()))
            .unwrap()
            .build();
        let processor = Arc::new(OtelLogBridgeProcessor::new(provider.clone()));
        let sink = build_sink(vec![processor]);

        emit!(
            sink,
            SecretGuardEvent {
                service: "blob",
                token: Sensitive::new("SUPER-SECRET-SAS-TOKEN", SENSITIVE_DATA),
            }
        );
        emit!(
            sink,
            ListeningEvent {
                service: "admin",
                address: "127.0.0.1:10005".to_owned(),
            }
        );

        let logs = exporter.get_emitted_logs().unwrap();
        assert_eq!(logs.len(), 2);
        assert_eq!(
            logs[0].record.event_name(),
            Some("azuifer.test.secret_guard")
        );
        assert_eq!(
            logs[1].record.event_name(),
            Some("azuifer.server.listening")
        );

        let dumped = format!("{:?}", logs[0].record);
        assert!(
            !dumped.contains("SUPER-SECRET-SAS-TOKEN"),
            "secret leaked into observed record: {dumped}"
        );
        assert!(dumped.contains(MASK), "expected REDACTED marker: {dumped}");
        assert!(dumped.contains("blob"), "expected public field: {dumped}");

        provider.shutdown().unwrap();
    }

    #[test]
    fn stdout_logger_provider_builds_and_shuts_down_cleanly() {
        let provider = build_stdout_logger_provider().unwrap();
        provider.shutdown().unwrap();
    }

    #[test]
    fn seismograph_recording_can_be_explicitly_kept_disabled() {
        disable_seismograph_recording();
    }
}
