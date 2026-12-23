"""Throwaway: TCP_NODELAY on every build, and switches for the suspects on the newer one."""
from pathlib import Path
import sys

root = Path(sys.argv[1])


def change(path, *pairs):
    file = root / path
    text = file.read_text(encoding="utf-8")
    for old, new in pairs:
        assert text.count(old) >= 1, (path, old)
        text = text.replace(old, new, 1)
    file.write_text(text, encoding="utf-8")


change("src/server.rs", (
    "BoundListener::Plain(listener) => {",
    """BoundListener::Plain(listener) => {
                    let listener = axum::serve::ListenerExt::tap_io(listener, |s| {
                        let _ = s.set_nodelay(true);
                    });""",
))
if "switches" in sys.argv[2:]:
    change("crates/azuifer-core/src/lib.rs", ("pub mod memory;", """pub mod memory;
pub fn skipped(name: &str) -> bool {
    static SKIP: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SKIP.get_or_init(|| std::env::var("CAUSE_SKIP").unwrap_or_default())
        .contains(name)
}"""))
    change(
        "crates/azuifer-core/src/memory.rs",
        ("        let (pages, size) = pages(db)?;\n        let held",
         '        if crate::skipped("mem") {\n            return Ok(());\n        }\n'
         "        let (pages, size) = pages(db)?;\n        let held"),
        ("        if let Err(error) = self.try_settle(db) {",
         '        if crate::skipped("mem") {\n            return;\n        }\n'
         "        if let Err(error) = self.try_settle(db) {"),
    )
    guard = "host_guard::attach(router, service, version, &config, &admin_access)"
    change("src/server.rs", (
        f"let router = {guard};",
        f'let router = if azuifer_core::skipped("host") {{ router }} else {{ {guard} }};',
    ))
    change("src/telemetry.rs", (
        "    let layer = tracing_subscriber::fmt::layer().with_writer(writer);",
        """    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    let writer = if azuifer_core::skipped("log") {
        BoxMakeWriter::new(std::io::stderr)
    } else {
        BoxMakeWriter::new(writer)
    };
    let layer = tracing_subscriber::fmt::layer().with_writer(writer);""",
    ))
