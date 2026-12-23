"""Throwaway: a switch that leaves out the span fields nothing prints."""
from pathlib import Path
import sys

file = Path(sys.argv[1], "src/telemetry.rs")
text = file.read_text(encoding="utf-8")
for old in (
    'span.record("http.response.status_code", status.as_u16());',
    'span.record("azuifer.request_id", request_id);',
):
    assert text.count(old) == 1, old
    text = text.replace(old, "if !skipped() { " + old + " }")
text += '''
fn skipped() -> bool {
    static SKIP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SKIP.get_or_init(|| std::env::var("CAUSE_SKIP").is_ok_and(|skip| skip.contains("trace")))
}
'''
file.write_text(text, encoding="utf-8")
