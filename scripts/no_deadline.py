"""Throwaway: the measured commit without the staged_blobs writes, to attribute their cost."""
import re
import sys
from pathlib import Path

path = Path(sys.argv[1], "crates/azuifer-blob/src/store/uncommitted.rs")
text = path.read_text(encoding="utf-8")
for name in ("extend", "forget"):
    text, count = re.subn(r"(pub\(super\) fn " + name + r"\([^)]*\) -> Result<\(\)> \{\n)",
                          r"\1    if true {\n        return Ok(());\n    }\n", text)
    assert count == 1, name
path.write_text(text, encoding="utf-8", newline="\n")
