"""Throwaway: other step sizes, and more than one large flush at once."""
from pathlib import Path
import sys

path = Path(sys.argv[1], "crates/azuifer-core/src/durable.rs")
text = path.read_text(encoding="utf-8")
for old, new in (
    ("STEP: usize = 2 << 20;", f"STEP: usize = {sys.argv[2]} << 20;\nconst AT_ONCE: usize = {sys.argv[3]};"),
    ("taken: bool,", "taken: usize,"),
    ("!self.taken\n", "self.taken < AT_ONCE\n"),
    ("taken: false,", "taken: 0,"),
    ("state.taken = true;", "state.taken += 1;"),
    ("self.0.state().taken = false;", "self.0.state().taken -= 1;"),
):
    assert text.count(old) == 1, old
    text = text.replace(old, new)
path.write_text(text, encoding="utf-8")
