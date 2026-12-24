"""Throwaway: azuniverse 0.3.9 in ../az with the blocking pool of 0.3.7 (old), or without patience (eager), or without private files (open)."""
import subprocess, sys
from pathlib import Path
kind, az, product = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
src = az / "crates/azuniverse-runtime/src"
subprocess.run(["git", "-C", str(az), "checkout", "-q", "v0.3.9", "--", "."], check=True)
def edit(path, old, new):
    text = path.read_text(encoding="utf-8"); assert text.count(old) == 1, (path, old, text.count(old))
    path.write_text(text.replace(old, new), encoding="utf-8")
if kind == "old":
    subprocess.run(["git", "-C", str(az), "checkout", "-q", "v0.3.7", "--", "crates/azuniverse-runtime/src/threads.rs"], check=True)
    edit(src / "boot.rs", """Threads::new(
            &options.name,
            options.blocking_threads,
            reactor.handle().clone(),
        )""", "Threads::new(reactor.handle().clone())")
elif kind == "eager":
    edit(src / "blocking.rs", "const PATIENCE: Duration = Duration::from_micros(250);", "const PATIENCE: Duration = Duration::ZERO;")
elif kind == "open":
    for start, stop in (("pub fn prepare_data_dir(path: &Path) -> io::Result<()> {", "return fs::create_dir_all(path);"),
                        ("pub fn keep_private(path: &Path) -> Result<(), NotPrivate> {", "return Ok(());"),
                        ("pub fn keep_private_or_warn(path: &Path) {", "return;"),
                        ("pub fn keep_database_private(path: &Path) -> io::Result<bool> {", "return Ok(false);")):
        edit(src / "private_files.rs", start, start + " if true { " + stop + " }")
manifest = product / "Cargo.toml"
text = manifest.read_text(encoding="utf-8").split("\n[patch.crates-io]\n")[0]
text += "\n[patch.crates-io]\n" + "".join(f'azuniverse-{c} = {{ path = "{(az / "crates" / ("azuniverse-" + c)).resolve().as_posix()}" }}\n'
    for c in ("clock", "faults", "http", "identity", "runtime", "seed", "tls", "store", "testkit", "trace"))
manifest.write_text(text, encoding="utf-8")
