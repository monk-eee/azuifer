"""Throwaway: a checkout that starts a blocking thread whenever none is idle."""
from pathlib import Path
import shutil
import sys

checkout = Path(sys.argv[1]).resolve()
source = next((Path.home() / ".cargo/registry/src").glob("*/azuniverse-runtime-0.3.0"))
runtime = checkout.parent / (checkout.name + "-runtime")
shutil.copytree(source, runtime)
shutil.copy(Path(__file__).with_name("threads.rs"), runtime / "src/threads.rs")


def change(path, *pairs):
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


change(runtime / "src/lib.rs", ("mod shutdown;", "mod shutdown;\nmod threads;"))
change(runtime / "src/boot.rs",
    ("use arty::runtime::{Runtime, ThreadPool};", "use arty::runtime::Runtime;"),
    ('.thread_name(format!("{}-reactor", options.name))',
     '.max_blocking_threads(options.blocking_threads.max(1)).on_thread_start(crate::threads::use_every_cpu())'),
    ("ThreadPool::per_processor().max_blocking_threads(options.blocking_threads.max(1)),",
     "crate::threads::Threads::new(reactor.handle().clone()),"))
with open(runtime / "Cargo.toml", "a", encoding="utf-8") as file:
    file.write("\n[target.'cfg(target_os = \"linux\")'.dependencies.many_cpus]\nversion = \"2.4\"\n")
with open(checkout / "Cargo.toml", "a", encoding="utf-8") as file:
    file.write(f"\n[patch.crates-io]\nazuniverse-runtime = {{ path = '{runtime.as_posix()}' }}\n")
