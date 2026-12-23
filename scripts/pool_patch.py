"""Throwaway: POOL=n starts n blocking threads before serving, instead of one."""
from pathlib import Path
import sys

file = Path(sys.argv[1], "src/boot.rs")
text = file.read_text(encoding="utf-8")
old = "azuniverse_runtime::boot::block_on_with(&options, |_| factory())"
assert text.count(old) == 1
text = text.replace(old, """azuniverse_runtime::boot::block_on_with(&options, |_| {
        warm();
        factory()
    })""")
marker = "#[cfg(test)]\nmod tests"
assert text.count(marker) == 1
text = text.replace(marker, """fn warm() {
    let threads: usize = std::env::var("POOL").ok().and_then(|n| n.parse().ok()).unwrap_or(0);
    let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    // The pool adds a thread for every sixth job per thread.
    for _ in 0..threads * 5 {
        let gate = gate.clone();
        drop(azuifer_core::exec::spawn_blocking(move || {
            let open = gate.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            drop(gate.1.wait_while(open, |open| !*open));
        }));
    }
    *gate.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    gate.1.notify_all();
}

""" + marker)
file.write_text(text, encoding="utf-8")
