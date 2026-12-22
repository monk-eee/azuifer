//! The size limits and why each has its value (ADR-0084). Defaults are Azure's own limits at the
//! `2023-11-03` baseline every request version is served with; flags only lower them, so a test can
//! reach a limit with a small body. Sizes and error codes:
//! <https://learn.microsoft.com/rest/api/storageservices/put-blob#remarks>.

use super::MIB;
use crate::error::{Result, ensure};
use ohno::IntoAppError as _;
use sysinfo::{MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};

/// Put Blob: 5,000 MiB in one request since version 2019-12-12.
pub(super) const PUT_BLOB: u64 = 5000 * MIB;
/// Put Block: 4,000 MiB since version 2019-12-12.
pub(super) const PUT_BLOCK: u64 = 4000 * MIB;
/// Put Block List, and so a Data Lake file: 50,000 blocks of 4,000 MiB, about 190.7 TiB.
pub(super) const ASSEMBLED_BLOB: u64 = 50_000 * PUT_BLOCK;

/// What `--in-memory` keeps by default: a quarter of the machine's memory, or of the container's when
/// a cgroup sets less. The rest is for requests in progress, SQLite and what the allocator holds
/// back; at half, small containers were killed under load (`tests/memory_limit_sdk.py`). This is not an Azure limit. The content is the process's own memory, so
/// without a bound a large upload would end with the process killed instead of a clear `507`.
/// Azurite bounds its in-memory store the same way.
pub(super) fn memory() -> Result<u64> {
    let mut system = System::new_with_specifics(
        RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
    )
    .into_app_err("could not read how much memory this machine has; set --memory-limit")?;
    let own = sysinfo::get_current_pid().ok().and_then(|pid| {
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            false,
            ProcessRefreshKind::nothing(),
        );
        system.process(pid)?.cgroup_limits()
    });
    // A container that hides the path of its cgroup still shows its limits at the usual place.
    let limit = [own, system.cgroup_limits()]
        .into_iter()
        .flatten()
        .map(|limits| limits.total_memory)
        .fold(system.total_memory(), u64::min);
    Ok(limit / 4)
}

/// Refuses zero, which would turn a limit into a refusal of everything.
pub(super) fn at_least_one(name: &str, value: u64) -> Result<u64> {
    ensure!(value >= 1, "{name} must be at least 1");
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_memory_limit_follows_the_machine() {
        let limit = memory().unwrap();
        assert!(limit > 0);
        assert_eq!(
            limit,
            memory().unwrap(),
            "the default does not depend on free memory"
        );
    }
}
