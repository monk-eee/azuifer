use super::{Store, runtime_metrics};

impl Store {
    pub fn with_db<T>(
        &self,
        f: impl FnOnce(&mut rusqlite::Connection) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let mut db = runtime_metrics::lock(
            runtime_metrics::Store::Queue,
            &self.0.db,
            runtime_metrics::Access::Write,
        );
        let value = f(&mut db);
        if let Some(memory) = &self.0.memory {
            memory.replaced(&db);
        }
        value
    }
}
