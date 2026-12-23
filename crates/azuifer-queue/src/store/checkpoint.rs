use super::Store;

impl Store {
    pub fn with_db<T>(
        &self,
        f: impl FnOnce(&mut rusqlite::Connection) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let mut db = self
            .0
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("queue lock poisoned"))?;
        let value = f(&mut db);
        if let Some(memory) = &self.0.memory {
            memory.replaced(&db);
        }
        value
    }
}
