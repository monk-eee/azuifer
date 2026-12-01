use super::Store;
use crate::checkpoints::image::{Engine, Image};

impl Store {
    pub(crate) fn capture_checkpoint(&self, image: &mut Image) -> anyhow::Result<()> {
        let db = self
            .0
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("queue lock poisoned"))?;
        image.capture(Engine::Queue, &db, None)
    }

    pub(crate) fn restore_checkpoint(&self, image: &Image) -> anyhow::Result<()> {
        let mut db = self
            .0
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("queue lock poisoned"))?;
        image.restore(Engine::Queue, &mut db, None)
    }
}
