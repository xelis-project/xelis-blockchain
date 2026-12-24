use std::mem;

use async_trait::async_trait;
use crate::core::{
    error::BlockchainError,
    storage::{SnapshotProvider, memory::MemoryStorageState},
};
use super::super::MemoryStorage;

#[async_trait]
impl SnapshotProvider for MemoryStorage {
    type Snapshot = MemoryStorageState;

    async fn has_snapshot(&self) -> Result<bool, BlockchainError> {
        Ok(self.base.is_some())
    }

    async fn start_snapshot(&mut self) -> Result<Option<Self::Snapshot>, BlockchainError> {
        let state = self.state.clone_mut();
        if self.base.is_none() {
            self.base = Some(state);
            Ok(None)
        } else {
            Ok(Some(mem::replace(&mut self.state, state)))
        }
    }

    async fn end_snapshot(&mut self, apply: bool) -> Result<(), BlockchainError> {
        let base = self.base.take()
            .ok_or(BlockchainError::CommitPointNotStarted)?;

        if !apply {
            self.state = base;
        }

        Ok(())
    }

    fn swap_snapshot(&mut self, snapshot: Option<Self::Snapshot>) -> Result<Option<Self::Snapshot>, BlockchainError> {
        let had_snapshot = self.base.is_some();
        let next = match snapshot {
            Some(snapshot) => Some(snapshot),
            // No more snapshot: the base is visible again
            None => self.base.take(),
        };

        let Some(next) = next else {
            return Ok(None)
        };

        let previous = mem::replace(&mut self.state, next);
        if had_snapshot {
            Ok(Some(previous))
        } else {
            self.base = Some(previous);
            Ok(None)
        }
    }
}
