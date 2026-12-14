use std::{collections::HashMap, sync::Arc};

use indexmap::IndexSet;
use xelis_vm::EnvironmentError;

use crate::crypto::Hash;
use super::{ScheduledExecution, ScheduledExecutionKind};

#[derive(Debug, Clone, Default)]
pub struct ExecutionsChanges {
    // Registered executions during the current execution
    pub executions: HashMap<Arc<Hash>, ScheduledExecution>,
    // A contract may have several of them, one per execution topoheight,
    // so they are keyed by the execution hash and not by the contract
    pub at_topoheight: IndexSet<Arc<Hash>>,
    // Hashes of scheduled executions to trigger at the end of the block
    pub block_end: IndexSet<Arc<Hash>>,
}

pub struct ExecutionsManager<'a> {
    // In case we are in a scheduled execution already, prevent from
    // recursive scheduling
    pub allow_executions: bool,
    // all scheduled executions in the global chain state
    pub global_executions: &'a HashMap<Arc<Hash>, ScheduledExecution>,
    pub changes: ExecutionsChanges,
}

impl<'a> ExecutionsManager<'a> {
    pub fn contains_key(&self, hash: &Hash) -> bool {
        self.global_executions.contains_key(hash) || self.changes.executions.contains_key(hash)
    }

    pub fn get(&self, hash: &Hash) -> Result<&ScheduledExecution, EnvironmentError> {
        if let Some(execution) = self.changes.executions.get(hash) {
            Ok(execution)
        } else {
            self.global_executions.get(hash)
                .ok_or(EnvironmentError::Static("scheduled execution not found in cache"))
        }
    }

    pub fn get_mut(&mut self, hash: &Hash) -> Result<&mut ScheduledExecution, EnvironmentError> {
        if !self.changes.executions.contains_key(hash) {
            let execution = self.global_executions.get(hash)
                .cloned()
                .ok_or(EnvironmentError::Static("scheduled execution not found in global cache"))?;
            self.changes.executions.insert(execution.hash.clone(), execution);
        }

        self.changes.executions.get_mut(hash)
            .ok_or(EnvironmentError::Static("scheduled execution not found in cache"))
    }

    pub fn insert(&mut self, execution: ScheduledExecution) -> bool {
        if self.global_executions.contains_key(&execution.hash) || self.changes.executions.contains_key(&execution.hash) {
            return false
        }

        match &execution.kind {
            ScheduledExecutionKind::TopoHeight { .. } => {
                if !self.changes.at_topoheight.insert(execution.hash.clone()) {
                    return false
                }
            },
            ScheduledExecutionKind::BlockEnd => {
                if !self.changes.block_end.insert(execution.hash.clone()) {
                    return false
                }
            }
        };

        self.changes.executions.insert(execution.hash.clone(), execution).is_none()
    }
}

#[cfg(test)]
mod tests {
    use crate::contract::Source;
    use super::*;

    #[test]
    fn global_execution_is_copied_before_mutation() {
        let hash = Arc::new(Hash::zero());
        let execution = ScheduledExecution::try_new(
            hash.clone(),
            Hash::zero(),
            0,
            Vec::new(),
            ScheduledExecutionKind::BlockEnd,
            [(Source::Contract(Hash::zero()), 10)].into(),
        ).unwrap();
        let global_executions = [(hash.clone(), execution)].into_iter().collect();
        let mut manager = ExecutionsManager {
            allow_executions: true,
            global_executions: &global_executions,
            changes: Default::default(),
        };

        manager.get_mut(hash.as_ref()).unwrap().increase_max_gas(Source::Contract(Hash::zero()), 10).unwrap();

        assert_eq!(global_executions.get(hash.as_ref()).unwrap().max_gas(), 10);
        assert_eq!(manager.get(hash.as_ref()).unwrap().max_gas(), 20);
        assert_eq!(manager.changes.executions.get(hash.as_ref()).unwrap().max_gas(), 20);
    }

    fn topoheight_execution(contract: &Hash, execution_topoheight: u64) -> ScheduledExecution {
        let kind = ScheduledExecutionKind::TopoHeight { execution_topoheight, registration_topoheight: 1 };
        ScheduledExecution::try_new(
            Arc::new(kind.get_hash(contract, &Hash::zero())),
            contract.clone(),
            0,
            Vec::new(),
            kind,
            [(Source::Contract(contract.clone()), 10)].into(),
        ).unwrap()
    }

    #[test]
    fn contract_can_schedule_several_topoheights() {
        let contract = Hash::zero();
        let global_executions = HashMap::new();
        let mut manager = ExecutionsManager {
            allow_executions: true,
            global_executions: &global_executions,
            changes: Default::default(),
        };

        assert!(manager.insert(topoheight_execution(&contract, 10)));
        assert!(manager.insert(topoheight_execution(&contract, 20)));
        // Same execution topoheight is still rejected
        assert!(!manager.insert(topoheight_execution(&contract, 10)));

        assert_eq!(manager.changes.at_topoheight.len(), 2);
        assert_eq!(manager.changes.executions.len(), 2);
    }

    #[test]
    fn merged_topoheight_executions_are_not_overwritten() {
        let contract = Hash::zero();
        let mut block_changes = ExecutionsChanges::default();

        // Two separate invocations in the same block, same contract
        for execution_topoheight in [10, 20] {
            let global_executions = block_changes.executions.clone();
            let mut manager = ExecutionsManager {
                allow_executions: true,
                global_executions: &global_executions,
                changes: Default::default(),
            };
            assert!(manager.insert(topoheight_execution(&contract, execution_topoheight)));

            let mut changes = manager.changes;
            block_changes.executions.extend(changes.executions);
            block_changes.at_topoheight.append(&mut changes.at_topoheight);
        }

        assert_eq!(block_changes.at_topoheight.len(), 2);
        for hash in block_changes.at_topoheight.iter() {
            assert!(block_changes.executions.contains_key(hash));
        }
    }
}
