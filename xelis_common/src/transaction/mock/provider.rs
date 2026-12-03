use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use matriochka::Error;
use xelis_vm::{OwnedValue, tid};

use crate::{
    account::CiphertextCache,
    asset::AssetData,
    block::*,
    contract::{
        ContractModule,
        ContractProvider,
        ContractStorage,
    },
    crypto::{Hash, PublicKey},
};

#[derive(Debug, Default, Clone)]
pub struct MockStorageProvider {
    pub contracts: HashMap<Hash, HashMap<OwnedValue, (TopoHeight, Option<OwnedValue>)>>,
    // Stored event callbacks registrations: (contract, event id, listener)
    pub event_callbacks: HashSet<(Hash, u64, Hash)>,
}

tid!(MockStorageProvider);

#[async_trait]
impl ContractStorage for MockStorageProvider {
    async fn load_data(
        &self,
        contract: &Hash,
        key: &OwnedValue,
        _: TopoHeight,
    ) -> Result<Option<(TopoHeight, Option<OwnedValue>)>, Error> {
        Ok(self.contracts.get(contract).and_then(|c| c.get(key).cloned()))
    }

    async fn load_data_latest_topoheight(
        &self,
        contract: &Hash,
        key: &OwnedValue,
        _: TopoHeight,
    ) -> Result<Option<TopoHeight>, Error> {
        Ok(self
            .contracts
            .get(contract)
            .and_then(|c| c.get(key))
            .map(|(topo, _)| *topo))
    }

    async fn has_contract(&self, contract: &Hash, _: TopoHeight) -> Result<bool, Error> {
        Ok(self.contracts.contains_key(contract))
    }
}

#[async_trait]
impl<'ty> ContractProvider<'ty> for MockStorageProvider {
    async fn get_contract_balance_for_asset(
        &self,
        _: &Hash,
        _: &Hash,
        _: TopoHeight,
    ) -> Result<Option<(TopoHeight, u64)>, Error> {
        Ok(None)
    }

    async fn get_account_balance_for_asset(
        &self,
        _: &PublicKey,
        _: &Hash,
        _: TopoHeight,
    ) -> Result<Option<(TopoHeight, CiphertextCache)>, Error> {
        Ok(None)
    }

    async fn has_scheduled_execution_at_topoheight(
        &self,
        _: &Hash,
        _: TopoHeight,
    ) -> Result<bool, Error> {
        Ok(false)
    }

    async fn asset_exists(&self, _: &Hash, _: TopoHeight) -> Result<bool, Error> {
        Ok(false)
    }

    async fn load_asset_data(
        &self,
        _: &Hash,
        _: TopoHeight,
    ) -> Result<Option<(TopoHeight, AssetData)>, Error> {
        Ok(None)
    }

    async fn load_asset_circulating_supply(
        &self,
        _: &Hash,
        _: TopoHeight,
    ) -> Result<(TopoHeight, u64), Error> {
        Ok((0, 0))
    }

    async fn account_exists(
        &self,
        _: &PublicKey,
        _: TopoHeight,
    ) -> Result<bool, Error> {
        Ok(false)
    }

    async fn load_contract_module(
        &self,
        _: &Hash,
        _: TopoHeight,
    ) -> Result<Option<(TopoHeight, Option<ContractModule>)>, Error> {
        Ok(None)
    }

    async fn has_contract_callback_for_event(
        &self,
        contract: &Hash,
        event_id: u64,
        listener: &Hash,
        _: TopoHeight,
    ) -> Result<bool, Error> {
        Ok(self.event_callbacks.contains(&(contract.clone(), event_id, listener.clone())))
    }
}
