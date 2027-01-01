mod btree;
mod read_only;

use std::collections::hash_map::Entry;

use async_trait::async_trait;
use matriochka::Error;
use log::debug;
use xelis_vm::{
    RuntimeValue,
    Heap,
    Opaque,
    VMContext,
    EnvironmentError,
    FnInstance,
    FnParams,
    FnReturnType,
    Primitive,
    SysCallResult,
    OwnedValue
};
use crate::{
    block::{TopoHeight, BlockVersion},
    config::FEE_PER_BYTE_STORED_CONTRACT,
    contract::{
        export_contract_value,
        from_context,
        legacy_storage::{LegacyStorage, storage_value, replace_storage_value},
        get_cache_for_contract,
        ContractProvider,
        ContractMetadata,
        ModuleMetadata,
    },
    crypto::Hash,
    serializer::Serializer,
    versioned::VersionedState
};

pub use btree::*;
pub use read_only::*;

#[derive(Debug, Clone, Opaque)]
#[opaque(name = "Storage")]
pub struct OpaqueStorage;

// Maximum size of a value in the storage
// We allow up to 32 KiB values
pub const MAX_VALUE_SIZE: usize = 32 * 1024;

// Maximum size of a key in the storage
// We allow up to 256 bytes keys
pub const MAX_KEY_SIZE: usize = 256;

#[async_trait]
pub trait ContractStorage {
    // load a value from the storage
    async fn load_data(&self, contract: &Hash, key: &OwnedValue, topoheight: TopoHeight) -> Result<Option<(TopoHeight, Option<OwnedValue>)>, Error>;

    // load the latest topoheight from the storage
    async fn load_data_latest_topoheight(&self, contract: &Hash, key: &OwnedValue, topoheight: TopoHeight) -> Result<Option<TopoHeight>, Error>;

    // check if a contract hash exists in the storage
    async fn has_contract(&self, contract: &Hash, topoheight: TopoHeight) -> Result<bool, Error>;
}

#[inline]
pub fn data_size_in_bytes(value: &OwnedValue) -> usize {
    match value {
        OwnedValue::Bytes(v) => v.len(),
        _ => value.size(),
    }
}

pub fn check_storage_entry_size(key: &OwnedValue, value: &OwnedValue) -> Result<usize, EnvironmentError> {
    // Size calculation may serialize opaque descendants. Reject unsupported
    // payloads first instead of letting Serializer::size panic.
    if !key.is_serializable() || !value.is_serializable() {
        return Err(EnvironmentError::Static("Key / value is not serializable"))
    }

    // special case: for raw bytes, we take the length of the bytes directly
    let value_size = data_size_in_bytes(value);

    if value_size > MAX_VALUE_SIZE {
        return Err(EnvironmentError::Static("Value is too large"));
    }

    // Same here for raw bytes length
    let key_size = data_size_in_bytes(key);

    if key_size > MAX_KEY_SIZE {
        return Err(EnvironmentError::Static("Key is too large"));
    }

    Ok(key_size + value_size)
}

fn check_storage_key(key: &OwnedValue) -> Result<(), EnvironmentError> {
    if !key.is_serializable() {
        return Err(EnvironmentError::Static("Key is not serializable"))
    }

    if !key.is_hashable() {
        return Err(EnvironmentError::Static("Key is not hashable"))
    }

    // Same here for raw bytes length
    let key_size = data_size_in_bytes(key);

    if key_size > MAX_KEY_SIZE {
        return Err(EnvironmentError::Static("Key is too large"));
    }

    if btree::is_reserved_storage_key(key) {
        return Err(EnvironmentError::Static("Key uses reserved BTree storage prefix"))
    }

    Ok(())
}

pub fn storage(_: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, _heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    Ok(SysCallResult::Return(RuntimeValue::Opaque(OpaqueStorage.into()).into()))
}

pub async fn storage_load<'a, 'ty, 'r, P: ContractProvider<'ty>>(_: FnInstance<'a>, params: FnParams<'_>, metadata: &ModuleMetadata<'_>, context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let key = export_contract_value(params.remove(0), heap)?;

    check_storage_key(&key)?;

    // Repeated legacy loads reuse the retained root without copying owned data.
    if let Some(current) = context.get::<LegacyStorage>()
        .and_then(|storage| storage.get(&metadata.metadata.contract_executor, &key)) {
        return Ok(SysCallResult::Return(current.clone().unwrap_or_default().into()));
    }

    let (storage, state) = from_context::<P>(context)?;
    let cache = get_cache_for_contract(&mut state.changes.caches, state.global_caches, metadata.metadata.contract_executor.clone(), state.block_version < BlockVersion::V6);
    let value = match cache.storage.entry(key.clone()) {
        Entry::Occupied(v) => v.get()
            .as_ref()
            .and_then(|(_, v)| v.clone()),
        Entry::Vacant(v) => match storage.load_data(&metadata.metadata.contract_executor, &key, state.topoheight).await? {
            Some((topoheight, constant)) => {
                debug!("storage load cache missed for key {}, fetched at topoheight {}: {:?}", key, topoheight, constant);
                v.insert(Some((VersionedState::FetchedAt(topoheight), constant.clone())));
                constant
            },
            None => {
                v.insert(None);
                None
            }
        }
    };

    Ok(SysCallResult::Return(storage_value(context, metadata.metadata.contract_executor.clone(), key, value, heap).into()))
}

pub async fn storage_has<'a, 'ty, 'r, P: ContractProvider<'ty>>(_: FnInstance<'a>, params: FnParams<'_>, metadata: &ModuleMetadata<'_>, context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let (storage, state) = from_context::<P>(context)?;

    let key = export_contract_value(params.remove(0), heap)?;

    check_storage_key(&key)?;

    let cache = get_cache_for_contract(&mut state.changes.caches, state.global_caches, metadata.metadata.contract_executor.clone(), state.block_version < BlockVersion::V6);
    let contains = match cache.storage.entry(key.clone()) {
        Entry::Occupied(v) => v.get()
            .as_ref()
            .map_or(false, |(_, v)| v.is_some()),
        Entry::Vacant(v) => match storage.load_data(&metadata.metadata.contract_executor, &key, state.topoheight).await? {
            Some((topoheight, constant)) => {
                let has = constant.is_some();
                v.insert(Some((VersionedState::FetchedAt(topoheight), constant)));

                has
            },
            None => {
                v.insert(None);
                false
            }
        }
    };

    Ok(SysCallResult::Return(Primitive::Boolean(contains).into()))
}

pub async fn storage_store<'a, 'ty, 'r, P: ContractProvider<'ty>>(_: FnInstance<'a>, params: FnParams<'_>, metadata: &ModuleMetadata<'_>, context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let value = export_contract_value(params.remove(1), heap)?;
    let key = export_contract_value(params.remove(0), heap)?;
    
    // Dynamic gas cost depending on the size of the key and value
    check_storage_key(&key)?;
    let total_size = check_storage_entry_size(&key, &value)?;
    let cost = total_size as u64 * FEE_PER_BYTE_STORED_CONTRACT;
    context.increase_gas_usage(cost)?;

    let stored = context.get::<LegacyStorage>().map(|_| value.clone());
    let (storage, state) = from_context::<P>(context)?;
    let cache = get_cache_for_contract(&mut state.changes.caches, state.global_caches, metadata.metadata.contract_executor.clone(), state.block_version < BlockVersion::V6);

    // We do it in two times: first we retrieve the VersionedState to update it
    let data_state = match cache.storage.get(&key) {
        Some(Some((mut state, _))) => {
            state.mark_updated();
            state
        },
        Some(None) => VersionedState::New,
        None => {
            // Fetch the value with its version so uncached overwrites can
            // return the previous value too.
            match storage.load_data(&metadata.metadata.contract_executor, &key, state.topoheight).await? {
                Some((topoheight, value)) => {
                    cache.storage.insert(key.clone(), Some((VersionedState::FetchedAt(topoheight), value)));
                    VersionedState::Updated(topoheight)
                },
                None => VersionedState::New,
            }
        }
    };

    debug!("storage store key {}, setting value {}", key, value);
    // then, we replace the value if it exists (or simply insert it)
    let value = cache.storage.insert(key.clone(), Some((data_state, Some(value))))
        .and_then(|v| v.and_then(|(_, v)| v));

    let previous = storage_value(context, metadata.metadata.contract_executor.clone(), key.clone(), value, heap);
    if let Some(stored) = stored {
        replace_storage_value(context, metadata.metadata.contract_executor.clone(), key, Some(stored), heap);
    }
    Ok(SysCallResult::Return(previous.into()))
}

pub async fn storage_delete<'a, 'ty, 'r, P: ContractProvider<'ty>>(_: FnInstance<'a>, params: FnParams<'_>, metadata: &ModuleMetadata<'_>, context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let (storage, state) = from_context::<P>(context)?;

    let key = export_contract_value(params.remove(0), heap)?;

    check_storage_key(&key)?;

    let cache = get_cache_for_contract(&mut state.changes.caches, state.global_caches, metadata.metadata.contract_executor.clone(), state.block_version < BlockVersion::V6);
    let data_state = match cache.storage.get(&key) {
        Some(Some((s, _))) => match s {
            VersionedState::New => {
                let value = cache.storage.remove(&key)
                    .and_then(|v| v.and_then(|(_, v)| v));

                let previous = storage_value(context, metadata.metadata.contract_executor.clone(), key.clone(), value, heap);
                replace_storage_value(context, metadata.metadata.contract_executor.clone(), key, None, heap);
                return Ok(SysCallResult::Return(previous.into()));
            },
            VersionedState::FetchedAt(topoheight) => VersionedState::Updated(*topoheight),
            VersionedState::Updated(topoheight) => VersionedState::Updated(*topoheight),
        },
        Some(None) => return Ok(SysCallResult::Return(Default::default())),
        None => {
            // Keep the fetched value until the tombstone replaces it, so the
            // delete result includes the previous value on a cache miss.
            match storage.load_data(&metadata.metadata.contract_executor, &key, state.topoheight).await? {
                Some((topoheight, value)) => {
                    cache.storage.insert(key.clone(), Some((VersionedState::FetchedAt(topoheight), value)));
                    VersionedState::Updated(topoheight)
                },
                None => return Ok(SysCallResult::Return(Default::default())),
            }
        }
    };

    let value = cache.storage.insert(key.clone(), Some((data_state, None)))
        .and_then(|v| v.and_then(|(_, v)| v));

    let previous = storage_value(context, metadata.metadata.contract_executor.clone(), key.clone(), value, heap);
    replace_storage_value(context, metadata.metadata.contract_executor.clone(), key, None, heap);
    Ok(SysCallResult::Return(previous.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_size_rejects_nonserializable_keys_and_values_without_panicking() {
        let invalid = OwnedValue::Object(vec![OwnedValue::Opaque(OpaqueStorage.into())]);
        let valid = OwnedValue::from(1u64);
        for (key, value) in [(&invalid, &valid), (&valid, &invalid)] {
            assert!(matches!(check_storage_entry_size(key, value),
                Err(EnvironmentError::Static("Key / value is not serializable"))));
        }
    }

    #[test]
    fn raw_storage_rejects_reserved_btree_prefix() {
        let mut key = btree::PREFIX.to_vec();
        key.extend_from_slice(b"orders:root");

        assert!(check_storage_key(&OwnedValue::Bytes(key)).is_err());
        assert!(check_storage_key(&OwnedValue::Bytes(b"orders:root".to_vec())).is_ok());
    }
}
