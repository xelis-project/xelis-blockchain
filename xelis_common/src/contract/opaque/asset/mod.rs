mod manager;

use matriochka::OptionExt;
use log::{debug, log};
use xelis_vm::{
    Heap,
    PrimitiveInteger,
    Opaque,
    VMContext,
    EnvironmentError,
    FnInstance,
    FnParams,
    FnReturnType,
    Primitive,
    SysCallResult,
    RuntimeValue
};
use crate::{
    contract::{
        HASH_32_BYTES_GAS,
        EQ_32_BYTES_GAS,
        from_context,
        get_asset_changes_for_hash,
        get_asset_changes_for_hash_mut,
        record_balance_credit,
        ChainState,
        ContractLog,
        ContractProvider,
        ContractMetadata,
        ModuleMetadata,
    },
    crypto::Hash
};

pub use manager::*;

// Represent an Asset type in the opaque context
// It only holds the asset hash because the AssetData
// may be updated at any time in the chain state
#[derive(Clone, Debug, Opaque)]
#[opaque(name = "Asset", hash_cost = HASH_32_BYTES_GAS, eq_cost = EQ_32_BYTES_GAS)]
pub struct OpaqueAsset {
    pub hash: Hash
}

impl std::hash::Hash for OpaqueAsset {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.hash.hash(state);
    }
}

impl PartialEq for OpaqueAsset {
    fn eq(&self, other: &Self) -> bool {
        self.hash.eq(&other.hash)
    }
}

impl Eq for OpaqueAsset {}

// Maximum supply set for this asset
pub fn asset_get_max_supply(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;
        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        let value: RuntimeValue = changes.data.1
            .get_max_supply()
            .get_max()
            .map(|v| Primitive::Integer(PrimitiveInteger::U64(v)).into())
            .unwrap_or_default();

        Ok(SysCallResult::Return(value.into()))
    })
}

// Contract hash that created this asset
pub fn asset_get_contract_hash(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;
        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        let hash = changes.data.1.get_owner()
            .get_contract()
            .map(|v| RuntimeValue::Opaque(v.clone().into()))
            .unwrap_or_default();

        Ok(SysCallResult::Return(hash.into()))
    })
}

// Contract hash that created this asset
pub fn asset_get_contract_id(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;
        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        let id = changes.data.1.get_owner()
            .get_id()
            .map(|v| Primitive::Integer(PrimitiveInteger::U64(v)))
            .unwrap_or_default();

        Ok(SysCallResult::Return(id.into()))
    })
}

// Circulating supply for this asset
pub async fn asset_get_supply<'a, 'ty, 'r, P: ContractProvider<'ty>>(zelf: FnInstance<'a>, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    let asset: &OpaqueAsset = zelf.as_opaque_type(heap)?;
    let (_, state) = from_context::<P>(context)?;
    let changes = get_asset_changes_for_hash_mut(state, &asset.hash)?;
    Ok(SysCallResult::Return(Primitive::Integer(PrimitiveInteger::U64(changes.circulating_supply.1)).into()))
}

// Get the self claimed asset name
pub fn asset_get_name(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;
        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        Ok(SysCallResult::Return(Primitive::String(changes.data.1.get_name().to_owned()).into()))
    })
}

// Get the decimals for this asset
pub fn asset_get_decimals(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;
        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        Ok(SysCallResult::Return(Primitive::Integer(PrimitiveInteger::U8(changes.data.1.get_decimals())).into()))
    })
}

// Get the hash representation of the asset
pub fn asset_get_hash(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        Ok(SysCallResult::Return(RuntimeValue::Opaque(asset.hash.clone().into()).into()))
    })
}

// Get the contract hash owner of this asset
pub fn asset_get_owner(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;

        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        let owner_hash = match changes.data.1.get_owner().get_contract() {
            Some(v) => RuntimeValue::Opaque(v.clone().into()),
            None => RuntimeValue::Primitive(Primitive::Null)
        };
        Ok(SysCallResult::Return(owner_hash.into()))
    })
}

// Get the contract creator
pub fn asset_get_creator(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;

        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        let creator_hash = match changes.data.1.get_owner().get_origin_contract() {
            Some(v) => RuntimeValue::Opaque(v.clone().into()),
            None => RuntimeValue::Primitive(Primitive::Null)
        };
        Ok(SysCallResult::Return(creator_hash.into()))
    })
}

// Get the contract id owner of this asset
pub fn asset_get_creator_id(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;

        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        let owner_id = match changes.data.1.get_owner().get_id() {
            Some(v) => RuntimeValue::Primitive(Primitive::Integer(PrimitiveInteger::U64(v))),
            None => RuntimeValue::Primitive(Primitive::Null)
        };
        Ok(SysCallResult::Return(owner_id.into()))
    })
}

// Get the hash representation of the asset
pub fn asset_get_ticker(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;
        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        Ok(SysCallResult::Return(Primitive::String(changes.data.1.get_ticker().to_owned()).into()))
    })
}

// are we the owner of this or not
pub fn asset_is_read_only(zelf: FnInstance, _: FnParams<'_>, metadata: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;

        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        let is_owner = changes.data.1
            .get_owner()
            .is_owner(&metadata.metadata.contract_executor);

        Ok(SysCallResult::Return(Primitive::Boolean(!is_owner).into()))
    })
}

pub fn asset_is_mintable(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let asset: &OpaqueAsset = zelf.as_opaque_type()?;
        let state: &ChainState = context.get()
            .context("Chain state not found")?;
        let changes = get_asset_changes_for_hash(state, &asset.hash)?;
        Ok(SysCallResult::Return(Primitive::Boolean(changes.data.1.get_max_supply().is_mintable()).into()))
    })
}

pub async fn asset_transfer_ownership<'a, 'ty, 'r, P: ContractProvider<'ty>>(zelf: FnInstance<'a>, params: FnParams<'_>, metadata: &ModuleMetadata<'_>, context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let param: Hash = params.remove(0).into_owned(heap)?
        .into_opaque_type()?;

    let zelf = zelf?;
    let asset: &OpaqueAsset = zelf.as_opaque_type(heap)?;
    let (provider, state) = from_context::<P>(context)?;
    let log_level = state.log_level;
    log!(log_level, "Contract {} transferring ownership of asset {} to {}", metadata.metadata.contract_executor, asset.hash, param);

    // Ensure that the new owner contract hash is a valid one
    if !provider.has_contract(&param, state.topoheight).await? {
        return Ok(SysCallResult::Return(Primitive::Boolean(false).into()))
    }

    if param == metadata.metadata.contract_executor {
        // Cannot transfer to self
        return Ok(SysCallResult::Return(Primitive::Boolean(false).into()))
    }

    let changes = get_asset_changes_for_hash_mut(state, &asset.hash)?;
    let owner = changes.data.1.get_owner_mut();
    let transfer = owner.transfer(&metadata.metadata.contract_executor, param);
    if transfer {
        changes.data.0.mark_updated();
    }
    log!(log_level, "Asset ownership transfer completed: {}", transfer);
    Ok(SysCallResult::Return(Primitive::Boolean(transfer).into()))
}

pub async fn asset_mint<'a, 'ty, 'r, P: ContractProvider<'ty>>(zelf: FnInstance<'a>, params: FnParams<'_>, metadata: &ModuleMetadata<'_>, context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    let asset: &OpaqueAsset = zelf.as_opaque_type(heap)?;
    let (provider, state) = from_context::<P>(context)?;
    let log_level = state.log_level;

    let changes = get_asset_changes_for_hash_mut(state, &asset.hash)?;
    let asset_data = &mut changes.data.1;
    let read_only = !asset_data
        .get_owner()
        .is_owner(&metadata.metadata.contract_executor);

    if read_only {
        return Ok(SysCallResult::Return(Primitive::Boolean(false).into()))
    }

    let amount = params[0].as_u64(heap)?;
    log!(log_level, "Contract {} minting {} of asset {}", metadata.metadata.contract_executor, amount, asset.hash);
    if amount == 0 {
        return Ok(SysCallResult::Return(Primitive::Boolean(false).into()))
    }

    // Check if we can mint that amount
    {
        if !asset_data.get_max_supply().allow_minting(changes.circulating_supply.1, amount) {
            return Ok(SysCallResult::Return(Primitive::Boolean(false).into()))
        }

        // Track supply changes
        // Also update the asset supply

        let current_supply = changes.circulating_supply.1;
        debug!("Current supply: {}, minting amount: {}", current_supply, amount);

        // Update the supply
        let new_supply = current_supply.checked_add(amount)
            .context("Overflow while minting supply")?;

        debug!("New supply after minting: {}", new_supply);
        changes.circulating_supply.0.mark_updated();
        changes.circulating_supply.1 = new_supply;
    }

    // Update the contract balance
    record_balance_credit(provider, state, metadata.metadata.contract_executor.clone(), asset.hash.clone(), amount).await?;

    // Add to outputs
    state.logs.push(ContractLog::Mint {
        contract: metadata.metadata.contract_executor.clone(),
        asset: asset.hash.clone(),
        amount,
    });
    log!(log_level, "Mint completed for asset {}", asset.hash);

    Ok(SysCallResult::Return(Primitive::Boolean(true).into()))
}

pub fn max_supply_mode_get_max_supply(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, heap| {
        let (id, fields) = zelf.as_enum(heap)?;

        let max_supply = match id {
            0 => None,
            1 | 2 if fields.len() == 1 => Some(fields[0].as_ref(heap).as_u64()?),
            _ => return Err(EnvironmentError::InvalidType)
        };

        Ok(SysCallResult::Return(match max_supply {
            Some(v) => RuntimeValue::Primitive(Primitive::Integer(PrimitiveInteger::U64(v))),
            None => RuntimeValue::Primitive(Primitive::Null)
        }.into()))
    })
}

pub fn max_supply_mode_is_mintable(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, heap| {
        let (id, _) = zelf.as_enum(heap)?;

        let mintable = match id {
            0 => true, // None
            1 => false, // Fixed
            2 => true, // Mintable
            _ => return Err(EnvironmentError::InvalidType)
        };
        Ok(SysCallResult::Return(Primitive::Boolean(mintable).into()))
    })
}
