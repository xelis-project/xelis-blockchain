mod kind;
mod manager;

use std::{borrow::{Borrow, Cow}, hash, sync::Arc};

use indexmap::IndexMap;
use log::log;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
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
    OwnedValue,
};
use crate::{
    config::{
        COST_PER_SCHEDULED_EXECUTION,
        COST_PER_SCHEDULED_EXECUTION_AT_BLOCK_END,
        FEE_PER_BYTE_IN_CONTRACT_MEMORY,
        FEE_PER_BYTE_STORED_CONTRACT,
        TX_GAS_BURN_PERCENT,
        MAX_GAS_USAGE_PER_TX,
        XELIS_ASSET,
        SCHEDULED_EXECUTION_MIN_GAS,
    },
    block::BlockVersion,
    contract::{
        export_contract_parameters,
        from_context,
        has_enough_balance_for_contract,
        record_balance_charge,
        record_burned_asset,
        record_gas_allowance,
        state_from_context,
        ContractLog,
        ContractProvider,
        ContractMetadata,
        ModuleMetadata,
        EQ_32_BYTES_GAS,
        HASH_32_BYTES_GAS,
        Source,
        MAX_VALUE_SIZE,
    },
    crypto::Hash,
    serializer::{Error as SerializationError, *},
};

pub use kind::*;
pub use manager::*;

#[derive(Serialize, Deserialize, JsonSchema)]
struct GasSourceEntry<'a> {
    key: Cow<'a, Source>,
    value: u64,
}

mod gas_sources_serde {
    use super::*;
    use serde::{
        Deserialize,
        Deserializer,
        Serializer,
        ser::SerializeSeq
    };

    pub fn serialize<S>(map: &IndexMap<Source, u64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(map.len()))?;
        for (key, value) in map {
            sequence.serialize_element(&GasSourceEntry {
                key: Cow::Borrowed(&key),
                value: *value,
            })?;
        }
        sequence.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<IndexMap<Source, u64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<GasSourceEntry>::deserialize(deserializer)?;
        Ok(entries.into_iter().map(|entry| (entry.key.into_owned(), entry.value)).collect())
    }
}

pub(crate) fn calculate_burned_extra_cost(extra_cost: u64) -> Result<u64, EnvironmentError> {
    Ok(extra_cost.checked_mul(TX_GAS_BURN_PERCENT)
        .ok_or(EnvironmentError::GasOverflow)? / 100)
}

// Scheduled executions are unique per contract
#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
pub struct ScheduledExecution {
    // The current hash representing this scheduled execution
    // It is based on blake3(contract || topoheight)
    // because we only allow one scheduled execution per contract
    // at a specific topoheight
    pub hash: Arc<Hash>,
    // Contract hash of the module
    pub contract: Hash,
    // Chunk id
    pub chunk_id: u16,
    // Parameters to give for the invoke
    pub params: Vec<OwnedValue>,
    // Max gas available to the execution
    // the remaining gas will be paid back to
    // the contract balance
    pub max_gas: u64,
    // Kind of scheduled execution
    pub kind: ScheduledExecutionKind,
    // Gas sources done for this scheduled execution
    #[serde(with = "gas_sources_serde")]
    #[schemars(with = "Vec<GasSourceEntry>")]
    pub gas_sources: IndexMap<Source, u64>,
}

impl hash::Hash for ScheduledExecution {
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.hash.hash(state);
    }
}

impl PartialEq for ScheduledExecution {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash
    }
}

impl Eq for ScheduledExecution {}

impl Borrow<Hash> for ScheduledExecution {
    fn borrow(&self) -> &Hash {
        &self.hash
    }
}

impl Serializer for ScheduledExecution {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            Ok(Self {
                hash: Arc::new(Hash::read(reader)?),
                contract: Hash::read(reader)?,
                chunk_id: u16::read(reader)?,
                params: Vec::read(reader)?,
                max_gas: u64::read(reader)?,
                kind: ScheduledExecutionKind::read(reader)?,
                gas_sources: IndexMap::read(reader)?,
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.hash.write(writer)?;
            self.contract.write(writer)?;
            self.chunk_id.write(writer)?;
            self.params.write(writer)?;
            self.max_gas.write(writer)?;
            self.kind.write(writer)?;
            self.gas_sources.write(writer)
        })
    }

    fn size(&self) -> usize {
        self.hash.size() +
        self.contract.size() +
        self.chunk_id.size() +
        self.params.size() +
        self.max_gas.size() +
        self.kind.size() +
        self.gas_sources.size()
    }
}

#[derive(Debug, Clone, Opaque)]
#[opaque(hash_cost = HASH_32_BYTES_GAS, eq_cost = EQ_32_BYTES_GAS)]
pub struct OpaqueScheduledExecution {
    kind: ScheduledExecutionKind,
    hash: Hash,
}

impl hash::Hash for OpaqueScheduledExecution {
    fn hash<H: hash::Hasher>(&self, state: &mut H) {
        self.hash.hash(state);
    }
}

impl PartialEq for OpaqueScheduledExecution {
    fn eq(&self, other: &Self) -> bool {
        // Registration and lookup both identify the execution by this hash.
        self.hash == other.hash
    }
}

impl Eq for OpaqueScheduledExecution {}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, hash::{BuildHasher, RandomState}};

    use super::*;

    #[test]
    fn opaque_scheduled_execution_uses_execution_hash_as_identity() {
        let executor = Hash::zero();
        let at_topoheight = |execution_topoheight, registration_topoheight| {
            let kind = ScheduledExecutionKind::TopoHeight { execution_topoheight, registration_topoheight };
            OpaqueScheduledExecution { kind, hash: kind.get_hash(&executor) }
        };
        let registered = at_topoheight(10, 1);
        let lookup = at_topoheight(10, 2);
        let different = at_topoheight(11, 1);
        let block_end = ScheduledExecutionKind::BlockEnd;
        let block_end = OpaqueScheduledExecution { kind: block_end, hash: block_end.get_hash(&executor) };

        let mut executions = HashSet::from([registered.clone()]);
        assert_eq!(registered, lookup);
        let hasher = RandomState::new();
        assert_eq!(hasher.hash_one(&registered), hasher.hash_one(&registered.hash));
        assert!(executions.contains(&lookup));
        assert!(executions.insert(different));
        assert!(executions.insert(block_end));
    }
}

async fn schedule_execution<'a, 'ty, 'r, P: ContractProvider<'ty>>(
    kind: ScheduledExecutionKind,
    _: FnInstance<'a>,
    params: FnParams<'_>,
    metadata: &ModuleMetadata<'_>,
    context: &mut VMContext<'ty, 'r>,
    heap: &mut Heap,
) -> FnReturnType<ContractMetadata> {
    let (provider, state) = from_context::<P>(context)?;

    match kind {
        ScheduledExecutionKind::TopoHeight { execution_topoheight, .. } => {
            if execution_topoheight <= state.topoheight {
                log!(state.log_level, "Scheduled execution for topoheight {} is in the past", execution_topoheight);
                return Ok(SysCallResult::Return(Primitive::Null.into()));
            }

            if provider.has_scheduled_execution_at_topoheight(&metadata.metadata.contract_executor, execution_topoheight).await? {
                log!(state.log_level, "Scheduled execution for topoheight {} already exists", execution_topoheight);
                return Ok(SysCallResult::Return(Primitive::Null.into()));
            }
        }
        ScheduledExecutionKind::BlockEnd => {
            if !state.executions.allow_executions {
                log!(state.log_level, "Scheduled execution for block end is not allowed");
                return Ok(SysCallResult::Return(Primitive::Null.into()));
            }
        }
    }

    let use_contract_balance = params.remove(3).as_bool(heap)?;
    let max_gas = params.remove(2).as_u64(heap)?;
    let execution_params = export_contract_parameters(params.remove(1), heap)?;

    let chunk_id = params.remove(0).as_u16(heap)?;
    if !metadata.module.is_callable_chunk(chunk_id as usize) {
        log!(state.log_level, "Scheduled execution for chunk {} is not callable", chunk_id);
        return Ok(SysCallResult::Return(Primitive::Null.into()));
    }

    if max_gas > MAX_GAS_USAGE_PER_TX {
        log!(state.log_level, "Scheduled execution max_gas {} exceeds allowed limit", max_gas);
        return Err(EnvironmentError::Static("max_gas exceeds allowed limit"))
    }

    if state.block_version >= BlockVersion::V7 && max_gas < SCHEDULED_EXECUTION_MIN_GAS {
        log!(state.log_level, "Scheduled execution max_gas {} is below minimum allowed", max_gas);
        return Ok(SysCallResult::Return(Primitive::Null.into()));
    }

    if execution_params.len() > (u8::MAX - 1) as usize {
        log!(state.log_level, "Scheduled execution parameters count {} exceeds allowed limit", execution_params.len());
        return Ok(SysCallResult::Return(Primitive::Null.into()));
    }

    let params_size = execution_params.size();
    if params_size > MAX_VALUE_SIZE {
        log!(state.log_level, "Scheduled execution parameters size {} exceeds allowed limit", params_size);
        return Ok(SysCallResult::Return(Primitive::Null.into()));
    }

    let extra_cost = match kind {
        ScheduledExecutionKind::TopoHeight { .. } => COST_PER_SCHEDULED_EXECUTION + (params_size as u64 * FEE_PER_BYTE_STORED_CONTRACT),
        ScheduledExecutionKind::BlockEnd => COST_PER_SCHEDULED_EXECUTION_AT_BLOCK_END
            + (params_size as u64 * FEE_PER_BYTE_IN_CONTRACT_MEMORY),
    };

    // build the caller hash
    let hash = kind.get_hash(&metadata.metadata.contract_executor);

    // Reject duplicates before reserving gas. Account-paid scheduling records the
    // reservation through gas allowance, so doing this after insert failure would
    // leave gas reserved without any scheduled execution owning it.
    if state.executions.contains_key(&hash) {
        log!(state.log_level, "Scheduled execution for hash {} already exists", hash);
        return Ok(SysCallResult::Return(Primitive::Null.into()));
    }

    let total_cost = max_gas.checked_add(extra_cost)
        .ok_or(EnvironmentError::GasOverflow)?;
    let source = if use_contract_balance {
        // check that we have enough to pay the reserved gas & params fee
        if !has_enough_balance_for_contract(provider, state, metadata.metadata.contract_executor.clone(), XELIS_ASSET, total_cost).await? {
            log!(state.log_level, "Scheduled execution for hash {} has insufficient balance", hash);
            return Ok(SysCallResult::Return(Primitive::Null.into()));
        }

        Source::Contract(metadata.metadata.contract_executor.clone())
    } else {
        let account = state.caller.get_source()
            .cloned()
            .ok_or(EnvironmentError::Static("cannot pay from non transaction call"))?;

        let source = if state.block_version >= BlockVersion::V7 {
            Source::AccountBalance(account)
        } else {
            Source::Account(account)
        };

        // only allocate the max gas
        // the extra cost must be paid
        record_gas_allowance(context, max_gas)?;

        context.increase_gas_usage(extra_cost)?;

        source
    };

    let execution = ScheduledExecution {
        hash: Arc::new(hash.clone()),
        contract: metadata.metadata.contract_executor.clone(),
        chunk_id,
        max_gas,
        params: execution_params.clone(),
        kind,
        gas_sources: [(source, max_gas)].into(),
    };

    // register it
    let (provider, state) = from_context::<P>(context)?;

    // check that it does not already exist
    if !state.executions.insert(execution) {
        log!(state.log_level, "Scheduled execution for hash {} already exists", hash);
        return Ok(SysCallResult::Return(Primitive::Null.into()));
    }

    state.logs.push(ContractLog::ScheduledExecution {
        contract: metadata.metadata.contract_executor.clone(),
        hash: hash.clone(),
        kind: match kind {
            ScheduledExecutionKind::TopoHeight { execution_topoheight, registration_topoheight } => ScheduledExecutionKindLog::TopoHeight { execution_topoheight, registration_topoheight },
            ScheduledExecutionKind::BlockEnd => ScheduledExecutionKindLog::BlockEnd { chunk_id, max_gas, params: execution_params }
        },
    });

    log!(state.log_level, "Scheduled execution for hash {} registered", hash);

    if use_contract_balance {
        // Once passed here, we are safe and can apply changes
        // record the burn part
        let burned_part = calculate_burned_extra_cost(extra_cost)?;
        record_burned_asset(provider, state, metadata.metadata.contract_executor.clone(), XELIS_ASSET, burned_part).await?;

        // add the part for the miners
        let fee_part = if state.block_version >= BlockVersion::V6 {
            extra_cost - burned_part
        } else {
            total_cost - burned_part
        };

        state.changes.extra_gas_fee = fee_part.checked_add(state.changes.extra_gas_fee)
            .ok_or(EnvironmentError::GasOverflow)?;

        record_balance_charge(
            provider,
            state,
            metadata.metadata.contract_executor.clone(),
            XELIS_ASSET,
            total_cost
        ).await?;
    }

    Ok(SysCallResult::Return(OpaqueScheduledExecution {
        kind,
        hash
    }.into()))
}

pub async fn scheduled_execution_new_at_topoheight<'a, 'ty, 'r, P: ContractProvider<'ty>>(
    instance: FnInstance<'a>,
    params: FnParams<'_>,
    metadata: &ModuleMetadata<'_>,
    context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let execution_topoheight = params[4].as_u64(heap)?;
    let registration_topoheight = state_from_context(context)?.topoheight;
    schedule_execution::<P>(ScheduledExecutionKind::TopoHeight { execution_topoheight, registration_topoheight }, instance, params, metadata, context, heap).await
}

pub async fn scheduled_execution_new_at_block_end<'a, 'ty, 'r, P: ContractProvider<'ty>>(
    instance: FnInstance<'a>,
    params: FnParams<'_>,
    metadata: &ModuleMetadata<'_>,
    context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    schedule_execution::<P>(ScheduledExecutionKind::BlockEnd, instance, params, metadata, context, heap).await
}

pub fn scheduled_execution_get_hash(instance: FnInstance<'_>, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let instance = instance?;
    let scheduled_execution: &OpaqueScheduledExecution = instance
        .as_ref(heap)
        .as_opaque_type()?;

    Ok(SysCallResult::Return(scheduled_execution.hash.clone().into()))
}

pub fn scheduled_execution_get_topoheight(instance: FnInstance<'_>, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let instance = instance?;
    let scheduled_execution: &OpaqueScheduledExecution = instance
        .as_ref(heap)
        .as_opaque_type()?;

    match scheduled_execution.kind {
        ScheduledExecutionKind::TopoHeight { execution_topoheight, .. } => Ok(SysCallResult::Return(Primitive::Integer(PrimitiveInteger::U64(execution_topoheight)).into())),
        ScheduledExecutionKind::BlockEnd => Ok(SysCallResult::Return(Primitive::Null.into())),
    }
}

pub fn scheduled_execution_get_max_gas<'a, 'ty, 'r>(
    instance: FnInstance<'a>,
    _: FnParams<'_>,
    _: &ModuleMetadata<'_>,
    context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let state = state_from_context(context)?;

    let instance = instance?;
    let scheduled_execution: &OpaqueScheduledExecution = instance
        .as_ref(heap)
        .as_opaque_type()?;

    let execution = state.executions.get(&scheduled_execution.hash)?;

    Ok(SysCallResult::Return(Primitive::Integer(PrimitiveInteger::U64(execution.max_gas)).into()))
}

pub fn scheduled_execution_get_pending<'a, 'ty, 'r>(
    _: FnInstance<'a>,
    params: FnParams<'_>,
    metadata: &ModuleMetadata<'_>,
    context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let state = state_from_context(context)?;

    let param = &params[0];
    let kind = if !param.is_null(heap) {
        ScheduledExecutionKind::TopoHeight { execution_topoheight: param.as_u64(heap)?, registration_topoheight: state.topoheight }
    } else {
        ScheduledExecutionKind::BlockEnd
    };

    let hash = kind.get_hash(&metadata.metadata.contract_executor);

    if state.executions.contains_key(&hash) {
        Ok(SysCallResult::Return(OpaqueScheduledExecution {
            hash,
            kind,
        }.into()))
    } else {
        Ok(SysCallResult::Return(Primitive::Null.into()))
    }
}

pub async fn scheduled_execution_increase_max_gas<'a, 'ty, 'r, P: ContractProvider<'ty>>(
    instance: FnInstance<'a>,
    params: FnParams<'_>,
    metadata: &ModuleMetadata<'_>,
    context: &mut VMContext<'ty, 'r>, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let amount = params[0].as_u64(heap)?;
    let use_contract_balance = params[1].as_bool(heap)?;

    let instance = instance?;
    let scheduled_execution: &OpaqueScheduledExecution = instance
        .as_ref(heap)
        .as_opaque_type()?;

    if amount == 0 {
        return Ok(SysCallResult::Return(Primitive::Boolean(false).into()));
    }

    let (provider, state) = from_context::<P>(context)?;

    if !state.executions.allow_executions {
        return Ok(SysCallResult::Return(Primitive::Boolean(false).into()));
    }

    // Check that the scheduled execution exists and belongs to this contract.
    let execution = state.executions.get(&scheduled_execution.hash)?;
    if execution.contract != metadata.metadata.contract_executor {
        return Ok(SysCallResult::Return(Primitive::Boolean(false).into()));
    }

    let new_max_gas = execution.max_gas.checked_add(amount)
        .ok_or(EnvironmentError::GasOverflow)?;
    if new_max_gas > MAX_GAS_USAGE_PER_TX {
        return Err(EnvironmentError::Static("max_gas exceeds allowed limit"))
    }

    let source = if use_contract_balance {
        Source::Contract(metadata.metadata.contract_executor.clone())
    } else {
        let account = state.caller.get_source()
            .cloned()
            .ok_or(EnvironmentError::Static("cannot pay from non transaction call"))?;

        if state.block_version >= BlockVersion::V7 {
            Source::AccountBalance(account)
        } else {
            Source::Account(account)
        }
    };

    if execution.gas_sources.len() >= u16::MAX as usize && !execution.gas_sources.contains_key(&source) {
        return Err(EnvironmentError::Static("too many gas injection sources")).into();
    }

    if use_contract_balance {
        // Check that we have enough to pay the reserved gas.
        if !has_enough_balance_for_contract(provider, state, metadata.metadata.contract_executor.clone(), XELIS_ASSET, amount).await? {
            return Ok(SysCallResult::Return(Primitive::Boolean(false).into()));
        }

        // Once passed here, we are safe and can apply changes
        record_balance_charge(
            provider,
            state,
            metadata.metadata.contract_executor.clone(),
            XELIS_ASSET,
            amount
        ).await?;

    } else {
        // Pay from the gas allowance
        record_gas_allowance(context, amount)?;
    }

    let (_, state) = from_context::<P>(context)?;

    let execution = state.executions.get_mut(&scheduled_execution.hash)?;

    // Total max gas allocated to this execution
    execution.max_gas = new_max_gas;

    // Individual gas injected from this source
    // This is used for a better tracking of gas usage per source
    // for refunds and accounting
    let injected_gas = execution.gas_sources.entry(source).or_insert(0);
    *injected_gas = injected_gas.checked_add(amount)
        .ok_or(EnvironmentError::GasOverflow)?;

    Ok(SysCallResult::Return(Primitive::Boolean(true).into()))
}
