use std::{
    borrow::Cow,
    collections::HashMap,
    sync::Arc
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;
use thiserror::Error;
use curve25519_dalek::Scalar;
use log::{debug, log, trace, warn};
use indexmap::IndexMap;
use xelis_vm::{ModuleMetadata, Reference, VM, VMError, OwnedValue, EnvironmentError};

use crate::{
    block::BlockVersion,
    config::{TX_GAS_BURN_PERCENT, XELIS_ASSET, CONTRACT_MAX_PAYLOAD_SIZE, CONTRACT_PAYLOAD_FEE_PER_BYTE, MAX_GAS_USAGE_PER_TX, MAX_VALUE_DEPTH},
    contract::{
        ChainState,
        legacy_storage::LegacyStorage,
        ContractCache,
        ContractEventTracker,
        ContractLog,
        ContractLogs,
        ContractMetadata,
        ContractProvider,
        ContractVersion,
        InterContractPermission,
        Source,
        ExitError,
        data_size_in_bytes,
    },
    crypto::{
        Hash,
        elgamal::{Ciphertext, CompressedPublicKey}
    },
    transaction::{
        ContractDeposit,
        Transaction,
        verify::{BlockchainApplyState, ContractEnvironment, DecompressedDepositCt}
    },
    utils::format_xelis,
};

// Actual constructor hook id
pub const HOOK_CONSTRUCTOR_ID: u8 = 0;

#[derive(Debug)]
pub enum InvokeContract {
    Entry(u16),
    Hook(u8),
    // chunk id, allow registering executions for block end
    Chunk(u16, bool),
}

#[derive(Debug, Clone)]
pub enum ContractCaller<'a> {
    Transaction(&'a Hash, &'a Arc<Transaction>),
    // Scheduled is formed from hash(contract, topoheight)
    // to simulate a TX hash for logs and tracking
    // Second hash is the contract hash
    Scheduled(Cow<'a, Hash>, Cow<'a, Hash>),
    // actual caller that initiated these events, contract from which the event is
    EventCallback(Cow<'a, Hash>, Cow<'a, Hash>),
    // Used for testing purposes, to impersonate a contract or an account without having a real transaction or scheduled execution behind it
    Impersonate(Cow<'a, CompressedPublicKey>),
}

impl<'a> ContractCaller<'a> {
    // Get the hash of the caller if available (transaction, scheduled execution or event callback)
    pub fn get_hash(&self) -> Cow<'a, Hash> {
        match self {
            Self::Transaction(hash, _) => Cow::Borrowed(hash),
            Self::Scheduled(hash, _) => hash.clone(),
            Self::EventCallback(hash, _) => hash.clone(),
            Self::Impersonate(_)  => Cow::Owned(Hash::zero()),
        }
    }

    // Get the source public key of the caller if available (transaction or impersonation)
    pub fn get_source(&self) -> Option<&CompressedPublicKey> {
        match self {
            Self::Transaction(_, tx) => Some(tx.get_source()),
            Self::Impersonate(source) => Some(source),
            _ => None,
        }
    }
}

#[derive(Error, Debug, IntoStaticStr)]
#[strum(serialize_all = "SCREAMING_SNAKE_CASE")]
pub enum ContractError {
    #[error(transparent)]
    VM(#[from] VMError),
    #[error("overflow during gas calculation")]
    GasOverflow,
    #[error("overflow during balance calculation")]
    BalanceOverflow,
    #[error("contract cache not found")]
    ContractCache,
    #[error("gas balance not found for contract")]
    GasBalance,
    #[error("invalid gas funding sources")]
    InvalidGasSources,
    #[error("Deposit decompressed not found")]
    DepositNotFound,
}

#[derive(Error, Debug)]
pub enum ContractStateError<E> {
    #[error("State error: {0}")]
    State(E),
    #[error(transparent)]
    Contract(ContractError),
}

impl<E, T: Into<ContractError>> From<T> for ContractStateError<E> {
    fn from(err: T) -> Self {
        Self::Contract(err.into())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", content = "value")]
pub enum ExitValue {
    Error(ExitError),
    ExitCode(u64),
    Payload(OwnedValue),
}

impl ExitValue {
    #[inline]
    pub fn is_success(&self) -> bool {
        match self {
            ExitValue::ExitCode(code) if *code == 0 => true,
            ExitValue::Payload(_) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionResult {
    // total gas used by the contract execution
    pub used_gas: u64,
    // part burned by the network
    pub burned_gas: u64,
    // part paid to the miners
    pub fee_gas: u64,
    // max gas used by the VM (can be higher than used_gas if gas injections were made)
    pub vm_max_gas: u64,
    // exit value returned by the contract (if any)
    pub exit_value: ExitValue,
}

impl ExecutionResult {
    #[inline]
    pub fn is_success(&self) -> bool {
        self.exit_value.is_success()
    }
}

// Prepare the VM with the module and invoke the contract entry point
fn prepare_vm<'a: 'r, 'ty: 'a, 'r, I>(
    vm: &mut VM<'a, 'ty, 'r, ContractMetadata>,
    chain_state: &mut ChainState<'a>,
    metadata: ModuleMetadata<'a, ContractMetadata>,
    invoke: InvokeContract,
    parameters: I,
    log_level: log::Level,
    contract: &Hash,
) -> Result<(), ExitError>
where
    I: DoubleEndedIterator<Item = OwnedValue> + ExactSizeIterator,
{
    // module is a reference to the module
    let module = metadata.module.clone();
    vm.append_module(metadata)?;

    match invoke {
        InvokeContract::Entry(entry) => {
            log!(log_level, "Contract {} invoking entry function/chunk {}", contract, entry);
            vm.invoke_chunk_with_args(entry, parameters)?;
        },
        InvokeContract::Hook(hook) => {
            log!(log_level, "Contract {} invoking hook {}", contract, hook);
            if !vm.invoke_hook_id_with_args(hook, parameters)? {
                log!(log_level, "Invoke contract {} hook {} not found", contract, hook);
                return Err(ExitError::UnknownHook)
            }
        },
        InvokeContract::Chunk(chunk, allow_executions) => {
            log!(log_level, "Contract {} invoking function/chunk {} (allow executions: {})", contract, chunk, allow_executions);
            if !module.is_callable_chunk(chunk as usize) {
                log!(log_level, "Invoke contract {} chunk {} not found", contract, chunk);
                return Err(ExitError::InvalidEntry);
            }

            vm.invoke_chunk_with_args(chunk, parameters)?;
            chain_state.executions.allow_executions = allow_executions;
        },
    }

    Ok(())
}

// Create the VM and run the required contrac twith all needed functions
pub(crate) async fn run_virtual_machine<'a, 'ty, P: for<'x> ContractProvider<'x>>( 
    contract_environment: ContractEnvironment<'a, 'ty, P>,
    chain_state: &mut ChainState<'a>,
    caller: &ContractCaller<'a>,
    invoke: InvokeContract,
    contract: Cow<'a, Hash>,
    deposits: IndexMap<Hash, ContractDeposit>,
    parameters: impl DoubleEndedIterator<Item = OwnedValue> + ExactSizeIterator,
    max_gas: u64,
) -> Result<(u64, u64, ExitValue), VMError> {
    let log_level = chain_state.log_level;
    let legacy = chain_state.block_version < BlockVersion::V6;
    let caller_hash = caller.get_hash();

    log!(log_level, "Contract {} execution started: caller {}, invoke {:?}, max gas {}", contract, caller_hash, invoke, format_xelis(max_gas));

    let mut original_storage = HashMap::new();
    let mut vm = VM::default();
    vm.context_mut().insert(contract_environment.version);

    // Insert the module to load
    let metadata = ContractMetadata {
        contract_executor: contract.as_ref().clone(),
        contract_version: contract_environment.version,
        contract_caller: None,
        deposits,
    };
    let module = ModuleMetadata {
        module: Reference::Borrowed(contract_environment.module),
        metadata: Reference::Shared(Arc::new(metadata)),
        environment: Reference::Borrowed(contract_environment.environment),
    };

    // Binding failures are ordinary contract failures so malformed scheduled
    // calls and event callbacks cannot abort block application.
    if let Err(e) = prepare_vm(&mut vm, chain_state, module, invoke, parameters, log_level, contract.as_ref()) {
        log!(log_level, "Invoke contract {} failed before execution: {:#}", contract, e);
        return Ok((0, max_gas, ExitValue::Error(e)));
    }

    let context = vm.context_mut();

    // Set the gas limit for the VM
    context.set_gas_limit(max_gas);

    // insert the chain state separetly to avoid to give the S type
    context.insert_mut(chain_state);

    if legacy {
        context.insert(LegacyStorage::default());
    }

    // insert the storage through our wrapper
    // so it can be easily mocked
    // insert the storage through our wrapper so it can be easily mocked
    context.insert_ref(contract_environment.provider);

    // We need to handle the result of the VM
    // SAFETY: trusted natives retain runtime roots only in LegacyStorage.
    // Both completion and cancellation clear them before this scope drops its heap.
    let res = unsafe {
        vm.run_with_scope(|context, heap, result| {
        if let Some(storage) = context.take::<LegacyStorage>().filter(|_| result.is_some()) {
            let state = context.get_mut::<ChainState>()
                .expect("chain state initialized");

            original_storage = storage.finish(heap, state)
                .map_err(VMError::from)?;
        } // cancellation: drop references only

        Ok(())
    }) }.await;

    // Gas usage is already capped by the VM context gas limit, which may have
    // been increased by contract-funded gas injections.
    let context = vm.context_mut();

    let exit_code = match res {
        Ok(res) => {
            // If the result return 0 as exit code, it means that everything went well
            let exit_code = match res.as_u64().ok() {
                Some(v) => ExitValue::ExitCode(v),
                None => {
                    if contract_environment.version >= ContractVersion::V1 {
                        if res.calculate_depth(MAX_VALUE_DEPTH).is_err() {
                            log!(log_level, "Invoke contract {} returned a payload exceeding depth {}", contract, MAX_VALUE_DEPTH);
                            ExitValue::Error(ExitError::InvalidEntryPayloadReturn)
                        } else if !res.is_json_serializable() || !res.is_serializable() {
                            log!(log_level, "Invoke contract {} returned a non serializable value: {:#}", contract, res);
                            ExitValue::Error(ExitError::InvalidEntryPayloadReturn)
                        } else {
                            let bytes = data_size_in_bytes(&res);
                            if bytes > CONTRACT_MAX_PAYLOAD_SIZE {
                                log!(log_level, "Invoke contract {} returned a payload of size {} bytes, exceeding the maximum allowed size of {} bytes", contract, bytes, CONTRACT_MAX_PAYLOAD_SIZE);
                                ExitValue::Error(ExitError::InvalidEntryPayloadReturn)
                            } else {
                                let cost = CONTRACT_PAYLOAD_FEE_PER_BYTE * bytes as u64;
                                debug!("Invoke contract {} returned payload of size {} bytes, costing {} gas", contract, bytes, cost);
                                match context.increase_gas_usage(cost) {
                                    Ok(()) => ExitValue::Payload(res),
                                    Err(e) => {
                                        log!(log_level, "Invoke contract {} cannot pay payload gas cost: {:#}", contract, e);
                                        ExitValue::Error(EnvironmentError::from(e).into())
                                    }
                                }
                            }
                        }

                    } else {
                        ExitValue::Error(ExitError::MissingEntryExitCode)
                    }
                }
            };

            exit_code
        },
        Err(err) => {
            log!(log_level, "Invoke contract {} from {} error: {:#}", contract, caller.get_hash(), err);
            ExitValue::Error(err.into())
        }
    };

    if legacy && !exit_code.is_success() {
        // Keep only original shared child mutations when normal result validation fails.
        context.get_mut::<ChainState>().expect("chain state initialized").changes.caches = original_storage;
    }

    let gas_usage = context.current_gas_usage();
    let vm_max_gas = context.get_gas_limit();
    log!(log_level, "Contract {} execution finished: gas used {}, gas limit {}, exit {:?}", contract, gas_usage, vm_max_gas, exit_code);

    Ok((gas_usage, vm_max_gas, exit_code))
}

// Invoke a contract from a transaction
// Note that the contract must be already loaded by calling
// `is_contract_available`
pub async fn invoke_contract<'a, 'ty, P: for<'x> ContractProvider<'x>, E, B: BlockchainApplyState<'a, 'ty, P, E>>(
    caller: ContractCaller<'a>,
    state: &mut B,
    contract: Cow<'a, Hash>,
    // TODO: rework it
    deposits: Option<(&'a IndexMap<Hash, ContractDeposit>, &HashMap<&Hash, DecompressedDepositCt>)>,
    parameters: impl DoubleEndedIterator<Item = OwnedValue> + ExactSizeIterator,
    gas_sources: IndexMap<Source, u64>,
    invoke: InvokeContract,
    permission: Cow<'a, InterContractPermission>,
    post_execution: bool,
) -> Result<ExecutionResult, ContractStateError<E>> {
    debug!("Invoking contract {}: {:?}", contract, invoke);
    // Deposits are actually added to each balance
    let (contract_environment, mut chain_state) = state.get_contract_environment_for(contract.clone(), deposits.map(|(d, _)| d), caller.clone(), permission).await
        .map_err(ContractStateError::State)?;
    let block_version = chain_state.block_version;

    let max_gas = sum_gas_sources(&gas_sources)?;
    if max_gas > MAX_GAS_USAGE_PER_TX {
        return Err(ContractError::GasOverflow.into());
    }

    if gas_sources.is_empty() {
        return Err(ContractError::InvalidGasSources.into());
    }

    if block_version >= BlockVersion::V7 {
        validate_gas_sources(&caller, contract.as_ref(), &gas_sources)?;
    }

    // Total used gas by the VM
    let (mut used_gas, vm_max_gas, exit_value) = run_virtual_machine(
        contract_environment,
        &mut chain_state,
        &caller,
        invoke,
        contract.clone(),
        deposits.map(|(d, _)| d.clone()).unwrap_or_default(),
        parameters,
        max_gas
    ).await?;

    let is_success = exit_value.is_success();
    // If the contract execution was successful, we need to merge the cache
    let mut logs = chain_state.logs;

    let gas_injections = chain_state.injected_gas;
    let modules = chain_state.loaded_modules;

    if block_version >= BlockVersion::V7 {
        let injected_gas = sum_gas_sources(&gas_injections)?;
        let injected_limit = vm_max_gas.checked_sub(max_gas)
            .ok_or(ContractError::GasOverflow)?;
        let valid_sources = gas_injections.iter().all(|(source, gas)| {
            *gas > 0 && matches!(source, Source::Contract(_))
        });

        if injected_gas != injected_limit || !valid_sources {
            return Err(ContractError::InvalidGasSources.into());
        }
    }

    // On success: it is well allocated to either burned coins or scheduled execution
    // On failure: it is included in the gas refund
    let gas_fee_allowance = chain_state.gas_fee_allowance;
    let refund_gas_usage = if is_success {
        used_gas
    } else {
        used_gas.checked_sub(gas_fee_allowance)
            .ok_or(ContractError::GasOverflow)?
    };

    // If we allocated some gas fee (like for a Scheduled Execution)
    // we have to reduce the used gas so we don't pay/burn it twice
    if gas_fee_allowance > 0 {
        debug!("real used gas before allowance: {}, allowance: {}", used_gas, gas_fee_allowance);
        used_gas = used_gas.checked_sub(gas_fee_allowance)
            .ok_or(ContractError::GasOverflow)?;

        debug!("real used gas after allowance: {}", used_gas);
    }

    let executor = caller.get_hash();
    // In case of success, used_gas <= vm_max_gas
    if is_success {
        let mut changes = chain_state.changes;

        let executions = chain_state.executions.changes;

        // Some contract have injected gas to users
        if vm_max_gas > max_gas && !gas_injections.is_empty() {
            let injection_refund_gas_usage = if block_version >= BlockVersion::V7 {
                // Successful gas allowances are future liabilities. Starting at V7,
                // count them when deciding how much injected gas remains refundable,
                // while keeping them excluded from the gas charged as execution fees.
                refund_gas_usage
            } else {
                used_gas
            };

            // Refund only based on the extra max gas
            refund_extra_gas_injections(
                state,
                gas_injections,
                max_gas,
                injection_refund_gas_usage,
                vm_max_gas,
                &mut logs,
                &mut changes.caches,
                &mut changes.tracker,
                &executor,
            ).await?;
        }

        state.merge_contract_changes(
            changes,
            executions,
        ).await
            .map_err(ContractStateError::State)?;

        if !gas_sources.is_empty() {
            refund_gas_sources(state, gas_sources, refund_gas_usage, max_gas, &mut logs, &executor).await?;
        }

        // Post contract execution hook
        if post_execution {
            state.post_contract_execution(&caller, contract.as_ref()).await
                .map_err(ContractStateError::State)?;
        }
    } else {
        // Otherwise, something was wrong, we delete the outputs made by the contract
        logs.clear();

        if block_version < BlockVersion::V6 {
            let storage = chain_state.changes.caches;
            state.merge_contract_storage(storage).await
                .map_err(ContractStateError::State)?;
        }

        if !gas_sources.is_empty() {
            refund_gas_sources(state, gas_sources, refund_gas_usage, max_gas, &mut logs, &executor).await?;
        }

        // But, if we got any gas injection, fully consume it despite the error returned
        // otherwise it allows free invoke attacks
        if used_gas > max_gas && !gas_injections.is_empty() {
            // Force contracts to pay the extra used gas
            // despite the contract returned an error
            // used_gas is always capped by vm_max_gas
            let extra_used_gas = used_gas.checked_sub(max_gas)
                .ok_or(ContractError::GasOverflow)?;

            // We consume only what was used above the original max gas
            charge_gas_injections(state, gas_injections, extra_used_gas, &mut logs).await?;
        }

        // decompressed deposits may be empty because we only have plaintext deposits
        if let Some((deposits, decompressed_deposits)) = deposits.filter(|(v, _)| !v.is_empty()) {
            match &caller {
                ContractCaller::Transaction(hash, tx) => {
                    debug!("refunding deposits for transaction {}", hash);
                    refund_deposits(tx.get_source(), state, deposits, decompressed_deposits).await?;
                },
                _ => {
                    warn!("we have some deposits to refund but no TX is linked to it! These deposits are now lost in the void");
                }
            }

            // It was not successful, we need to refund the deposits
            logs.push(ContractLog::RefundDeposits);
        }
    }

    // Keep modules cache that have been loaded already
    state.set_modules_cache(modules).await
        .map_err(ContractStateError::State)?;

    // The source map already settled the unused gas.
    let (burned_gas, fee_gas) = handle_gas(&caller, state, used_gas, 0).await?;
    debug!("used gas: {}, burned gas: {}, gas fee: {}", used_gas, burned_gas, fee_gas);

    // Push the exit value to the outputs
    match exit_value.clone() {
        ExitValue::ExitCode(code) => {
            debug!("Contract exited with code {}", code);
            logs.push(ContractLog::ExitCode(Some(code)));
        },
        ExitValue::Payload(payload) => {
            debug!("Contract exited with payload");

            logs.extend([
                ContractLog::ExitPayload(payload),
                ContractLog::ExitCode(Some(0))
            ]);
        },
        ExitValue::Error(err) => {
            debug!("Contract exited with error: {}", err);

            logs.extend([
                ContractLog::ExitError(err),
                ContractLog::ExitCode(None)
            ]);
        },
    };

    // Track the outputs
    state.set_contract_logs(caller, logs).await
        .map_err(ContractStateError::State)?;

    Ok(ExecutionResult {
        used_gas,
        vm_max_gas,
        burned_gas,
        fee_gas,
        exit_value,
    })
}

fn sum_gas_sources(gas_sources: &IndexMap<Source, u64>) -> Result<u64, ContractError> {
    gas_sources.values()
        .try_fold(0u64, |sum, gas| sum.checked_add(*gas))
        .ok_or(ContractError::GasOverflow)
}

fn validate_gas_sources(
    caller: &ContractCaller<'_>,
    contract: &Hash,
    gas_sources: &IndexMap<Source, u64>,
) -> Result<(), ContractError> {
    match caller {
        ContractCaller::Scheduled(_, scheduled_contract) => {
            if scheduled_contract.as_ref() != contract
                || gas_sources.iter().any(|(source, gas)| {
                    *gas == 0 || match source {
                        Source::Contract(source_contract) => source_contract != contract,
                        Source::AccountBalance(_) => false,
                        Source::Account(_) | Source::ContractBalance(_) => true,
                    }
                })
            {
                return Err(ContractError::InvalidGasSources);
            }
        },
        ContractCaller::EventCallback(_, _) => {
            if gas_sources.len() != 1
                || gas_sources.iter().any(|(source, gas)| {
                    *gas == 0 || match source {
                        Source::ContractBalance(source_contract) => source_contract != contract,
                        Source::AccountBalance(_) => false,
                        Source::Contract(_) | Source::Account(_) => true,
                    }
                })
            {
                return Err(ContractError::InvalidGasSources);
            }
        },
        ContractCaller::Transaction(_, _) => {
            if gas_sources.len() != 1 {
                return Err(ContractError::InvalidGasSources);
            }
        },
        ContractCaller::Impersonate(key) => {
            if gas_sources.len() != 1 {
                return Err(ContractError::InvalidGasSources);
            }

            let Some((source, _)) = gas_sources.first() else {
                return Err(ContractError::InvalidGasSources);
            };

            match source {
                Source::AccountBalance(account) | Source::Account(account) if account == key.as_ref() => {},
                _ => return Err(ContractError::InvalidGasSources),
            }
        }
    }

    Ok(())
}

// We need to refund the unused scheduled gas sources.
// The provided max gas must equal the sum of all sources.
pub async fn refund_gas_sources<'a, 'ty, P: for<'x> ContractProvider<'x>, E, B: BlockchainApplyState<'a, 'ty, P, E>>(
    state: &mut B,
    gas_sources: IndexMap<Source, u64>,
    used_gas: u64,
    tx_max_gas: u64,
    logs: &mut Vec<ContractLog>,
    executor: &Hash,
) -> Result<(), ContractStateError<E>> {
    let total_sources = sum_gas_sources(&gas_sources)?;
    if total_sources != tx_max_gas {
        return Err(ContractError::GasOverflow.into());
    }

    let gas_refund = tx_max_gas.saturating_sub(used_gas);

    // Refund proportionally to the scheduled gas sources
    // examples:
    // available: 1000
    // source 1: 200
    // source 2: 200
    // used: 1200
    // refund 1: 100
    // refund 2: 100
    let target_refund = gas_refund.min(total_sources);
    if target_refund == 0 {
        return Ok(());
    }

    let mut total_refunded = 0u64;
    let mut refunds = Vec::new();
    for (source, gas) in gas_sources.into_iter() {
        // Calculate the proportional part of the refund without float.
        let refund = ((gas as u128 * target_refund as u128) / total_sources as u128) as u64;
        let refund_amount = refund.min(gas);
        total_refunded = total_refunded.checked_add(refund_amount)
            .ok_or(ContractError::GasOverflow)?;
        refunds.push((source, refund_amount, gas));
    }

    // Integer division can leave a remainder. Pay it to existing sources with
    // remaining capacity so the total refund is exact and no source is overpaid.
    let mut remaining_refund = target_refund.checked_sub(total_refunded)
        .ok_or(ContractError::GasOverflow)?;

    for (_, refund_amount, gas) in refunds.iter_mut() {
        if remaining_refund == 0 {
            break;
        }

        let capacity = gas.saturating_sub(*refund_amount);
        let extra = capacity.min(remaining_refund);
        *refund_amount = refund_amount.checked_add(extra)
            .ok_or(ContractError::GasOverflow)?;
        remaining_refund -= extra;
    }

    // Validate all recipients before issuing refunds or logging a partial payout.
    for (source, refund_amount, _) in refunds.iter() {
        if *refund_amount == 0 {
            continue;
        }

        match source {
            Source::Contract(contract) | Source::ContractBalance(contract) => {
                let (_, balance) = state.get_contract_balance_for_gas(contract).await
                    .map_err(ContractStateError::State)?;

                balance.checked_add(*refund_amount)
                    .ok_or(ContractError::BalanceOverflow)?;
            },
            Source::Account(account) | Source::AccountBalance(account) => {
                state.get_receiver_balance(Cow::Owned(account.clone()), Cow::Owned(XELIS_ASSET)).await
                    .map_err(ContractStateError::State)?;
            }
        }
    }

    // Refund the gas to the sources
    for (source, refund_amount, _) in refunds.into_iter() {
        if refund_amount == 0 {
            continue;
        }

        match &source {
            Source::Contract(contract) | Source::ContractBalance(contract) => {
                let (versioned_state, balance) = state.get_contract_balance_for_gas(contract).await
                    .map_err(ContractStateError::State)?;

                versioned_state.mark_updated();

                *balance = balance.checked_add(refund_amount)
                    .ok_or(ContractError::BalanceOverflow)?;
                debug!("Refund {} XEL to contract {} for gas fee", refund_amount, contract);

            },
            Source::Account(account) | Source::AccountBalance(account) => {
                debug!("Refund {} XEL to account {} for gas fee", refund_amount, account.as_address(state.is_mainnet()));
                let balance = state.get_receiver_balance(Cow::Owned(account.clone()), Cow::Owned(XELIS_ASSET)).await
                    .map_err(ContractStateError::State)?;

                *balance += refund_amount;
                state.get_contract_tracker_mut().track_gas_refund(executor, account, refund_amount)?;
            }
        }

        logs.push(ContractLog::RefundGas { amount: refund_amount, source });
    }

    Ok(())
}

// Refund extra gas injections when the max gas was increased
// in the contract caches
pub async fn refund_extra_gas_injections<'a, 'ty, P: for<'x> ContractProvider<'x>, E, B: BlockchainApplyState<'a, 'ty, P, E>>(
    state: &mut B,
    gas_injections: IndexMap<Source, u64>,
    max_gas: u64,
    used_gas: u64,
    vm_max_gas: u64,
    outputs: &mut ContractLogs,
    caches: &mut HashMap<Hash, ContractCache>,
    tracker: &mut ContractEventTracker,
    executor: &Hash,
) -> Result<(), ContractStateError<E>> {
    let gas_paid_by_invoke = max_gas.max(used_gas);
    let mut gas_refund_left = vm_max_gas.checked_sub(gas_paid_by_invoke)
        .ok_or(ContractError::GasOverflow)?;
    let mut refunds = Vec::new();

    // Reverse the iterator so the latest entry is the first to be refunded
    for (source, gas) in gas_injections.into_iter().rev() {
        // the gas provided by the contract
        // is lower or equal to whats left to refund
        if gas_refund_left > 0 {
            let refund = gas.min(gas_refund_left);
            let consumed = gas - refund;
            gas_refund_left -= refund;
            refunds.push((source, refund, consumed));
        } else {
            refunds.push((source, 0, gas));
        }
    }

    for (source, refund, _) in refunds.iter() {
        if *refund == 0 {
            continue;
        }

        match source {
            Source::Contract(contract) | Source::ContractBalance(contract) => {
                let cache = caches.get(contract)
                    .ok_or(ContractError::ContractCache)?;

                let (_, balance) = cache.balances.get(&XELIS_ASSET)
                    .ok_or(ContractError::GasBalance)?
                    .as_ref()
                    .ok_or(ContractError::GasBalance)?;

                balance.checked_add(*refund)
                    .ok_or(ContractError::BalanceOverflow)?;
            },
            Source::Account(account) | Source::AccountBalance(account) => {
                state.get_receiver_balance(Cow::Owned(account.clone()), Cow::Owned(XELIS_ASSET)).await
                    .map_err(ContractStateError::State)?;
            }
        }
    }

    for (source, refund, consumed) in refunds {
        match &source {
            Source::Contract(contract) | Source::ContractBalance(contract) => {
                if refund > 0 {
                    let cache = caches.get_mut(contract)
                        .ok_or(ContractError::ContractCache)?;

                    let (state, balance) = cache.balances.get_mut(&XELIS_ASSET)
                        .ok_or(ContractError::GasBalance)?
                        .as_mut()
                        .ok_or(ContractError::GasBalance)?;

                    debug!("Refund {} XEL to contract {} for gas fee", refund, contract);
                    *balance = balance.checked_add(refund)
                        .ok_or(ContractError::BalanceOverflow)?;
                    state.mark_updated();
                }

                debug!("Contract {} refunded {}, consumed {}", contract, refund, consumed);

                if consumed > 0 {
                    outputs.push(ContractLog::GasInjection { contract: contract.clone(), amount: consumed });
                }
            },
            Source::Account(account) | Source::AccountBalance(account) => {
                if refund > 0 {
                    debug!("Refund {} XEL to account {} for gas fee", refund, account.as_address(state.is_mainnet()));

                    let balance = state.get_receiver_balance(Cow::Owned(account.clone()), Cow::Owned(XELIS_ASSET)).await
                        .map_err(ContractStateError::State)?;

                    *balance += refund;
                    tracker.track_gas_refund(executor, account, refund)?;
                }
            }
        }

        if refund > 0 {
            outputs.push(ContractLog::GasInjectionRefund { amount: refund, source });
        }
    }

    Ok(())
}

// Directly apply to the state the gas injections consumed
// This is called when the contract failed and has still used the injected gas
pub async fn charge_gas_injections<'a, 'ty, P: for<'x> ContractProvider<'x>, E, B: BlockchainApplyState<'a, 'ty, P, E>>(
    state: &mut B,
    gas_injections: IndexMap<Source, u64>,
    mut extra_used_gas: u64,
    outputs: &mut ContractLogs,
) -> Result<(), ContractStateError<E>> {
    let mut charges = Vec::new();

    // Consume the injections in order
    // so the first to inject is the first to be consumed
    for (source, gas) in gas_injections.into_iter() {
        if extra_used_gas == 0 {
            debug!("No more extra used gas to consume from injections");
            break;
        }

        // Consume as much as possible from this contract’s injection
        let consumed = gas.min(extra_used_gas);

        // Decrease what’s left to pay
        extra_used_gas -= consumed;

        // Consume the used gas from the source balance
        match source {
            Source::Contract(contract) | Source::ContractBalance(contract) => {
                let (_, balance) = state.get_contract_balance_for_gas(&contract).await
                    .map_err(ContractStateError::State)?;

                balance.checked_sub(consumed)
                    .ok_or(ContractError::GasOverflow)?;

                charges.push((contract, consumed));
            },
            Source::Account(account) | Source::AccountBalance(account) => {
                // Nothing to do, because it was taken from the gas usage directly
                warn!("Consume gas injection of {} from account {}, this is not possible in current protocol", gas, account.as_address(state.is_mainnet()));
                return Err(ContractError::GasOverflow.into());
            }
        }
    }

    if extra_used_gas > 0 {
        warn!("Not enough gas injections to cover extra used gas: {}", extra_used_gas);
        return Err(ContractError::GasOverflow.into());
    }

    for (contract, consumed) in charges {
        debug!("Consume {} gas from contract {} despite error", consumed, contract);
        let (versioned_state, balance) = state.get_contract_balance_for_gas(&contract).await
            .map_err(ContractStateError::State)?;

        versioned_state.mark_updated();

        *balance = balance
            .checked_sub(consumed)
            .ok_or(ContractError::GasOverflow)?;

        outputs.push(ContractLog::GasInjection { contract, amount: consumed });
    }

    Ok(())
}

fn calculate_burned_gas(used_gas: u64) -> Result<u64, ContractError> {
    Ok(used_gas.checked_mul(TX_GAS_BURN_PERCENT)
        .ok_or(ContractError::GasOverflow)? / 100)
}

pub async fn handle_gas<'a, 'ty, P: for<'x> ContractProvider<'x>, E, B: BlockchainApplyState<'a, 'ty, P, E>>(
    caller: &ContractCaller<'a>,
    state: &mut B,
    used_gas: u64,
    refund_gas: u64,
) -> Result<(u64, u64), ContractStateError<E>> {
    // Part of the gas is burned
    let burned_gas = calculate_burned_gas(used_gas)?;
    // Part of the gas is given to the miners as fees
    let gas_fee = used_gas.checked_sub(burned_gas)
        .ok_or(ContractError::GasOverflow)?;

    debug!("Invoke contract used gas: {}, burned: {}, fee: {}, refund: {}", used_gas, burned_gas, gas_fee, refund_gas);
    state.add_burned_fee(burned_gas).await
        .map_err(ContractStateError::State)?;

    state.add_gas_fee(gas_fee).await
        .map_err(ContractStateError::State)?;

    if refund_gas > 0 {
        // If we have some funds to refund, we add it to the sender balance
        // But to prevent any front running, we add to the sender balance by considering him as a receiver.
        if let ContractCaller::Transaction(hash, tx) = caller {
            let balance = state.get_receiver_balance(Cow::Borrowed(tx.get_source()), Cow::Owned(XELIS_ASSET)).await
                .map_err(ContractStateError::State)?;

            *balance += Scalar::from(refund_gas);
            state.get_contract_tracker_mut().track_gas_refund(hash, tx.get_source(), refund_gas)?;
        }
    }

    Ok((burned_gas, gas_fee))
}

// Refund the deposits made by the user to the contract
pub async fn refund_deposits<'a, 'ty, P: for<'x> ContractProvider<'x>, E, B: BlockchainApplyState<'a, 'ty, P, E>>(
    source: &'a CompressedPublicKey,
    state: &mut B,
    deposits: &'a IndexMap<Hash, ContractDeposit>,
    decompressed_deposits: &HashMap<&Hash, DecompressedDepositCt>,
) -> Result<(), ContractStateError<E>> {
    for (asset, deposit) in deposits.iter() {
        trace!("Refunding deposit {:?} for asset: {} to {}", deposit, asset, source.as_address(state.is_mainnet()));

        let balance = state.get_receiver_balance(Cow::Borrowed(source), Cow::Borrowed(asset)).await
            .map_err(ContractStateError::State)?;

        match deposit {
            ContractDeposit::Public(amount) => {
                *balance += Scalar::from(*amount);
            },
            ContractDeposit::Private { .. } => {
                let ct = decompressed_deposits.get(asset)
                    .ok_or(ContractError::DepositNotFound)?;

                *balance += Ciphertext::new(ct.commitment.clone(), ct.sender_handle.clone());
            }
        }
    }

    Ok(())
}
