use std::{borrow::Cow, sync::Arc};
use indexmap::IndexMap;

use silex_builder::EnvironmentBuilder;
use silex_compiler::Compiler;
use silex_lexer::Lexer;
use silex_parser::Parser;
use xelis_vm::{Heap, PrimitiveInteger, Module, Primitive, OwnedValue};
use super::{export_contract_parameters, export_contract_value};

use crate::{
    asset::{AssetData, AssetOwner, MaxSupplyMode},
    config::{TX_GAS_BURN_PERCENT, XELIS_ASSET},
    contract::{
        AssetChanges,
        ContractMetadata,
        ContractModule,
        ContractVersion,
        ExitError,
        InterContractPermission,
        Source,
        vm::{self, ContractCaller, ContractStateError, InvokeContract}
    },
    crypto::{Hash, KeyPair, PublicKey},
    transaction::{mock::{MockAccount, MockChainState}, verify::BlockchainContractState},
    versioned::VersionedState
};

mod gas;
mod events;
mod storage;
mod btree;
mod permission;
mod inter_calls;
mod asset;

fn add_zero_xelis_account(chain_state: &mut MockChainState) -> PublicKey {
    let keypair = KeyPair::new();
    let source = keypair.get_public_key().compress();
    chain_state.accounts.insert(source.clone(), MockAccount {
        balances: [(XELIS_ASSET, keypair.get_public_key().encrypt(0u64))].into_iter().collect(),
        nonce: 0,
    });
    source
}

#[test]
fn native_value_exports_enforce_depth_per_value() {
    let nested = |depth| {
        (0..depth).fold(OwnedValue::from(1u64), |value, _| OwnedValue::Object(vec![value]))
    };
    let mut heap = unsafe { Heap::new() };

    for (depth, accepted) in [(16, true), (17, false)] {
        let value = heap.import_owned(nested(depth));
        assert_eq!(export_contract_value(value.into(), &mut heap).is_ok(), accepted);

        let parameters = heap.import_owned(OwnedValue::Object(vec![nested(depth)]));
        assert_eq!(export_contract_parameters(parameters.into(), &mut heap).is_ok(), accepted);
    }
}

/// Compiles the given contract code into a Module
#[track_caller]
pub fn compile_contract(environment: &EnvironmentBuilder<ContractMetadata>, enforce_public_params: bool, code: &str) -> anyhow::Result<Module> {
    let tokens = Lexer::new(code)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;

    let parser = Parser::with(tokens.into_iter(), &environment);
    let (program, _) = parser.parse()
        .expect("contract code");

    let compiler = Compiler::new(&program, environment.environment())
        .with_enforce_public_parameters(enforce_public_params);
    let module = compiler.compile()?;

    Ok(module)
}

/// Creates a contract in the given chain state without invoking its constructor
pub fn create_contract(state: &mut MockChainState, code: &str, version: ContractVersion) -> anyhow::Result<Hash> {
    state.assets.entry(XELIS_ASSET).or_insert_with(|| Some(AssetChanges {
        data: (
            VersionedState::New,
            AssetData::new(
                8,
                "XELIS".to_owned(),
                "XELIS".to_owned(),
                MaxSupplyMode::None,
                AssetOwner::None,
            )
        ),
        circulating_supply: (VersionedState::New, u64::MAX),
    }));

    let module = compile_contract(&state.env_builders[&version], version >= ContractVersion::V1, code)?;

    let hash = Hash::new(rand::random());
    state.internal_set_contract_module(
        hash.clone(),
        ContractModule {
            version,
            module: Arc::new(module),
        },
    );

    Ok(hash)
}

/// Deploys a contract by creating it and invoking its constructor (hook 0)
pub async fn deploy_contract(state: &mut MockChainState, code: &str, version: ContractVersion) -> anyhow::Result<(Hash, vm::ExecutionResult)> {
    let contract_hash = create_contract(state, code, version)?;

    let payer = add_zero_xelis_account(state);
    let execution = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(payer.clone())),
        state,
        Cow::Owned(contract_hash.clone()),
        None,
        std::iter::empty(),
        [(Source::Account(payer), 100000)].into(),
        InvokeContract::Hook(0),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("deploy contract");

    Ok((contract_hash, execution))
}

/// Invokes a contract with the given entry point and parameters
pub async fn invoke_contract(
    state: &mut MockChainState,
    contract: &Hash,
    entry: InvokeContract,
    params: Vec<OwnedValue>,
) -> Result<vm::ExecutionResult, ContractStateError<anyhow::Error>> {
    invoke_contract_with_permission(
        state,
        contract,
        entry,
        params,
        InterContractPermission::default(),
    ).await
}

pub async fn invoke_contract_with_permission<'a>(
    state: &mut MockChainState,
    contract: &Hash,
    entry: InvokeContract,
    params: Vec<OwnedValue>,
    permission: InterContractPermission,
) -> Result<vm::ExecutionResult, ContractStateError<anyhow::Error>> {
    let payer = add_zero_xelis_account(state);
    vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(payer.clone())),
        state,
        Cow::Owned(contract.clone()),
        None,
        params.into_iter(),
        [(Source::Account(payer), 1_000_000)].into(),
        entry,
        Cow::Owned(permission),
        true,
    ).await
}

#[tokio::test]
async fn test_execute_simple_contract() {
    // Compile a simple contract that returns 0 (success)
    let code = r#"
        entry main() {
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let contract_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("create contract");

    // Invoke the contract with entry point 0
    let payer = add_zero_xelis_account(&mut chain_state);
    let result = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(payer.clone())),
        &mut chain_state,
        Cow::Owned(contract_hash),
        None,
        std::iter::empty(),
        [(Source::Account(payer), 10000)].into(),
        InvokeContract::Entry(0),
        Cow::Owned(Default::default()),
        true,
    ).await;

    assert!(result.is_ok(), "contract execution failed: {:?}", result);
    assert!(result.unwrap().is_success(), "contract should return success (exit code 0)");
}

#[tokio::test]
async fn test_contract_with_computation() {
    // Contract that performs some computation
    let code = r#"
        entry main() {
            let a: u64 = 10;
            let b: u64 = 20;
            let sum: u64 = a + b;
            require(sum == 30, "Sum must be 30");
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let contract_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("compile contract");

    // Invoke the contract
    let payer = add_zero_xelis_account(&mut chain_state);
    let result = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(payer.clone())),
        &mut chain_state,
        Cow::Owned(contract_hash.clone()),
        None,
        std::iter::empty(),
        [(Source::Account(payer), 10000)].into(),
        InvokeContract::Entry(0),
        Cow::Owned(Default::default()),
        true,
    ).await;

    assert!(result.is_ok(), "contract execution failed: {:?}", result);
    assert!(result.unwrap().is_success(), "contract should return success");
}

#[tokio::test]
async fn test_contract_with_parameters() {
    // Contract that takes two parameters and uses them
    let code = r#"
        entry add(a: u64, b: u64) {
            let sum: u64 = a + b;
            require(sum == 30, "Sum must be 30");
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let contract_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("compile contract");

    // Invoke the contract with parameters (10 and 20)
    let params = vec![
        Primitive::Integer(PrimitiveInteger::U64(10)).into(),
        Primitive::Integer(PrimitiveInteger::U64(20)).into(),
    ];

    let payer = add_zero_xelis_account(&mut chain_state);
    let result = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(payer.clone())),
        &mut chain_state,
        Cow::Owned(contract_hash),
        None,
        params.into_iter(),
        [(Source::Account(payer), 10000)].into(),
        InvokeContract::Entry(0),
        Cow::Owned(Default::default()),
        true,
    ).await;

    assert!(result.is_ok(), "contract execution failed: {:?}", result);
    assert!(result.unwrap().is_success(), "contract should return success (exit code 0)");
}

#[tokio::test]
async fn test_refund_with_gas_sources() {
    // Contract that performs some computation
    let code = r#"
        entry main() {
            let a: u64 = 10;
            let b: u64 = 20;
            let sum: u64 = a + b;
            require(sum == 30, "Sum must be 30");
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let contract_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("compile contract");

    let contract1 = Hash::new([2u8; 32]);
    let contract2 = Hash::new([3u8; 32]);

    let mut gas_sources = IndexMap::new();
    gas_sources.insert(Source::Contract(contract1.clone()), 5000u64);
    gas_sources.insert(Source::Contract(contract2.clone()), 5000u64);

    // Invoke the contract
    let result = vm::invoke_contract(
        ContractCaller::Scheduled(Cow::Owned(Hash::zero()), Cow::Borrowed(&contract_hash)),
        &mut chain_state,
        Cow::Owned(contract_hash.clone()),
        None,
        std::iter::empty(),
        gas_sources,
        InvokeContract::Entry(0),
        Cow::Owned(Default::default()),
        true,
    ).await;

    let execution = result.expect("contract execution failed");
    assert!(execution.is_success(), "contract should return success");

    assert_eq!(execution.vm_max_gas, 10_000, "both gas sources must contribute to the VM limit");

    // Calculate expected fee gas and burned gas
    let burned_gas = execution.used_gas * TX_GAS_BURN_PERCENT / 100;
    let gas_fee = execution.used_gas - burned_gas;

    assert_eq!(execution.burned_gas, burned_gas, "burned gas should match expected value");
    assert_eq!(execution.fee_gas, gas_fee, "fee gas should match expected value");
    assert_eq!(execution.used_gas, burned_gas + gas_fee, "used gas should equal burned gas plus fee gas");

    let expected_refund = 10000 - execution.used_gas;
    let expected_refund_per_source = expected_refund / 2;
    let expected_refund_remainder = expected_refund % 2;

    // Check that the actual contract didn't receive any refund
    let (_, actual_contract_balance) = chain_state.get_contract_balance_for_gas(&contract_hash).await.unwrap();
    assert_eq!(*actual_contract_balance, 0, "actual contract gas balance should be 0 after execution");

    // Check the contract balances
    let contract_balance_1 = {
        let (_, balance) = chain_state.get_contract_balance_for_gas(&contract1).await.unwrap();
        *balance
    };
    assert_eq!(
        contract_balance_1,
        expected_refund_per_source + expected_refund_remainder,
        "first gas source should receive its share plus deterministic rounding remainder"
    );

    let contract_balance_2 = {
        let (_, balance) = chain_state.get_contract_balance_for_gas(&contract2).await.unwrap();
        *balance
    };

    assert_eq!(contract_balance_2, expected_refund_per_source, "second gas source should receive its share");
    assert_eq!(
        contract_balance_1 + contract_balance_2,
        expected_refund,
        "gas source refunds must conserve the full unused gas"
    );

    assert_eq!(chain_state.contract_caches.len(), 3);
}

#[tokio::test]
async fn native_point_return_preserves_instance_reference() {
    let code = r#"
        entry main() {
            let point = RistrettoPoint::identity();
            let returned = point.add_scalar(Scalar::ONE);
            returned.sub_scalar(Scalar::ONE);
            if !point.is_identity() {
                return 1
            }
            return 0
        }
    "#;
    let mut state = MockChainState::new();
    let contract = create_contract(&mut state, code, ContractVersion::V1).unwrap();
    let result = invoke_contract(&mut state, &contract, InvokeContract::Entry(0), vec![]).await.unwrap();
    assert!(result.is_success(), "{:?}", result);
}


#[tokio::test]
async fn native_runtime_results_roundtrip() {
    let code = r#"
        entry main() -> bytes {
            let hash = Hash::max();
            assert(Hash::from_array(hash.to_array()) == hash);
            assert(Hash::from_bytes(hash.to_bytes()) == hash);
            assert(Hash::from_hex(hash.to_hex()) == hash);
            let scalar = Scalar::from_u64(7);
            assert(Scalar::from_bytes(scalar.to_bytes()).unwrap() == scalar);
            let block = Block::current();
            assert(block.transactions_hashes().len() == block.transactions().len());
            assert(get_deposits().len() == 0);
            return hash.to_bytes()
        }
    "#;
    let mut state = MockChainState::new();
    let contract = create_contract(&mut state, code, ContractVersion::V1).unwrap();
    let result = invoke_contract(&mut state, &contract, InvokeContract::Entry(0), vec![]).await.unwrap();
    let vm::ExitValue::Payload(value) = result.exit_value else {
        panic!("expected a payload from native runtime values");
    };
    assert_eq!(value, OwnedValue::Bytes(vec![u8::MAX; 32]));
}

#[tokio::test]
async fn entry_return_payload_enforces_depth_limit() {
    let code = r#"
        entry main(value: any[]) -> any[] {
            let payload: any[] = [];
            payload.push(value);
            return payload
        }
    "#;
    let mut state = MockChainState::new();
    let contract = create_contract(&mut state, code, ContractVersion::V1).unwrap();
    let nested = (0..15).fold(OwnedValue::from(1u64), |value, _| OwnedValue::Object(vec![value]));

    let valid = invoke_contract(&mut state, &contract, InvokeContract::Entry(0), vec![nested.clone()]).await.unwrap();
    let payload = OwnedValue::Object(vec![nested]);
    assert!(matches!(valid.exit_value, vm::ExitValue::Payload(value) if value == payload));

    let invalid = invoke_contract(&mut state, &contract, InvokeContract::Entry(0), vec![payload]).await.unwrap();
    assert!(matches!(invalid.exit_value, vm::ExitValue::Error(ExitError::InvalidEntryPayloadReturn)));
}
