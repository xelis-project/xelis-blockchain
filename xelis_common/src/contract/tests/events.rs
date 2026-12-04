use crate::{
    block::BlockVersion,
    config::{COST_PER_EVENT_LISTENER, EVENT_LISTENER_MIN_GAS, FEE_PER_BYTE_STORED_CONTRACT},
    contract::{ContractLog, EventCallbackRegistration, Source},
    crypto::{KeyPair, PublicKey},
    serializer::Serializer,
    transaction::mock::MockAccount,
};

use super::*;

fn add_zero_xelis_account(chain_state: &mut MockChainState) -> PublicKey {
    let keypair = KeyPair::new();
    let source = keypair.get_public_key().compress();
    chain_state.accounts.insert(source.clone(), MockAccount {
        balances: [(XELIS_ASSET, keypair.get_public_key().encrypt(0u64))].into_iter().collect(),
        nonce: 0,
    });
    source
}

#[tokio::test]
async fn contract_event_flow() {
    // Create a contract that emits an event when called
    // Another contract that register an event listener from previous one
    // Call the first contract and verify the event is captured & well processed

    let code = r#"
        entry call_event() {
            emit_event(42, ["hello", "world!"]);
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let emitter_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("create emit event contract");

    let code = r#"
        fn on_contract_event(a: string, b: string) -> u64 {
            assert(a == "hello");
            assert(b == "world!");
            println(a + " " + b + " !");
            return 0
        }

        entry register() -> u64 {
            let contract_hash = Hash::from_hex("CONTRACT_HASH");
            let contract = Contract::new(contract_hash).expect("load contract");
            contract.listen_event(42, on_contract_event, 500);
            
            return 0
        }
    "#.replace("CONTRACT_HASH", &emitter_hash.to_string());

    // Create the listener contract and register the callback from an account-backed execution.
    let listener_hash = create_contract(&mut chain_state, &code, ContractVersion::V1)
        .expect("create listener contract");
    let source = add_zero_xelis_account(&mut chain_state);
    let execution = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(source)),
        &mut chain_state,
        Cow::Owned(listener_hash),
        None,
        std::iter::empty(),
        IndexMap::new(),
        100000,
        InvokeContract::Entry(1),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("register listener contract");

    assert!(execution.is_success(), "listener registration failed {:?}", execution);

    // Invoke the emitter contract to trigger the event
    let execution = invoke_contract(
        &mut chain_state,
        &emitter_hash,
        InvokeContract::Entry(0),
        vec![],
    ).await.expect("invoke emitter contract");

    assert!(execution.is_success(), "emitter contract execution failed {:?}", execution);

    let mut executions = 0;
    for (_, logs) in chain_state.contract_logs {
        for log in logs {
            match log {
                ContractLog::ExitCode(Some(0)) => {
                    executions += 1;
                },
                _ => {},
            }
        }
    }

    // - listener registration execution
    // - call_event execution
    // - on_contract_event execution
    assert_eq!(executions, 3);
}

// A listener can register again from its own callback, but it is triggered
// at most once per event during a VM call: the new registration is kept
// for the next VM calls, which can trigger it again in the same block
#[tokio::test]
async fn listener_re_registers_in_callback_and_fires_once_per_vm_call() {
    let code = r#"
        entry call_event() {
            emit_event(42, ["first"]);
            emit_event(42, ["second"]);
            return 0
        }
    "#;

    // From V7, a registration made by a callback is paid by the listener contract balance
    let mut chain_state = MockChainState::with(BlockVersion::V7);
    let emitter_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("create emit event contract");

    let code = r#"
        fn on_contract_event(a: string) -> u64 {
            let contract = Contract::new(Hash::from_hex("CONTRACT_HASH")).expect("load contract");
            let registered = contract.listen_event(42, on_contract_event, 50000);
            require(registered, "listener must be able to register again once triggered");
            return 0
        }

        entry register() -> u64 {
            let contract = Contract::new(Hash::from_hex("CONTRACT_HASH")).expect("load contract");
            let registered = contract.listen_event(42, on_contract_event, 100000);
            require(registered, "first registration failed");
            return 0
        }
    "#.replace("CONTRACT_HASH", &emitter_hash.to_string());

    let listener_hash = create_contract(&mut chain_state, &code, ContractVersion::V1)
        .expect("create listener contract");
    chain_state.set_contract_balance(&listener_hash, &XELIS_ASSET, 1_000_000);
    let source = add_zero_xelis_account(&mut chain_state);
    let execution = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(source)),
        &mut chain_state,
        Cow::Owned(listener_hash.clone()),
        None,
        std::iter::empty(),
        IndexMap::new(),
        500000,
        InvokeContract::Entry(1),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("register listener contract");

    assert!(execution.is_success(), "listener registration failed {:?}", execution);

    // Emit the same event twice in the same VM call
    let execution = invoke_contract(
        &mut chain_state,
        &emitter_hash,
        InvokeContract::Entry(0),
        vec![],
    ).await.expect("invoke emitter contract");

    assert!(execution.is_success(), "emitter contract execution failed {:?}", execution);

    let mut successes = 0;
    let mut failures = 0;
    for (_, logs) in chain_state.contract_logs.iter() {
        for log in logs.iter() {
            match log {
                ContractLog::ExitCode(Some(0)) => successes += 1,
                ContractLog::ExitCode(None) => failures += 1,
                _ => {},
            }
        }
    }

    // - listener registration
    // - call_event
    // - a single on_contract_event, which registered again successfully
    assert_eq!(failures, 0, "callback must be able to register again");
    assert_eq!(successes, 3, "listener must be triggered only once in the VM call");

    // The new registration is pending for the next VM calls
    let listeners = chain_state.events_listeners.get(&(emitter_hash.clone(), 42))
        .expect("new registration must be kept");
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].0, listener_hash);

    // Another VM call in the same block triggers the listener again
    chain_state.contract_logs.clear();
    let execution = invoke_contract(
        &mut chain_state,
        &emitter_hash,
        InvokeContract::Entry(0),
        vec![],
    ).await.expect("invoke emitter contract again");

    assert!(execution.is_success(), "emitter contract execution failed {:?}", execution);

    let mut successes = 0;
    let mut failures = 0;
    for (_, logs) in chain_state.contract_logs.iter() {
        for log in logs.iter() {
            match log {
                ContractLog::ExitCode(Some(0)) => successes += 1,
                ContractLog::ExitCode(None) => failures += 1,
                _ => {},
            }
        }
    }

    // - call_event
    // - a single on_contract_event, which registered again successfully
    assert_eq!(failures, 0, "callback must be able to register again");
    assert_eq!(successes, 2, "listener must be triggered again by a new VM call");

    let listeners = chain_state.events_listeners.get(&(emitter_hash, 42))
        .expect("new registration must be kept");
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].0, listener_hash);
}

// A listener registered in a previous block (so in storage) can register again
// from its callback: the storage still reports the consumed registration
// until the block is finalized and must not be relied on
#[tokio::test]
async fn listener_from_storage_re_registers_in_callback() {
    let code = r#"
        entry call_event() {
            emit_event(42, ["first"]);
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let emitter_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("create emit event contract");

    let code = r#"
        fn on_contract_event(a: string) -> u64 {
            let contract = Contract::new(Hash::from_hex("CONTRACT_HASH")).expect("load contract");
            let registered = contract.listen_event(42, on_contract_event, 5000);
            require(registered, "listener must be able to register again once triggered");
            return 0
        }

        entry register() -> u64 {
            let contract = Contract::new(Hash::from_hex("CONTRACT_HASH")).expect("load contract");
            let registered = contract.listen_event(42, on_contract_event, 100000);
            require(registered, "first registration failed");
            return 0
        }
    "#.replace("CONTRACT_HASH", &emitter_hash.to_string());

    let listener_hash = create_contract(&mut chain_state, &code, ContractVersion::V1)
        .expect("create listener contract");
    let source = add_zero_xelis_account(&mut chain_state);
    let execution = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(source)),
        &mut chain_state,
        Cow::Owned(listener_hash.clone()),
        None,
        std::iter::empty(),
        IndexMap::new(),
        200000,
        InvokeContract::Entry(1),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("register listener contract");

    assert!(execution.is_success(), "listener registration failed {:?}", execution);

    // Simulate a new block: the registration is now stored and no longer in the block cache
    chain_state.provider.event_callbacks.insert((emitter_hash.clone(), 42, listener_hash.clone()));
    chain_state.contract_caches.get_mut(&listener_hash)
        .expect("listener cache")
        .events_listeners
        .clear();
    chain_state.contract_logs.clear();

    let execution = invoke_contract(
        &mut chain_state,
        &emitter_hash,
        InvokeContract::Entry(0),
        vec![],
    ).await.expect("invoke emitter contract");

    assert!(execution.is_success(), "emitter contract execution failed {:?}", execution);

    let mut successes = 0;
    let mut failures = 0;
    for (_, logs) in chain_state.contract_logs.iter() {
        for log in logs.iter() {
            match log {
                ContractLog::ExitCode(Some(0)) => successes += 1,
                ContractLog::ExitCode(None) => failures += 1,
                _ => {},
            }
        }
    }

    // - call_event
    // - on_contract_event, which registered again successfully
    assert_eq!(failures, 0, "callback must be able to register again");
    assert_eq!(successes, 2);

    let listeners = chain_state.events_listeners.get(&(emitter_hash, 42))
        .expect("new registration must be kept");
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].0, listener_hash);
}

// get_contract_caller() must return null when the contract is invoked directly
#[tokio::test]
async fn get_contract_caller_is_null_for_direct_invocation() {
    let code = r#"
        entry main() -> u64 {
            let caller: optional<Hash> = get_contract_caller();
            require(caller == null, "expected no contract caller for direct invocation");
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let contract = create_contract(&mut chain_state, code, ContractVersion::V1)
        .expect("create contract");

    let result = invoke_contract(&mut chain_state, &contract, InvokeContract::Entry(0), vec![])
        .await
        .expect("invoke contract");

    assert!(result.is_success(), "expected success: {:?}", result);
}

#[tokio::test]
async fn listen_event_rejects_max_gas_below_minimum() {
    // Before V7, only zero is rejected
    listen_event_rejects_max_gas(BlockVersion::V3, 0).await;

    for max_gas in [0, EVENT_LISTENER_MIN_GAS - 1] {
        listen_event_rejects_max_gas(BlockVersion::V7, max_gas).await;
    }
}

async fn listen_event_rejects_max_gas(version: BlockVersion, max_gas: u64) {
    let emitter_code = r#"
        entry emit() -> u64 {
            emit_event(7, []);
            return 0
        }
    "#;

    let mut chain_state = MockChainState::with(version);
    let emitter = create_contract(&mut chain_state, emitter_code, ContractVersion::V1)
        .expect("create emitter");

    let listener_code = r#"
        fn on_event() -> u64 {
            return 0
        }

        entry register() -> u64 {
            let emitter: Hash = Hash::from_hex("EMITTER_HASH");
            let contract = Contract::new(emitter).expect("load emitter");
            contract.listen_event(7, on_event, MAX_GAS);
            return 0
        }
    "#.replace("EMITTER_HASH", &emitter.to_string())
        .replace("MAX_GAS", &max_gas.to_string());

    let listener = create_contract(&mut chain_state, &listener_code, ContractVersion::V1)
        .expect("create listener");
    let source = add_zero_xelis_account(&mut chain_state);

    let result = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(source)),
        &mut chain_state,
        Cow::Owned(listener),
        None,
        std::iter::empty(),
        IndexMap::new(),
        100000,
        InvokeContract::Entry(1),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("register low gas listener");
    assert!(!result.is_success(), "listener registration with {} gas must fail: {:?}", max_gas, result);
    assert!(
        chain_state.events_listeners.is_empty(),
        "listener registration with {} gas must not be committed", max_gas
    );
}

// A registration made by a callback is paid by the listener contract balance:
// its reserved gas and the registration cost, so the callback doesn't need
// to reserve gas for it
#[tokio::test]
async fn listener_registration_cost_is_paid_by_contract_balance_in_callback() {
    let code = r#"
        entry call_event() {
            emit_event(42, []);
            return 0
        }
    "#;

    let mut chain_state = MockChainState::with(BlockVersion::V7);
    let emitter_hash = create_contract(&mut chain_state, code, ContractVersion::V1).expect("create emit event contract");

    let code = r#"
        fn on_contract_event() -> u64 {
            let contract = Contract::new(Hash::from_hex("CONTRACT_HASH")).expect("load contract");
            let registered = contract.listen_event(42, on_contract_event, 1000);
            require(registered, "listener must be able to register again");
            return 0
        }

        entry register() -> u64 {
            let contract = Contract::new(Hash::from_hex("CONTRACT_HASH")).expect("load contract");
            let registered = contract.listen_event(42, on_contract_event, 20000);
            require(registered, "first registration failed");
            return 0
        }
    "#.replace("CONTRACT_HASH", &emitter_hash.to_string());

    let listener_hash = create_contract(&mut chain_state, &code, ContractVersion::V1)
        .expect("create listener contract");
    let initial_balance = 1_000_000;
    chain_state.set_contract_balance(&listener_hash, &XELIS_ASSET, initial_balance);
    let source = add_zero_xelis_account(&mut chain_state);

    // Not enough gas to pay the registration from a transaction
    let execution = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(source.clone())),
        &mut chain_state,
        Cow::Owned(listener_hash.clone()),
        None,
        std::iter::empty(),
        IndexMap::new(),
        COST_PER_EVENT_LISTENER,
        InvokeContract::Entry(1),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("register listener contract without enough gas");
    assert!(!execution.is_success(), "registration must pay its cost: {:?}", execution);
    assert!(chain_state.events_listeners.is_empty());

    let execution = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(source)),
        &mut chain_state,
        Cow::Owned(listener_hash.clone()),
        None,
        std::iter::empty(),
        IndexMap::new(),
        200000,
        InvokeContract::Entry(1),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("register listener contract");
    assert!(execution.is_success(), "listener registration failed {:?}", execution);
    // Paid by the transaction, not by the contract
    assert_eq!(chain_state.get_contract_balance(&listener_hash, &XELIS_ASSET), initial_balance);

    chain_state.contract_logs.clear();
    let execution = invoke_contract(
        &mut chain_state,
        &emitter_hash,
        InvokeContract::Entry(0),
        vec![],
    ).await.expect("invoke emitter contract");
    assert!(execution.is_success(), "emitter contract execution failed {:?}", execution);

    let failures = chain_state.contract_logs.values()
        .flat_map(|logs| logs.iter())
        .filter(|log| matches!(log, ContractLog::ExitCode(None)))
        .count();
    assert_eq!(failures, 0, "callback must be able to register again");

    let registration = EventCallbackRegistration::new(0, 1000, Source::ContractBalance(listener_hash.clone()));
    let stored_size = emitter_hash.size() + 42u64.size() + listener_hash.size() + registration.size();
    let registration_cost = COST_PER_EVENT_LISTENER + stored_size as u64 * FEE_PER_BYTE_STORED_CONTRACT;
    assert_eq!(
        chain_state.get_contract_balance(&listener_hash, &XELIS_ASSET),
        initial_balance - 1000 - registration_cost,
        "listener contract must pay the reserved gas and the registration"
    );

    let burned = chain_state.contract_logs.values()
        .flat_map(|logs| logs.iter())
        .any(|log| matches!(log, ContractLog::Burn { contract, .. } if *contract == listener_hash));
    assert!(burned, "part of the registration cost must be burned");
}

// get_contract_caller() must return the emitting contract's hash when called
// from inside an event callback not the TX/system hash.
#[tokio::test]
async fn get_contract_caller_returns_emitter_in_event_callback() {
    let emitter_code = r#"
        entry emit() -> u64 {
            emit_event(7, []);
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let emitter = create_contract(&mut chain_state, emitter_code, ContractVersion::V1)
        .expect("create emitter");

    // The listener asserts that get_contract_caller() returns the emitter hash.
    let listener_code = r#"
        fn on_event() -> u64 {
            let caller: optional<Hash> = get_contract_caller();
            require(caller != null, "expected emitter as caller got null");
            let expected: Hash = Hash::from_hex("EMITTER_HASH");
            require(caller.unwrap() == expected, "wrong emitter hash returned by get contract caller");
            return 0
        }

        entry register() -> u64 {
            let emitter: Hash = Hash::from_hex("EMITTER_HASH");
            let contract = Contract::new(emitter).expect("load emitter");
            contract.listen_event(7, on_event, 10000);
            return 0
        }
    "#.replace("EMITTER_HASH", &emitter.to_string());

    let listener = create_contract(&mut chain_state, &listener_code, ContractVersion::V1)
        .expect("create listener");
    let source = add_zero_xelis_account(&mut chain_state);
    let register = vm::invoke_contract(
        ContractCaller::Impersonate(Cow::Owned(source)),
        &mut chain_state,
        Cow::Owned(listener),
        None,
        std::iter::empty(),
        IndexMap::new(),
        100000,
        InvokeContract::Entry(1),
        Cow::Owned(Default::default()),
        true,
    ).await.expect("register listener");
    assert!(register.is_success(), "listener registration failed: {:?}", register);

    let result = invoke_contract(&mut chain_state, &emitter, InvokeContract::Entry(0), vec![])
        .await
        .expect("invoke emitter");
    assert!(result.is_success(), "emitter failed: {:?}", result);

    // Find the callback's ExitCode log to confirm it ran and succeeded.
    let callback_success = chain_state.contract_logs.values()
        .flat_map(|logs| logs.iter())
        .filter(|log| matches!(log, ContractLog::ExitCode(Some(0))))
        .count();

    // register() + emit() + on_event() = 3 successful exits
    assert_eq!(callback_success, 3, "event callback did not run or failed");
}

// get_contract_caller() must return the calling contract's hash when invoked
// via contract.call() (inter-contract call).
#[tokio::test]
async fn get_contract_caller_returns_caller_in_inter_contract_call() {
    let code_b = r#"
        pub fn check_caller(expected_caller: Hash) -> u64 {
            let caller: optional<Hash> = get_contract_caller();
            require(caller != null, "expected a contract caller got null");
            require(caller.unwrap() == expected_caller, "wrong contract caller hash");
            return 0
        }
    "#;

    let mut chain_state = MockChainState::new();
    let hash_b = create_contract(&mut chain_state, code_b, ContractVersion::V1)
        .expect("create contract B");

    // Contract A: entry calls B (chunk 0) passing A's own hash for B to verify.
    let code_a = r#"
        entry run() {
            let b_hash: Hash = Hash::from_hex("EMITTER_HASH");
            let b = Contract::new(b_hash).expect("load contract B");
            let a_hash: Hash = get_contract_hash();
            let deposits: map<Hash, u64> = {};
            let res: u64 = b.call(0u16, [a_hash], deposits);
            require(res == 0, "contract B call failed");

            return 0;
        }
    "#.replace("EMITTER_HASH", &hash_b.to_string());

    let hash_a = create_contract(&mut chain_state, &code_a, ContractVersion::V1)
        .expect("create contract A");

    let result = invoke_contract_with_permission(
        &mut chain_state,
        &hash_a,
        InvokeContract::Entry(0),
        vec![],
        InterContractPermission::All,
    )
        .await
        .expect("invoke contract A");

    assert!(result.is_success(), "contract A invocation failed: {:?}", result);
}