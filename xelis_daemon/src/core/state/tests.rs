use std::{iter, sync::Arc};
use indexmap::IndexSet;
use log::Level;
use xelis_common::{
    account::{BalanceType, VersionedBalance, VersionedNonce},
    block::{Block, BlockHeader, BlockVersion, EXTRA_NONCE_SIZE},
    config::{COIN_VALUE, FEE_PER_KB, XELIS_ASSET},
    crypto::{Hash, Hashable, PublicKey},
    difficulty::Difficulty,
    immutable::Immutable,
    network::Network,
    transaction::{
        builder::{FeeBuilder, TransactionBuilder, TransactionTypeBuilder, TransferBuilder},
        mock::{create_multisig_transfer_tx, create_transfer_tx_for_account, TrackedAccount, TrackedAccountState},
        verify::{BlockchainContractState, BlockchainVerificationState, NoZKPCache, VerificationError, VerificationStateError},
        MultiSigPayload, Reference, Transaction, TxVersion,
    },
    varuint::VarUint,
};
use crate::core::{
    blockchain::ContractEnvironments,
    blockdag::{find_verification_order, VerificationOrder},
    error::BlockchainError,
    storage::{BalanceProvider, BlockProvider, DagOrderProvider, MemoryStorage, NonceProvider},
};
use super::{ApplicableChainState, ChainState, MempoolProvider, search_versioned_balance_for_reference};

async fn add_header(storage: &mut MemoryStorage, hash: &Hash, height: u64, tips: &[Hash], miner: &PublicKey) {
    let header = BlockHeader::new(
        BlockVersion::V7, height, height, tips.iter().cloned().collect::<IndexSet<_>>(),
        [0; EXTRA_NONCE_SIZE], miner.clone(), IndexSet::new(),
    );
    storage.save_block(
        Arc::new(header), &[], Default::default(), Difficulty::from_u64(1),
        (height + 1).into(), VarUint::from(0u64), 0, Immutable::Owned(hash.clone()),
    ).await.unwrap();
}

#[tokio::test]
async fn block_verification_ignores_unrelated_references_even_if_locally_ordered() {
    let environments = ContractEnvironments::new();
    let mut sender = TrackedAccount::new();
    sender.set_balance(XELIS_ASSET, 100 * COIN_VALUE);
    let key = sender.get_public_key();
    let balance = VersionedBalance::new(sender.balances[&XELIS_ASSET].ciphertext.clone(), None);
    let other = TrackedAccount::new();
    let base = Hash::zero();
    let tip = Hash::new([1; 32]);
    let unrelated = Hash::new([2; 32]);
    let reference = Reference { hash: unrelated.clone(), topoheight: 1 };
    let tx = Arc::new(create_transfer_tx_for_account(
        &mut sender, other.address(), COIN_VALUE, None, TxVersion::V3, reference,
    ).unwrap());
    let tx_hash = tx.hash();

    // Keep the sender's balance identical while varying side-block storage and order.
    for (stored, ordered) in [(false, false), (true, false), (true, true)] {
        let mut storage = MemoryStorage::new(Network::Devnet, 1);
        add_header(&mut storage, &base, 0, &[], &key).await;
        add_header(&mut storage, &tip, 1, &[base.clone()], &other.get_public_key()).await;
        storage.set_topo_height_for_block(&base, 0).await.unwrap();
        storage.set_last_nonce_to(&key, 0, &VersionedNonce::new(0, None)).await.unwrap();
        storage.set_last_balance_to(&key, &XELIS_ASSET, 0, &balance).await.unwrap();
        if stored {
            add_header(&mut storage, &unrelated, 1, &[base.clone()], &key).await;
        }
        if ordered {
            storage.set_topo_height_for_block(&unrelated, 1).await.unwrap();
        } else {
            storage.set_topo_height_for_block(&tip, 1).await.unwrap();
        }

        let order = find_verification_order(&storage, iter::once(tip.clone()), &base, 0).await.unwrap();
        assert_eq!(order.expected_topoheight, 2);
        assert!(!order.ancestors.contains(&unrelated));
        let mut state = ChainState::new_for_block(&storage, &environments, 0, &order, BlockVersion::V7, FEE_PER_KB, 0);
        Transaction::verify_batch(iter::once((&tx, &tx_hash)), &mut state, &NoZKPCache::default()).await.unwrap();

        let provider = MempoolProvider { storage: &storage, cache: None };
        let mut mempool = ChainState::new(&provider, &environments, 0, 1, 1, BlockVersion::V7, FEE_PER_KB, 0);
        let result = mempool.pre_verify_tx(&tx).await;
        if ordered {
            assert!(matches!(result, Err(BlockchainError::InvalidReferenceBlockHeight(1, 0))));
        } else {
            result.unwrap();
        }
    }
}

#[tokio::test]
async fn partial_execution_uses_current_multisig_state() {
    let environments = ContractEnvironments::new();
    let mut storage = MemoryStorage::new(Network::Devnet, 1);
    let mut sender = TrackedAccount::new();
    let receiver = TrackedAccount::new();
    let signer = TrackedAccount::new();
    sender.set_balance(XELIS_ASSET, 100 * COIN_VALUE);
    let key = sender.get_public_key();
    let balance = VersionedBalance::new(sender.balances[&XELIS_ASSET].ciphertext.clone(), None);
    storage.set_last_balance_to(&key, &XELIS_ASSET, 0, &balance).await.unwrap();
    storage.set_last_nonce_to(&key, 0, &VersionedNonce::new(0, None)).await.unwrap();

    let reference = Reference { hash: Hash::zero(), topoheight: 0 };
    let plain = Arc::new(create_transfer_tx_for_account(
        &mut sender.clone(), receiver.address(), COIN_VALUE, None, TxVersion::V3, reference.clone(),
    ).unwrap());
    let signed = Arc::new(create_multisig_transfer_tx(
        &mut sender, receiver.address(), COIN_VALUE, &[(0, &signer)], TxVersion::V3, reference,
    ));
    let plain_hash = plain.hash();
    let signed_hash = signed.hash();
    let header = BlockHeader::new(
        BlockVersion::V7, 1, 1, IndexSet::new(), [0; EXTRA_NONCE_SIZE],
        receiver.get_public_key(), IndexSet::from([plain_hash.clone()]),
    );
    let block = Block::new(header, vec![plain.clone()]);
    let block_hash = block.hash();
    let mut state = ApplicableChainState::new(
        &storage, &environments, 0, 1, BlockVersion::V7, &block_hash, &block,
        false, FEE_PER_KB, 0, Level::Info,
    );

    // The in-progress order already changed the policy, while storage still has none.
    state.set_multisig_state(&key, &MultiSigPayload {
        participants: IndexSet::from([signer.get_public_key()]), threshold: 1,
    }).await.unwrap();
    assert!(matches!(
        plain.apply_with_partial_verify(&plain_hash, &mut state).await,
        Err(VerificationStateError::VerificationError(VerificationError::MultiSigNotFound))
    ));
    assert_eq!(state.get_total_fees(), 0);
    assert_eq!(state.get_account_nonce(&key).await.unwrap(), 0);
    signed.apply_with_partial_verify(&signed_hash, &mut state).await.unwrap();
    assert_eq!(state.get_account_nonce(&key).await.unwrap(), 1);
}

#[tokio::test]
async fn same_block_contract_credit_preserves_queued_transfer() {
    let environments = ContractEnvironments::new();
    let mut storage = MemoryStorage::new(Network::Devnet, 1);
    let mut sender = TrackedAccount::new();
    let key = sender.get_public_key();
    let receiver = TrackedAccount::new();
    let asset = Hash::new([1; 32]);

    // The first balance is newer than the reference, so the sender uses a fresh
    // version. Only XELIS receives a fee refund, leaving the token output-only.
    storage.set_last_nonce_to(&key, 1, &VersionedNonce::new(0, None)).await.unwrap();
    for id in [&XELIS_ASSET, &asset] {
        sender.set_balance(id.clone(), 100 * COIN_VALUE);
        let balance = VersionedBalance::new(sender.balances[id].ciphertext.clone(), None);
        storage.set_last_balance_to(&key, id, 1, &balance).await.unwrap();
    }

    let mut wallet = TrackedAccountState {
        balances: sender.balances,
        nonce: sender.nonce,
        reference: Reference { hash: Hash::zero(), topoheight: 0 },
    };
    let builder = TransactionBuilder::new(
        TxVersion::V3, key.clone(), None,
        TransactionTypeBuilder::Transfers(vec![TransferBuilder {
            amount: COIN_VALUE, destination: receiver.address(), asset: asset.clone(),
            extra_data: None, encrypt_extra_data: true,
        }]), FeeBuilder::default(),
    );
    let first = Arc::new(builder.clone().build(&mut wallet, &sender.keypair).unwrap());
    let output = wallet.balances[&asset].ciphertext.clone();
    let xelis_output = wallet.balances[&XELIS_ASSET].ciphertext.clone();
    let queued = Arc::new(builder.build(&mut wallet, &sender.keypair).unwrap());

    let first_hash = first.hash();
    let header = BlockHeader::new(
        BlockVersion::V7, 2, 2, IndexSet::new(), [0; EXTRA_NONCE_SIZE],
        receiver.get_public_key(), IndexSet::from([first_hash.clone()]),
    );
    let block = Block::new(header, vec![first.clone()]);
    let block_hash = block.hash();
    let mut state = ApplicableChainState::new(
        &storage, &environments, 0, 2, BlockVersion::V7, &block_hash, &block,
        false, FEE_PER_KB, 0, Level::Info,
    );
    first.verify(&first_hash, &mut state, &NoZKPCache::default()).await.unwrap();
    let contract = Hash::new([2; 32]);
    for id in [&asset, &XELIS_ASSET] {
        state.get_contract_tracker_mut().track_transfer(block_hash.clone(), &contract, &key, id, 1).unwrap();
    }
    state.finalize(0, 0).await.unwrap().apply_changes(&mut storage).await.unwrap();

    let saved = storage.get_balance_at_exact_topoheight(&key, &asset, 2).await.unwrap();
    assert_eq!(saved.get_balance_type(), BalanceType::Both);
    let mut credited = output.clone();
    *credited.computable().unwrap() += 1u64;
    assert_eq!(saved.get_balance(), &credited);
    assert_eq!(saved.take_output_balance(), Some(output));

    // The contract credit must not replace the output saved before the fee refund.
    let xelis = storage.get_balance_at_exact_topoheight(&key, &XELIS_ASSET, 2).await.unwrap();
    assert_eq!(xelis.get_balance_type(), BalanceType::Both);
    assert_eq!(xelis.take_output_balance(), Some(xelis_output));

    // Revalidate from storage after the first transaction leaves the mempool.
    let queued_hash = queued.hash();
    let provider = MempoolProvider { storage: &storage, cache: None };
    let mut mempool = ChainState::new(&provider, &environments, 0, 2, 2, BlockVersion::V7, FEE_PER_KB, 0);
    queued.verify(&queued_hash, &mut mempool, &NoZKPCache::default()).await.unwrap();

    let mut next = ChainState::new(&storage, &environments, 0, 2, 3, BlockVersion::V7, FEE_PER_KB, 0);
    queued.verify(&queued_hash, &mut next, &NoZKPCache::default()).await.unwrap();
}

#[tokio::test]
async fn historical_balance_selection_requires_an_exact_match_beyond_the_snapshot() {
    let mut storage = MemoryStorage::new(Network::Devnet, 1);
    let key = TrackedAccount::new().get_public_key();
    let ordered = Hash::new([1; 32]);
    let unordered = Hash::new([2; 32]);
    let missing = Hash::new([3; 32]);
    add_header(&mut storage, &ordered, 1, &[], &key).await;
    add_header(&mut storage, &unordered, 1, &[], &key).await;
    storage.set_topo_height_for_block(&ordered, 1).await.unwrap();

    let mut previous = VersionedBalance::zero();
    previous.add_plaintext_to_balance(30).unwrap();
    previous.set_balance_type(BalanceType::Output);
    let mut later = previous.clone();
    later.prepare_new(Some(0));
    later.add_plaintext_to_balance(20).unwrap();
    storage.set_last_balance_to(&key, &XELIS_ASSET, 0, &previous).await.unwrap();
    storage.set_last_balance_to(&key, &XELIS_ASSET, 1, &later).await.unwrap();
    for (hash, topoheight, expected) in [
        (ordered.clone(), 1, &later),
        (ordered, 2, &previous),
        (unordered, 1, &previous),
        (missing, 1, &previous),
    ] {
        let reference = Reference { hash, topoheight };
        let (_, _, balance) = search_versioned_balance_for_reference(&storage, &key, &XELIS_ASSET, 0, &reference, true).await.unwrap();
        assert_eq!(&balance, expected);
    }

    // A reference before an outgoing transaction must still pick up the spend.
    let mut output = VersionedBalance::zero();
    output.add_plaintext_to_balance(40).unwrap();
    let mut spent = output.clone();
    spent.set_previous_topoheight(Some(1));
    spent.add_plaintext_to_balance(5).unwrap();
    spent.set_balance_type(BalanceType::Both);
    spent.set_output_balance(Some(output.take_balance()));
    storage.set_last_balance_to(&key, &XELIS_ASSET, 2, &spent).await.unwrap();
    let reference = Reference { hash: Hash::zero(), topoheight: 0 };
    let (use_output, _, balance) = search_versioned_balance_for_reference(&storage, &key, &XELIS_ASSET, 2, &reference, true).await.unwrap();
    assert!(use_output);
    assert_eq!(balance, spent);
}

#[tokio::test]
async fn miner_rule_includes_unordered_ancestors_and_preserves_output_exception() {
    let environments = ContractEnvironments::new();
    let mut storage = MemoryStorage::new(Network::Devnet, 1);
    let mut sender = TrackedAccount::new();
    sender.set_balance(XELIS_ASSET, 100 * COIN_VALUE);
    let key = sender.get_public_key();
    let other = TrackedAccount::new();
    let base = Hash::zero();
    let mined = Hash::new([1; 32]);
    let sibling = Hash::new([2; 32]);
    let merge = Hash::new([3; 32]);
    add_header(&mut storage, &base, 0, &[], &key).await;
    add_header(&mut storage, &mined, 1, &[base.clone()], &key).await;
    add_header(&mut storage, &sibling, 1, &[base.clone()], &other.get_public_key()).await;
    add_header(&mut storage, &merge, 2, &[sibling.clone(), mined.clone()], &other.get_public_key()).await;
    storage.set_topo_height_for_block(&base, 0).await.unwrap();
    storage.set_topo_height_for_block(&sibling, 1).await.unwrap();
    let order = find_verification_order(&storage, iter::once(merge.clone()), &base, 0).await.unwrap();
    assert_eq!(order.nearest_base_topoheight, 1);
    assert_eq!(order.expected_topoheight, 4);

    for (hash, expected_error_height) in [(mined.clone(), Some(1)), (merge, Some(2)), (base, None), (sibling, None)] {
        let reference = Reference { hash, topoheight: 1 };
        let tx = create_transfer_tx_for_account(
            &mut sender, other.address(), COIN_VALUE, None, TxVersion::V3, reference,
        ).unwrap();
        let state = ChainState::new_for_block(&storage, &environments, 0, &order, BlockVersion::V7, FEE_PER_KB, 0);
        let result = state.clone().pre_verify_tx(&tx).await;
        if let Some(height) = expected_error_height {
            assert!(matches!(result, Err(BlockchainError::InvalidReferenceBlockHeight(h, 0)) if h == height));
        } else {
            result.unwrap();
        }
    }

    let mut output = VersionedBalance::zero();
    output.set_balance_type(BalanceType::Output);
    storage.set_last_balance_to(&key, &XELIS_ASSET, 1, &output).await.unwrap();
    let mut state = ChainState::new_for_block(&storage, &environments, 0, &order, BlockVersion::V7, FEE_PER_KB, 0);
    let reference = Reference { hash: mined, topoheight: 1 };
    let tx = create_transfer_tx_for_account(&mut sender, other.address(), COIN_VALUE, None, TxVersion::V3, reference).unwrap();
    state.pre_verify_tx(&tx).await.unwrap();
}

#[tokio::test]
async fn snapshot_reference_checks_preserve_version_and_topoheight_limits() {
    let environments = ContractEnvironments::new();
    let mut storage = MemoryStorage::new(Network::Devnet, 1);
    let mut sender = TrackedAccount::new();
    sender.set_balance(XELIS_ASSET, 100 * COIN_VALUE);
    let key = sender.get_public_key();
    let other = TrackedAccount::new();
    let base = Hash::zero();
    let mined = Hash::new([1; 32]);
    let sibling = Hash::new([2; 32]);
    add_header(&mut storage, &base, 0, &[], &key).await;
    add_header(&mut storage, &mined, 1, &[base.clone()], &key).await;
    add_header(&mut storage, &sibling, 1, &[base.clone()], &other.get_public_key()).await;
    storage.set_topo_height_for_block(&base, 0).await.unwrap();
    storage.set_topo_height_for_block(&sibling, 1).await.unwrap();
    let reference = Reference { hash: mined.clone(), topoheight: 1 };
    let tx = create_transfer_tx_for_account(&mut sender, other.address(), COIN_VALUE, None, TxVersion::V2, reference).unwrap();

    for version in [BlockVersion::V3, BlockVersion::V4, BlockVersion::V5] {
        for tip in [&mined, &sibling] {
            let header = BlockHeader::new(
                version, 2, 2, IndexSet::from([tip.clone()]), [0; EXTRA_NONCE_SIZE],
                other.get_public_key(), IndexSet::from([tx.hash()]),
            );
            let order = VerificationOrder::new(&storage, &header, &base, 1, 1).await.unwrap();
            let mut state = ChainState::new_for_block(&storage, &environments, 0, &order, version, FEE_PER_KB, 0);
            let result = state.pre_verify_tx(&tx).await;
            if version >= BlockVersion::V4 && tip == &mined {
                assert!(matches!(result, Err(BlockchainError::InvalidReferenceBlockHeight(1, 0))));
            } else {
                result.unwrap();
            }
        }
    }

    let order = VerificationOrder::default();
    let mut state = ChainState::new_for_block(&storage, &environments, 0, &order, BlockVersion::V5, FEE_PER_KB, 0);
    assert!(matches!(state.pre_verify_tx(&tx).await, Err(BlockchainError::InvalidReferenceTopoheight(1, 0))));
}
