use anyhow::Result;
use tempfile::TempDir;
use std::sync::Arc;
use xelis_common::{
    account::VersionedNonce,
    difficulty::Difficulty,
    network::Network,
};
use super::{
    common::*,
    super::*,
};

fn new_sled_storage(network: Network, path: &str) -> Result<SledStorage> {
    let config = SledConfig::default();
    Ok(SledStorage::new(
        path.to_string(),
        if config.cache_size > 0 { Some(config.cache_size) } else { None },
        network,
        config.internal_cache_size,
        config.internal_db_mode,
        1
    )?)
}

#[tokio::test]
async fn test_sled_prune_full_versioned_keys() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let mut storage = new_sled_storage(Network::Devnet, temp_dir.path().join("db-").to_str().unwrap())?;
    let keys = [
        TestData::new()?.public_key_pair.get_public_key().compress(),
        TestData::new()?.public_key_pair.get_public_key().compress(),
    ];
    for key in &keys {
        for topo in 1..=3 {
            storage.set_last_nonce_to(key, topo, &VersionedNonce::new(topo, None)).await?;
        }
    }

    storage.delete_versioned_nonces_below_topoheight(2, false).await?;
    for key in &keys {
        assert!(!storage.has_nonce_at_exact_topoheight(key, 1).await?);
        assert!(storage.has_nonce_at_exact_topoheight(key, 2).await?);
    }

    storage.start_snapshot().await?;
    storage.set_last_nonce_to(&keys[0], 1, &VersionedNonce::new(1, None)).await?;
    storage.set_last_nonce_to(&keys[0], 3, &VersionedNonce::new(3, None)).await?;
    storage.delete_versioned_nonces_below_topoheight(3, false).await?;
    storage.end_snapshot(true).await?;
    for key in &keys {
        assert!(!storage.has_nonce_at_exact_topoheight(key, 1).await?);
        assert!(!storage.has_nonce_at_exact_topoheight(key, 2).await?);
        assert!(storage.has_nonce_at_exact_topoheight(key, 3).await?);
    }
    Ok(())
}

#[tokio::test]
async fn test_sled_delete_block_metadata() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let mut storage = new_sled_storage(data.network, temp_dir.path().join("db-").to_str().unwrap())?;
    let hash = data.block_hash;
    storage.save_block(
        Arc::new(data.block_header), &[], MergeSet::default(), Difficulty::zero(),
        0u64.into(), 0u32.into(), 42, Immutable::Owned(hash.clone())
    ).await?;
    assert_eq!(storage.get_block_size_ema(&hash).await?, 42);
    storage.get_mergeset(&hash).await?;

    storage.start_snapshot().await?;
    storage.delete_block_by_hash(&hash).await?;
    assert!(!storage.contains_data(&storage.block_size_ema, hash.as_bytes())?);
    assert!(!storage.contains_data(&storage.mergeset, hash.as_bytes())?);
    storage.end_snapshot(false).await?;
    assert_eq!(storage.get_block_size_ema(&hash).await?, 42);
    storage.get_mergeset(&hash).await?;

    storage.delete_block_by_hash(&hash).await?;
    assert!(!storage.block_size_ema.contains_key(hash.as_bytes())?);
    assert!(!storage.mergeset.contains_key(hash.as_bytes())?);
    Ok(())
}

#[tokio::test]
async fn test_sled_transactions() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_transaction_operations(storage, &data).await
}

#[tokio::test]
async fn test_sled_nonces() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_nonce_operations(storage, &data).await
}

#[tokio::test]
async fn test_sled_blocks() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_block_operations(storage, &data).await
}

#[tokio::test]
async fn test_sled_multiple_hashes() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_multiple_hashes(storage, &data).await
}

#[tokio::test]
async fn test_sled_nonce_increment() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_nonce_increment(storage, &data).await
}

#[tokio::test]
async fn test_sled_overwrite_nonce() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_overwrite_nonce(storage, &data).await
}

#[tokio::test]
async fn test_sled_multiple_blocks() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_multiple_blocks(storage, &data).await
}

// Event callback tests
#[tokio::test]
async fn test_sled_contract_event_callback_storage() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_event_callback_storage(storage).await
}

#[tokio::test]
async fn test_sled_contract_event_callback_retrieval() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_event_callback_retrieval(storage).await
}

#[tokio::test]
async fn test_sled_event_callbacks_for_unknown_contract() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_event_callbacks_for_unknown_contract(storage).await
}

#[tokio::test]
async fn test_sled_contract_event_callback_versioning() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_event_callback_versioning(storage).await
}

#[tokio::test]
async fn test_sled_event_callback_unregister() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_event_callback_unregister(storage).await
}

// Scheduled execution tests
#[tokio::test]
async fn test_sled_contract_scheduled_execution_storage() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_scheduled_execution_storage(storage).await
}

#[tokio::test]
async fn test_sled_contract_scheduled_execution_retrieval() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_contract_scheduled_execution_retrieval(storage, &data).await
}

#[tokio::test]
async fn test_sled_contract_scheduled_execution_at_topoheight_range() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_scheduled_execution_at_topoheight_range(storage).await
}

// Cleanup tests
#[tokio::test]
async fn test_sled_cleanup_above_topoheight_with_mixed_data() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_cleanup_above_topoheight_with_mixed_data(storage, &data).await
}

#[tokio::test]
async fn test_sled_cleanup_below_topoheight_with_mixed_data() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_cleanup_below_topoheight_with_mixed_data(storage, &data).await
}

#[tokio::test]
async fn test_sled_cleanup_all_data_types_at_topoheight() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_cleanup_all_data_types_at_topoheight(storage, &data).await
}

#[tokio::test]
async fn test_sled_contract_logs_cleanup() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_logs_cleanup(storage).await
}

#[tokio::test]
async fn test_sled_event_callback_cleanup() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_event_callback_cleanup(storage).await
}

// Versioned data tests
#[tokio::test]
async fn test_sled_versioned_nonce_at_max_topoheight() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_versioned_nonce_at_max_topoheight(storage, &data).await
}

#[tokio::test]
async fn test_sled_versioned_contract_event_callback_stream() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_versioned_contract_event_callback_stream(storage).await
}

#[tokio::test]
async fn test_sled_event_callbacks_available_at_maximum_topoheight() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_event_callbacks_available_at_maximum_topoheight(storage).await
}

#[tokio::test]
async fn test_sled_event_callbacks_available_after_rewind() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_event_callbacks_available_after_rewind(storage).await
}

#[tokio::test]
async fn test_sled_listeners_for_contract_events() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_listeners_for_contract_events(storage).await
}

#[tokio::test]
async fn test_sled_versioned_scheduled_execution_in_range() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_versioned_scheduled_execution_in_range(storage).await
}

#[tokio::test]
async fn test_sled_versioned_data_max_topoheight_boundary() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_versioned_data_max_topoheight_boundary(storage, &data).await
}

#[tokio::test]
async fn test_sled_asset_data_at_maximum_topoheight_walks_previous_versions() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_asset_data_at_maximum_topoheight(storage).await
}

#[tokio::test]
async fn test_sled_asset_supply_at_maximum_topoheight_walks_previous_versions() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_asset_supply_at_maximum_topoheight(storage).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_at_topoheight_nonces() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_at_topoheight_nonces(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_below_topoheight_nonces() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_below_topoheight_nonces(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_above_topoheight_nonces() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_above_topoheight_nonces(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_at_topoheight_contracts() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_at_topoheight_contracts(storage).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_below_topoheight_contracts() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_below_topoheight_contracts(storage).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_above_topoheight_contracts() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_above_topoheight_contracts(storage).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_at_topoheight_mixed() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_at_topoheight_mixed(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_below_topoheight_mixed() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_below_topoheight_mixed(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_data_above_topoheight_mixed() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_data_above_topoheight_mixed(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_balances_above_topoheight() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_balances_above_topoheight(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_balances_below_topoheight_keeps_latest_output() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_balances_below_topoheight_keeps_latest_output(storage, &data).await
}

#[tokio::test]
async fn test_sled_delete_versioned_balances_above_topoheight_multi_account() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_balances_above_topoheight_multi_account(storage).await
}

#[tokio::test]
async fn test_sled_delete_versioned_balances_pop_blocks_scenario() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_delete_versioned_balances_pop_blocks_scenario(storage, &data).await
}

#[tokio::test]
async fn test_sled_event_callback_consumed_versioning() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_event_callback_consumed_versioning(storage).await
}

#[tokio::test]
async fn test_sled_contract_data_lifecycle() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_data_lifecycle(storage).await
}

#[tokio::test]
async fn test_sled_contract_data_rewind() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_data_rewind(storage).await
}

#[tokio::test]
async fn test_sled_contract_module_lifecycle() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_module_lifecycle(storage).await
}

#[tokio::test]
async fn test_sled_contract_module_rewind() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_contract_module_rewind(storage).await
}

#[tokio::test]
async fn test_sled_scheduled_execution_lifecycle() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_scheduled_execution_lifecycle(storage).await
}

#[tokio::test]
async fn test_sled_scheduled_execution_prune_keeps_future_execution() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_scheduled_execution_prune_keeps_future_execution(storage).await
}

#[tokio::test]
async fn test_sled_scheduled_execution_range_query() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_scheduled_execution_range_query(storage).await
}

#[tokio::test]
async fn test_sled_account_registration_topoheight() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_account_registration_topoheight(storage).await
}

#[tokio::test]
async fn test_sled_multisig_operations() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_multisig_operations(storage, &data).await
}

#[tokio::test]
async fn test_sled_multisig_delete_versioned_at_topoheight() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_multisig_delete_versioned_at_topoheight(storage).await
}

#[tokio::test]
async fn test_sled_multisig_delete_versioned_above_topoheight() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_multisig_delete_versioned_above_topoheight(storage).await
}

#[tokio::test]
async fn test_sled_multisig_delete_versioned_below_topoheight() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_multisig_delete_versioned_below_topoheight(storage).await
}

#[tokio::test]
async fn test_sled_snapshot_wrapper() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_snapshot_wrapper(storage, &data).await
}

#[tokio::test]
async fn test_sled_nested_snapshot_wrapper() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_nested_snapshot_wrapper(storage, &data).await
}

#[tokio::test]
async fn test_sled_snapshot_replaced_blocks() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_snapshot_replaced_blocks(storage, &data).await
}

#[tokio::test]
async fn test_sled_rw_snapshot_wrapper() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_rw_snapshot_wrapper(storage, &data).await
}

#[tokio::test]
async fn test_sled_snapshot_event_listeners() -> Result<()> {
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(Network::Devnet, temp_dir.path().to_str().unwrap())?;
    test_snapshot_event_listeners(storage).await
}

#[tokio::test]
async fn test_sled_snapshot_reloaded_caches() -> Result<()> {
    let data = TestData::new()?;
    let temp_dir = TempDir::with_prefix("storage_test")?;
    let storage = new_sled_storage(data.network, temp_dir.path().to_str().unwrap())?;
    test_snapshot_reloaded_caches(storage, &data).await
}
