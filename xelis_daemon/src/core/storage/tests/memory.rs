use anyhow::Result;
use crate::core::storage::MemoryStorage;
use xelis_common::network::Network;
use super::common::*;

#[tokio::test]
async fn test_memory_transactions() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_transaction_operations(storage, &data).await
}

#[tokio::test]
async fn test_memory_nonces() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_nonce_operations(storage, &data).await
}

#[tokio::test]
async fn test_memory_blocks() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_block_operations(storage, &data).await
}

#[tokio::test]
async fn test_memory_multiple_hashes() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_multiple_hashes(storage, &data).await
}

#[tokio::test]
async fn test_memory_nonce_increment() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_nonce_increment(storage, &data).await
}

#[tokio::test]
async fn test_memory_overwrite_nonce() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_overwrite_nonce(storage, &data).await
}

#[tokio::test]
async fn test_memory_multiple_blocks() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_multiple_blocks(storage, &data).await
}

#[tokio::test]
async fn test_memory_contract_event_callback_storage() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_event_callback_storage(storage).await
}

#[tokio::test]
async fn test_memory_contract_event_callback_retrieval() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_event_callback_retrieval(storage).await
}

#[tokio::test]
async fn test_memory_contract_event_callback_versioning() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_event_callback_versioning(storage).await
}

#[tokio::test]
async fn test_memory_event_callback_unregister() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_event_callback_unregister(storage).await
}

#[tokio::test]
async fn test_memory_contract_scheduled_execution_storage() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_scheduled_execution_storage(storage).await
}

#[tokio::test]
async fn test_memory_contract_scheduled_execution_retrieval() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_scheduled_execution_retrieval(storage, &data).await
}

#[tokio::test]
async fn test_memory_event_callbacks_for_unknown_contract() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_event_callbacks_for_unknown_contract(storage).await
}

#[tokio::test]
async fn test_memory_contract_scheduled_execution_at_topoheight_range() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_scheduled_execution_at_topoheight_range(storage).await
}

#[tokio::test]
async fn test_memory_cleanup_above_topoheight_with_mixed_data() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_cleanup_above_topoheight_with_mixed_data(storage, &data).await
}

#[tokio::test]
async fn test_memory_cleanup_below_topoheight_with_mixed_data() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_cleanup_below_topoheight_with_mixed_data(storage, &data).await
}

#[tokio::test]
async fn test_memory_cleanup_all_data_types_at_topoheight() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_cleanup_all_data_types_at_topoheight(storage, &data).await
}

#[tokio::test]
async fn test_memory_contract_logs_cleanup() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_logs_cleanup(storage).await
}

#[tokio::test]
async fn test_memory_versioned_nonce_at_max_topoheight() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_versioned_nonce_at_max_topoheight(storage, &data).await
}

#[tokio::test]
async fn test_memory_versioned_contract_event_callback_stream() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_versioned_contract_event_callback_stream(storage).await
}

#[tokio::test]
async fn test_memory_event_callbacks_available_at_maximum_topoheight() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_event_callbacks_available_at_maximum_topoheight(storage).await
}

#[tokio::test]
async fn test_memory_event_callbacks_available_after_rewind() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_event_callbacks_available_after_rewind(storage).await
}

#[tokio::test]
async fn test_memory_event_callback_cleanup() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_event_callback_cleanup(storage).await
}

#[tokio::test]
async fn test_memory_listeners_for_contract_events() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_listeners_for_contract_events(storage).await
}

#[tokio::test]
async fn test_memory_versioned_scheduled_execution_in_range() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_versioned_scheduled_execution_in_range(storage).await
}

#[tokio::test]
async fn test_memory_versioned_data_max_topoheight_boundary() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_versioned_data_max_topoheight_boundary(storage, &data).await
}

#[tokio::test]
async fn test_memory_asset_data_at_maximum_topoheight_walks_previous_versions() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_asset_data_at_maximum_topoheight(storage).await
}

#[tokio::test]
async fn test_memory_asset_supply_at_maximum_topoheight_walks_previous_versions() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_asset_supply_at_maximum_topoheight(storage).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_at_topoheight_nonces() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_data_at_topoheight_nonces(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_below_topoheight_nonces() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_data_below_topoheight_nonces(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_above_topoheight_nonces() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_data_above_topoheight_nonces(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_at_topoheight_contracts() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_delete_versioned_data_at_topoheight_contracts(storage).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_below_topoheight_contracts() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_delete_versioned_data_below_topoheight_contracts(storage).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_above_topoheight_contracts() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_delete_versioned_data_above_topoheight_contracts(storage).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_at_topoheight_mixed() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_data_at_topoheight_mixed(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_below_topoheight_mixed() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_data_below_topoheight_mixed(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_data_above_topoheight_mixed() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_data_above_topoheight_mixed(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_balances_above_topoheight() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_balances_above_topoheight(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_balances_below_topoheight_keeps_latest_output() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_balances_below_topoheight_keeps_latest_output(storage, &data).await
}

#[tokio::test]
async fn test_memory_delete_versioned_balances_above_topoheight_multi_account() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_delete_versioned_balances_above_topoheight_multi_account(storage).await
}

#[tokio::test]
async fn test_memory_delete_versioned_balances_pop_blocks_scenario() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_delete_versioned_balances_pop_blocks_scenario(storage, &data).await
}

#[tokio::test]
async fn test_memory_event_callback_consumed_versioning() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_event_callback_consumed_versioning(storage).await
}

#[tokio::test]
async fn test_memory_contract_data_lifecycle() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_data_lifecycle(storage).await
}

#[tokio::test]
async fn test_memory_contract_data_rewind() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_data_rewind(storage).await
}

#[tokio::test]
async fn test_memory_contract_module_lifecycle() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_module_lifecycle(storage).await
}

#[tokio::test]
async fn test_memory_contract_module_rewind() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_contract_module_rewind(storage).await
}

#[tokio::test]
async fn test_memory_scheduled_execution_lifecycle() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_scheduled_execution_lifecycle(storage).await
}

#[tokio::test]
async fn test_memory_scheduled_execution_prune_keeps_future_execution() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_scheduled_execution_prune_keeps_future_execution(storage).await
}

#[tokio::test]
async fn test_memory_scheduled_execution_range_query() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_scheduled_execution_range_query(storage).await
}

#[tokio::test]
async fn test_memory_account_registration_topoheight() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_account_registration_topoheight(storage).await
}

#[tokio::test]
async fn test_memory_multisig_operations() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(data.network, 1);
    test_multisig_operations(storage, &data).await
}

#[tokio::test]
async fn test_memory_multisig_delete_versioned_at_topoheight() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_multisig_delete_versioned_at_topoheight(storage).await
}

#[tokio::test]
async fn test_memory_multisig_delete_versioned_above_topoheight() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_multisig_delete_versioned_above_topoheight(storage).await
}

#[tokio::test]
async fn test_memory_multisig_delete_versioned_below_topoheight() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_multisig_delete_versioned_below_topoheight(storage).await
}

#[tokio::test]
async fn test_memory_snapshot_wrapper() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_snapshot_wrapper(storage, &data).await
}

#[tokio::test]
async fn test_memory_nested_snapshot_wrapper() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_nested_snapshot_wrapper(storage, &data).await
}

#[tokio::test]
async fn test_memory_rw_snapshot_wrapper() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_rw_snapshot_wrapper(storage, &data).await
}

#[tokio::test]
async fn test_memory_snapshot_event_listeners() -> Result<()> {
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_snapshot_event_listeners(storage).await
}

#[tokio::test]
async fn test_memory_snapshot_reloaded_caches() -> Result<()> {
    let data = TestData::new()?;
    let storage = MemoryStorage::new(Network::Devnet, 1);
    test_snapshot_reloaded_caches(storage, &data).await
}
