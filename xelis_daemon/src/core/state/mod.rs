mod chain_state;
mod fee;

#[cfg(test)]
mod tests;

pub use chain_state::{
    ChainState,
    ApplicableChainState,
    FinalizedChainState,
    MempoolProvider,
    TxVerificationProvider,
    ReferenceProvider,
    BalanceSelectorProvider,
};

use std::collections::HashSet;
use indexmap::IndexSet;
use log::{trace, debug};
use xelis_common::{
    account::VersionedBalance,
    block::{BlockVersion, TopoHeight},
    config::XELIS_ASSET,
    crypto::{Hash, PublicKey},
    transaction::{Reference, Transaction, TransactionType},
    utils::format_xelis
};

use super::{
    hard_fork,
    blockchain,
    error::BlockchainError,
};

pub use fee::FeeProvider;

// Verify the transaction fee and returns the leftover from fee max
pub async fn verify_fee<P: FeeProvider>(
    provider: &P,
    tx: &Transaction,
    tx_size: usize,
    topoheight: TopoHeight,
    tx_base_fee: u64,
    block_version: BlockVersion
) -> Result<(u64, u64), BlockchainError> {
    let required_fees = blockchain::estimate_required_tx_fees(provider, topoheight, tx, tx_size, tx_base_fee, block_version).await?;

    // Check if we pay enough fee in this TX
    let (fee_paid, refund) = if required_fees > tx.get_fee() {
        // We don't, but maybe our fee max allows it
        if required_fees > tx.get_fee_limit() {
            debug!("Invalid fees: {} required, {} provided", format_xelis(required_fees), format_xelis(tx.get_fee()));
            return Err(BlockchainError::InvalidTxFee(required_fees, tx.get_fee()));
        }

        // Calculate the left over from fee max against required fee
        let refund = tx.get_fee_limit() - required_fees;
        (required_fees, refund)
    } else {
        // We may pay above the required fee
        // so we simply sub it from fee max
        // It should be safe without the checked_sub
        // because `pre_verify` check fee_limit >= fee
        let refund = tx.get_fee_limit()
            .checked_sub(tx.get_fee())
            .ok_or(BlockchainError::InvalidTxFee(required_fees, tx.get_fee()))?;

        (tx.get_fee(), refund)
    };

    Ok((fee_paid, refund))
}

// Check if a miner is in the unstable height of a reference block
async fn is_miner_until_base_height<S: TxVerificationProvider>(storage: &S, miner: &PublicKey, stable_height: u64, reference: &Hash) -> Result<bool, BlockchainError> {
    let mut stack = Vec::new();
    stack.push(reference.clone());

    // Blocks of the same height share their parents: without tracking them,
    // the number of paths to walk grows exponentially with the DAG height
    let mut processed = HashSet::new();

    while let Some(current_hash) = stack.pop() {
        let block_height = storage.get_height_for_block_hash(&current_hash).await?;
        if block_height <= stable_height {
            continue;
        }

        let block = storage.get_block_header_by_hash(&current_hash).await?;

        // Check miner
        if *block.get_miner() == *miner {
            debug!("Miner {} found in unstable height at block {}", miner.as_address(storage.is_mainnet()), current_hash);
            return Ok(true);
        }

        // Add parents to stack (but check that we didn't already added it)
        for parent in block.get_tips() {
            if processed.insert(parent.clone()) {
                stack.push(parent.clone());
            }
        }
    }

    Ok(false)
}

async fn is_referencing_previous_output<S: TxVerificationProvider>(storage: &S, tx: &Transaction, reference: &Reference, topoheight: TopoHeight) -> Result<bool, BlockchainError> {
    let reference_block_topo = select_best_topoheight_for_reference(storage, reference, topoheight).await?;
    let min_topo = reference.topoheight
        .min(reference_block_topo)
        .min(topoheight);

    debug!("Checking if TX is referencing previous output between topoheights {} and {} (reference: {})", min_topo, topoheight, reference_block_topo);
    if let Some((topo, version)) = storage.get_output_balance_in_range(tx.get_source(), &XELIS_ASSET, min_topo, topoheight).await? {
        debug!("Found output balance for XELIS at topoheight {}", topo);
        let is_pointing_output = if version.contains_input() {
            reference.topoheight < topo || reference_block_topo < topo
        } else {
            reference.topoheight <= topo || reference_block_topo <= topo
        };

        if is_pointing_output {
            debug!("Transaction is referencing a previous output at topoheight {}", topo);
            return Ok(true);
        }
    }

    Ok(false)
}

// Verify the dynamic rules for the given block or mempool snapshot.
pub(super) async fn pre_verify_tx<S: TxVerificationProvider>(
    storage: &S,
    tx: &Transaction,
    base_height: u64,
    topoheight: TopoHeight,
    expected_topoheight: TopoHeight,
    block_version: BlockVersion,
    block_ancestors: Option<&IndexSet<Hash>>,
) -> Result<(), BlockchainError> {
    debug!("Pre-verify TX at topoheight {}", topoheight);
    if !hard_fork::is_tx_version_allowed_in_block_version(tx.get_version(), block_version) {
        debug!("Invalid version {} in block {}", tx.get_version(), block_version);
        return Err(BlockchainError::InvalidTxVersion);
    }

    if let TransactionType::DeployContract(payload) = tx.get_data() {
        if !hard_fork::is_contract_version_allowed_in_block_version(payload.contract.version, block_version) {
            debug!("Invalid contract version {} in block {}", payload.contract.version, block_version);
            return Err(BlockchainError::InvalidContractVersion);
        }
    }

    let reference = tx.get_reference();
    // Verify that it is not a fake topoheight
    if expected_topoheight < reference.topoheight {
        debug!("Invalid reference: topoheight {} is higher than chain {}", reference.topoheight, expected_topoheight);
        return Err(BlockchainError::InvalidReferenceTopoheight(reference.topoheight, expected_topoheight));
    }

    if block_version >= BlockVersion::V4 {
        // A node can store unrelated blocks. Only the candidate's parents and
        // their ancestors can make this reference subject to the miner rule.
        // Without a candidate (mempool), use the current ordered snapshot.
        let in_past = match block_ancestors {
            Some(ancestors) => ancestors.contains(&reference.hash),
            None => storage.is_block_topological_ordered(&reference.hash).await?
                && storage.get_topo_height_for_hash(&reference.hash).await? <= topoheight,
        };
        if in_past {
            let block_height = storage.get_height_for_block_hash(&reference.hash).await?;
            if base_height < block_height
                && !is_referencing_previous_output(storage, tx, reference, topoheight).await?
                && is_miner_until_base_height(storage, tx.get_source(), base_height, &reference.hash).await?
            {
                debug!("Invalid reference: block height {} is higher than stable height {}", block_height, base_height);
                return Err(BlockchainError::InvalidReferenceBlockHeight(block_height, base_height));
            }
        }
    }

    Ok(())
}

// Historical proofs can reference an exact ordered balance beyond the common
// prefix of the candidate's parents. The prefix still bounds the output search.
async fn select_best_topoheight_for_reference<P: ReferenceProvider>(storage: &P, reference: &Reference, current_topoheight: TopoHeight) -> Result<TopoHeight, BlockchainError> {
    let pruned_topoheight = storage.get_pruned_topoheight().await?;
    if storage.is_block_topological_ordered(&reference.hash).await? {
        let topo = storage.get_topo_height_for_hash(&reference.hash).await?;
        if topo == reference.topoheight {
            trace!("Reference {} matches the ordered block at topoheight {}", reference.hash, topo);
            return Ok(topo)
        }
    } else if pruned_topoheight.is_some_and(|pruned| reference.topoheight < pruned) {
        return Ok(reference.topoheight)
    }

    Ok(reference.topoheight.min(current_topoheight))
}

// Create a sender echange
// This is where the magic happens to fix front running problems
// Returns:
// - If we should use the output balance for verification
// - is it a new version created
// - Versioned Balance to use for verification
pub (super) async fn search_versioned_balance_for_reference<S: ReferenceProvider + BalanceSelectorProvider>(storage: &S, key: &PublicKey, asset: &Hash, current_topoheight: TopoHeight, reference: &Reference, no_new: bool) -> Result<(bool, bool, VersionedBalance), BlockchainError> {
    trace!("search versioned balance for {} at topoheight {}, reference: {}", key.as_address(storage.is_mainnet()), current_topoheight, reference.topoheight);
    // Scenario A
    // TX A has reference topo 1000
    // We are at block topo 1001
    // Because TX A is based on previous block, it is built on final balance

    // Scenario B
    // TX A has reference topo 1000
    // We are at block topo 1005
    // We got some funds in topo 1003
    // We must use the final balance of 1000

    // Scenario C
    // TX A has reference topo 1000
    // We are at block topo 1005
    // We sent another TX B at topo 1001
    // We must use the output balance if available of TX B

    // Scenario D
    // TXs have reference topo 1000
    // We are at block topo 1005
    // We sent another TX B at topo 1003
    // We sent another TX C at topo 1004
    // We must use the output balance if available

    let reference_block_topo = select_best_topoheight_for_reference(storage, reference, current_topoheight).await?;
    let min_topo = reference.topoheight
        .min(reference_block_topo)
        .min(current_topoheight);

    debug!("Search output balance in range {} to {}", min_topo, current_topoheight);
    let last_output = storage.get_output_balance_in_range(key, asset, min_topo, current_topoheight).await?;
    let mut use_output_balance = false;
    let version = if let Some((topo, v)) = last_output {
        if reference.topoheight < topo || reference_block_topo < topo {
            // A more recent spend takes precedence over the referenced balance.
            use_output_balance = true;
            Some(v)
        } else if topo < reference.topoheight || topo < reference_block_topo {
            storage.get_balance_at_maximum_topoheight(key, asset, topo.max(reference_block_topo)).await?
                .map(|(_, v)| v)
        } else {
            Some(v)
        }
    } else {
        storage.get_balance_at_maximum_topoheight(key, asset, reference_block_topo).await?
            .map(|(_, v)| v)
    };

    let (new_version, version) = if let Some(version) = version {
        trace!("Balance: {}", version);
        (false, version)
    } else {
        // Scenario A
        debug!("Scenario A");
        let (version, new) = storage.get_new_versioned_balance(key, asset, current_topoheight).await?;
        if new && no_new {
            return Err(BlockchainError::NoPreviousBalanceFound);
        }

        (true, version)
    };

    Ok((use_output_balance, new_version,  version))
}
