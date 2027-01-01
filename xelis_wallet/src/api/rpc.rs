use std::{sync::Arc, borrow::Cow};
use anyhow::Context as AnyContext;
use cfg_if::cfg_if;
use itertools::Itertools;
use xelis_common::{
    api::{
        DataElement,
        DataValue,
        SplitAddressParams,
        SplitAddressResult,
        query::QueryResult,
        RPCTransaction,
        wallet::*
    },
    asset::AssetData,
    async_handler,
    block::TopoHeight,
    config::{VERSION, XELIS_ASSET},
    crypto::{
        Address,
        Hash,
        Hashable,
        HumanReadableProof,
        KeyPair,
        Signature,
        proofs::{BalanceProof, OwnershipProof}
    },
    network::Network,
    rpc::{
        ShareableTid,
        Context,
        InternalRpcError,
        RPCHandler,
        RpcMethod,
        tid,
    },
    serializer::Serializer,
    transaction::{
        MultiSigPayload,
        builder::{TransactionBuilder, UnsignedTransaction},
        extra_data::{ExtraData, PlaintextExtraData},
        multisig::{MultiSig, SignatureId}
    }
};
use crate::{
    api::AppStateShared,
    config::SIGNATURE_DOMAIN,
    error::WalletError,
    storage::{Balance, TransactionFilterOptions},
    transaction_builder::TransactionBuilderState,
    wallet::Wallet
};

use log::{debug, info, warn};

tid!(Wallet);

// Register all RPC methods
pub fn register_methods<T: ShareableTid<'static>>(handler: &mut RPCHandler<T>) {
    info!("Registering RPC methods...");
    handler.register_method_no_params(("get_version", "Retrieve current daemon version"), async_handler!(get_version, single));
    handler.register_method_no_params(("get_network", "Retrieve network used by the wallet"), async_handler!(get_network, single));
    handler.register_method_no_params(("get_nonce", "Retrieve account nonce saved in wallet"), async_handler!(get_nonce, single));
    handler.register_method_no_params(("get_topoheight", "Retrieve daemon topoheight until which the wallet scanned transactions/balances."), async_handler!(get_topoheight, single));
    handler.register_method_with_params(RpcMethod::with_descriptions_and_notes("get_address", ["Retrieve wallet address with or without integrated data in it. Without parameters set, it returns the normal wallet address.", "It is not mandatory and support any data formatted in JSON up to 1 KB in serialized format."], ["Integrated data can be useful for services like Exchanges to identify a user transaction by integrating an ID (or anything else) in the address (like PaymentID for Monero)."]), async_handler!(get_address));
    handler.register_method_with_params(("split_address", "Split address and integrated data in two differents fields."), async_handler!(split_address));
    handler.register_method_with_params(("rescan", "Request the wallet to rescan balances and transactions history until the specified topoheight. When no topoheight is set, it rescan until topoheight 0.", ["All balances and transactions will be deleted from wallet storage to be up-to-date with the chain of the node connected to."]), async_handler!(rescan));
    handler.register_method_with_params(RpcMethod::with_descriptions_and_notes("get_balance", ["Get asset balance from wallet. When no parameter is set, default asset is XELIS.", "Balance is returned in atomic units."], ["By default, if no balance for the requested asset is found, it will returns 0. Use `has_balance` to determine if the wallet as an asset balance or not."]), async_handler!(get_balance));
    handler.register_method_with_params(("has_balance", "Verify if wallet has the requested asset balance. When no parameter is set, default asset is XELIS."), async_handler!(has_balance));
    handler.register_method_with_params(("get_tracked_assets", "Retrieve all assets that are tracked by the wallet."), async_handler!(get_tracked_assets));
    handler.register_method_with_params(("is_asset_tracked", "Verify if the requested asset is tracked by the wallet."), async_handler!(is_asset_tracked));
    handler.register_method_with_params(("track_asset", "Track a new asset on the wallet. If the wallet is in online mode it will fetch the balance for this asset from the daemon."), async_handler!(track_asset));
    handler.register_method_with_params(("untrack_asset", "Untrack an asset from the wallet."), async_handler!(untrack_asset));
    handler.register_method_with_params(RpcMethod::with_descriptions("get_asset_precision", ["Retrieve the decimals precision for the selected asset.", "This is useful to format correctly the atomic units coins to human readable."]), async_handler!(get_asset_precision));
    handler.register_method_with_params(("get_assets", "Retrieve all assets with their data that the wallet is aware of."), async_handler!(get_assets));
    handler.register_method_with_params(("get_asset", "Retrieve an asset data from the wallet storage using its hash."), async_handler!(get_asset));
    handler.register_method_with_params(("get_transaction", "Get transaction by hash from wallet."), async_handler!(get_transaction));
    handler.register_method_with_params(("search_transaction", "Perform a debug search across all entries for a transaction from the wallet storage using its hash. This is useful when a transaction may not be directly found but exists in the raw storage."), async_handler!(search_transaction));
    handler.register_method_with_params(("dump_transaction", "Dump a transaction in hex format from the wallet storage using its hash."), async_handler!(dump_transaction));
    handler.register_method_with_params(("build_transaction", "Build a transaction to be send by the wallet. It can be broadcasted or not to the network.", ["Amount set are in atomic units, for XELIS it would be `100000000` to represents 1 XELIS because of 8 decimals precision."]), async_handler!(build_transaction));
    handler.register_method_with_params(("build_transaction_offline", "Build a transaction offline in the wallet by providing directly exact balances and reference. It cannot be broadcasted by the wallet directly.", ["Amount set are in atomic units, for XELIS it would be `100000000` to represents 1 XELIS because of 8 decimals precision."]), async_handler!(build_transaction_offline));
    handler.register_method_with_params(("build_unsigned_transaction", "Build a transaction without signing it. This is useful in case of a MultiSig setup where you need to sign the transaction with other signers."), async_handler!(build_unsigned_transaction));
    handler.register_method_with_params(("finalize_unsigned_transaction", "Finalize an unsigned transaction by signing it with the wallet key pair. Once signed, the transaction can be broadcasted to the network."), async_handler!(finalize_unsigned_transaction));
    handler.register_method_with_params(("sign_unsigned_transaction", "Sign an unsigned transaction hash with the wallet key pair. This is useful in case you are a part of the multisig of another wallet and you need to sign a transaction."), async_handler!(sign_unsigned_transaction));
    handler.register_method_no_params(("get_pending_transactions", "Retrieve locally-created transactions that are not confirmed yet."), async_handler!(get_pending_transactions, single));

    handler.register_method_no_params(("clear_tx_cache", "In case of a failure while broadcasting a TX from this wallet by yourself, you can erase the TX cache stored in the wallet."), async_handler!(clear_tx_cache, single));
    handler.register_method_with_params(RpcMethod::with_descriptions("list_transactions", ["Search transactions based on various parameters. By default it accepts every TXs.", "For `address` param, it is compared to the sender if it's an incoming TX, and to destination address for outgoing TX.", "Topoheight range if specified is inclusive. Meaning if you set max_topoheight at 10 and you have a TX at 10 its returned."]), async_handler!(list_transactions));
    handler.register_method_no_params(("is_online", "Determine if the wallet is connected to a node or not (offline / online mode)."), async_handler!(is_online, single));
    handler.register_method_with_params(("set_online_mode", "Connect the wallet to a daemon node. The wallet must not already be connected."), async_handler!(set_online_mode));
    handler.register_method_no_params(("set_offline_mode", "Disconnect the wallet from the daemon and switch to offline mode. The wallet must be in online mode."), async_handler!(set_offline_mode, single));
    handler.register_method_with_params(("sign_data", "Generate a signature for the input data using your wallet key pair."), async_handler!(sign_data));
    handler.register_method_with_params(("verify_signed_data", "Verify a signature against a public key and the provided data."), async_handler!(verify_signed_data));
    handler.register_method_with_params(("estimate_fees", "Estimate the minimum required fees for a future transaction. Returned fees are in atomic units."), async_handler!(estimate_fees));
    handler.register_method_with_params(("estimate_extra_data_size", "Estimate the extra data size for a list of destinations using their integrated data."), async_handler!(estimate_extra_data_size));
    handler.register_method_no_params(("network_info", "Fetch all information about the current node to which the wallet is connected to."), async_handler!(network_info, single));
    handler.register_method_with_params(("decrypt_extra_data", "Decrypt the extra data from a transaction. This function is useful in case your wallet is offline and you want it to decrypt a extra data without having it in online mode."), async_handler!(decrypt_extra_data));
    handler.register_method_with_params(RpcMethod::with_descriptions("decrypt_ciphertext", ["Decrypt a ciphertext from its compressed format.", "If you want to decrypt the ciphertext of a Transaction, you need to take the Transfer `commitment` field. For the `handle` field, you need to select either `receiver_handle` or `sender_handle` based on the flow of the transaction.", "Please note that the value returned is in atomic units."]), async_handler!(decrypt_ciphertext));

    handler.register_method_with_params(RpcMethod::with_descriptions("create_ownership_proof", ["Create a cryptographic proof that you own at least a certain amount of an asset. The proof is returned as a bech32-encoded string that can be shared with other parties for verification.", "If `topoheight` is not provided, the current wallet balance topoheight is used. If `topoheight` is provided, the balance at the requested topoheight will be fetched from the daemon and used for proof creation."]), async_handler!(create_ownership_proof));
    handler.register_method_with_params(RpcMethod::with_descriptions("create_balance_proof", ["Create a cryptographic proof of your balance for a specific asset. The proof is returned as a bech32-encoded string that can be shared with other parties for verification.", "If `topoheight` is not provided, the current wallet balance topoheight is used. If `topoheight` is provided, the balance at the requested topoheight will be fetched from the daemon and used for proof creation."]), async_handler!(create_balance_proof));
    handler.register_method_with_params(RpcMethod::with_descriptions("verify_human_readable_proof", ["Verify a cryptographic proof (ownership or balance) against an address. The wallet must be in online mode to fetch the on-chain balance at the proof's topoheight.", "Returns `true` if the proof is valid."]), async_handler!(verify_human_readable_proof));

    // These functions allow to have an encrypted DB directly in the wallet storage
    // You can retrieve keys, values, have differents trees, and store values
    // It is restricted in XSWD context (each app access to their own trees), and open to everything in RPC
    // Keys and values can be anything
    handler.register_method_with_params(("get_matching_keys", "Retrieve all keys available in the selected tree, with optional query filter."), async_handler!(get_matching_keys));
    handler.register_method_with_params(("count_matching_entries", "Count all entries available in the selected tree, with optional query filters on key and value."), async_handler!(count_matching_entries));
    handler.register_method_with_params(("get_value_from_key", "Get a value using its key in the requested Tree."), async_handler!(get_value_from_key));
    handler.register_method_with_params(("store", "Store a new key / value entry in the requested Tree."), async_handler!(store));
    handler.register_method_with_params(("delete", "Delete a key / value entry in the requested Tree."), async_handler!(delete));
    handler.register_method_with_params(("delete_tree_entries", "Delete all entries in the requested tree."), async_handler!(delete_tree_entries));
    handler.register_method_with_params(("has_key", "Verify if the key is present in the requested Tree."), async_handler!(has_key));
    handler.register_method_with_params(("query_db", "Query the DB in the requested Tree with filters."), async_handler!(query_db));
}

// Helper to retrieve the wallet from the context
#[inline]
fn wallet_from_context<'a, 'ty, 'r>(context: &'a Context<'ty, 'r>) -> Result<&'a Arc<Wallet>, InternalRpcError> {
    context.get::<RPCHandler<Arc<Wallet>>>()
        .context("Couldn't retrieve wallet from context")
        .map(|handler| handler.get_data())
        .map_err(InternalRpcError::from)
}

// Retrieve the version of the wallet
async fn get_version(_: &Context<'_, '_>) -> Result<&'static str, InternalRpcError> {
    Ok(VERSION)
}

// Retrieve the network of the wallet
async fn get_network(context: &Context<'_, '_>) -> Result<Network, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let network = wallet.get_network();
    Ok(*network)
}

// Retrieve the current nonce of the wallet
async fn get_nonce(context: &Context<'_, '_>) -> Result<u64, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;
    let nonce = storage.get_nonce()?;
    Ok(nonce)
}

// Retrieve the current topoheight until which the wallet is synced
async fn get_topoheight(context: &Context<'_, '_>) -> Result<TopoHeight, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;
    let topoheight = storage.get_synced_topoheight()?;
    Ok(topoheight)
}

// Retrieve the wallet address
async fn get_address(context: &Context<'_, '_>, params: GetAddressParams) -> Result<Address, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let address = if let Some(data) = params.integrated_data {
        wallet.get_address_with(data)
    } else {
        wallet.get_address()
    };

    Ok(address)
}

// Split an integrated address into its address and data
async fn split_address(_: &Context<'_, '_>, params: SplitAddressParams) -> Result<SplitAddressResult, InternalRpcError> {
    let address = params.address;

    let (data, address) = address.extract_data();
    let integrated_data = data.ok_or(InternalRpcError::InvalidParams("Address is not an integrated address".into()))?;
    let size = integrated_data.size();

    Ok(SplitAddressResult {
        address,
        integrated_data,
        size
    })
}

// Estimate the extra data size for a list of destinations
async fn estimate_extra_data_size(_: &Context<'_, '_>, params: EstimateExtraDataSizeParams) -> Result<EstimateExtraDataSizeResult, InternalRpcError> {
    let mut size = 0;
    for data in &params.destinations {
        if let Some(extra_data) = data.get_extra_data() {
            size += ExtraData::estimate_size(extra_data)
        }
    }

    Ok(EstimateExtraDataSizeResult {
        size
    })
}

// Retrieve the network info
async fn network_info(context: &Context<'_, '_>) -> Result<NetworkInfoResult, InternalRpcError> {
    let wallet = wallet_from_context(context)?;

    cfg_if! {
        if #[cfg(feature = "network_handler")] {
            let network_handler = wallet.get_network_handler().lock().await;
            if let Some(handler) = network_handler.as_ref() {
                let api = handler.get_api();
                let inner = api.get_info().await?;
                Ok(NetworkInfoResult {
                    inner,
                    connected_to: api.client().get_target().to_owned(),
                })
            } else {
                Err(WalletError::NotOnlineMode.into())
            }
        } else {
            Err(WalletError::Unsupported.into())
        }
    }
}

// Decrypt extra data using the wallet private key
async fn decrypt_extra_data(context: &Context<'_, '_>, params: DecryptExtraDataParams<'_>) -> Result<PlaintextExtraData, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let version = {
        let storage = wallet.get_storage().read().await;
        storage.get_tx_version().await?
    };

    let data = wallet.decrypt_extra_data(params.extra_data.into_owned(), None, params.role, version)
        .context("Error while decrypting extra data")?;

    Ok(data)
}

async fn decrypt_ciphertext(context: &Context<'_, '_>, params: DecryptCiphertextParams<'_>) -> Result<Option<u64>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let decompressed = params.ciphertext.decompress().context("Error while decompressing ciphertext")?;
    let amount = wallet.decrypt_ciphertext_with(decompressed, params.max_supply).await
        .context("Error while decrypting ciphertext")?;

    Ok(amount)
}

// Rescan the wallet from the provided topoheight (or from the beginning if not provided)
async fn rescan(context: &Context<'_, '_>, params: RescanParams) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;

    cfg_if! {
        if #[cfg(feature = "network_handler")] {
            wallet.rescan(params.until_topoheight.unwrap_or(0), params.auto_reconnect).await?;

            Ok(true)
        } else {
            Ok(false)
        }
    }
}

// Retrieve the balance of the wallet for a specific asset
// By default, it will returns 0 if no balance is found on disk
async fn get_balance(context: &Context<'_, '_>, params: GetBalanceParams) -> Result<u64, InternalRpcError> {
    let asset = params.asset.unwrap_or(XELIS_ASSET);
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;

    // If the asset is not found, it will returns 0
    // Use has_balance below to check if the wallet has a balance for a specific asset
    let balance = storage.get_plaintext_balance_for(&asset).await.unwrap_or(0);
    Ok(balance)
}

// Check if the wallet has a balance for a specific asset
async fn has_balance(context: &Context<'_, '_>, params: GetBalanceParams) -> Result<bool, InternalRpcError> {
    let asset = params.asset.unwrap_or(XELIS_ASSET);
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;

    let exist = storage.has_balance_for(&asset).await.context("Error while checking if balance exists")?;
    Ok(exist)
}

// Retrieve all tracked assets by wallet
async fn get_tracked_assets(context: &Context<'_, '_>, params: GetAssetsParams) -> Result<Vec<Hash>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let maximum = if let Some(max) = params.maximum {
        if max > MAX_ASSETS {
            return Err(InternalRpcError::InvalidParams("Maximum is bigger than limit".into()))
        }
        max
    } else {
        MAX_ASSETS
    };

    // In case of a huge reorg, a tracked asset may be inexistant if the asset got removed temporarily
    // This must be taken in count
    let storage = wallet.get_storage().read().await;
    let tracked_assets = storage.get_tracked_assets()?
        .skip(params.skip.unwrap_or(0))
        .take(maximum)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(tracked_assets)
}

async fn is_asset_tracked(context: &Context<'_, '_>, params: IsAssetTrackedParams<'_>) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;

    // Check if the asset is tracked
    let is_tracked = storage.is_asset_tracked(&params.asset).await?;
    Ok(is_tracked)
}

// Retrieve decimals used by an asset
async fn get_asset_precision(context: &Context<'_, '_>, params: GetAssetPrecisionParams<'_>) -> Result<u8, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;
    let data = storage.get_asset(&params.asset).await?;
    Ok(data.get_decimals())
}

const MAX_ASSETS: usize = 100;

// Retrieve all the assets that the wallet is aware of
async fn get_assets(context: &Context<'_, '_>, params: GetAssetsParams) -> Result<Vec<GetAssetsEntry>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;

    let maximum = if let Some(max) = params.maximum {
        if max > MAX_ASSETS {
            return Err(InternalRpcError::InvalidParams("Maximum is bigger than limit".into()))
        }
        max
    } else {
        MAX_ASSETS
    };

    let storage = wallet.get_storage().read().await;
    let assets = storage.get_assets_with_data().await?
        .skip(params.skip.unwrap_or(0))
        .take(maximum)
        .map_ok(|(asset, data)| GetAssetsEntry {
                asset,
                data
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(assets)
}

// Retrieve an asset from the wallet storage using its hash
async fn get_asset(context: &Context<'_, '_>, params: GetAssetPrecisionParams<'_>) -> Result<AssetData, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;
    let data = storage.get_asset(&params.asset).await?;
    Ok(data)
}

// Retrieve a transaction from the wallet storage using its hash
async fn get_transaction(context: &Context<'_, '_>, params: GetTransactionParams) -> Result<TransactionEntry<'static>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;
    if !storage.has_transaction(&params.hash)? {
        return Err(InternalRpcError::InvalidParams("Transaction is not found in wallet".into()))
    }

    let transaction = storage.get_transaction(&params.hash)?;

    Ok(transaction.serializable(wallet.get_network().is_mainnet()))
}

// Debug rpc method to perform a search across all entries for a transaction from the wallet storage using its hash
async fn search_transaction(context: &Context<'_, '_>, params: SearchTransactionParams<'_>) -> Result<SearchTransactionResult<'static>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;

    let index = storage.get_transaction_id(&params.hash)?;
    if storage.has_transaction(&params.hash)? {
        let transaction = storage.get_transaction(&params.hash)?;

        return Ok(SearchTransactionResult {
            transaction: Some(transaction.serializable(wallet.get_network().is_mainnet())),
            index,
            is_raw_search: false
        });
    }

    let transaction = storage.search_transaction(&params.hash)?
        .map(|transaction| transaction.serializable(wallet.get_network().is_mainnet()));

    Ok(SearchTransactionResult {
        transaction,
        index,
        is_raw_search: true
    })
}

// Dump the TX in hex format
async fn dump_transaction(context: &Context<'_, '_>, params: GetTransactionParams) -> Result<String, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;
    let transaction = storage.get_transaction(&params.hash)?;

    Ok(transaction.to_hex()?)
}

// Build a transaction and broadcast it if requested
async fn build_transaction(context: &Context<'_, '_>, params: BuildTransactionParams) -> Result<TransactionResponse<'static>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    // request ask to broadcast the TX but wallet is not connected to any daemon
    if !wallet.is_online().await && params.broadcast {
        return Err(WalletError::NotOnlineMode)?
    }

    // create the TX
    // The lock is kept until the TX is applied to the storage
    // So even if we have few requests building a TX, they wait for the previous one to be applied
    let mut storage = wallet.get_storage().write().await;

    if params.signers.len() > u8::MAX as usize {
        return Err(InternalRpcError::InvalidParams("Too many signers".into()))
    }

    let version = if let Some(v) = params.tx_version {
        v
    } else {
        storage.get_tx_version().await?
    };

    let mut state = wallet.create_transaction_state_with_storage(&storage, &params.tx_type, params.fee, params.base_fee, params.nonce, params.fee_limit).await?;

    let tx = if params.signers.is_empty() {
        wallet.create_transaction_with(&mut state, None, version, params.tx_type, params.fee)?
    } else {
        let builder = TransactionBuilder::new(version, wallet.get_public_key().clone(), Some(params.signers.len() as u8), params.tx_type, params.fee);
        let mut unsigned = builder.build_unsigned(&mut state, wallet.get_keypair())
            .context("Error while building unsigned transaction")?;

        for signer in params.signers {
            let keypair = KeyPair::from_private_key(signer.private_key);
            unsigned.sign_multisig(&keypair, signer.id)?;
        }

        unsigned.finalize(wallet.get_keypair())?
    };

    // if requested, broadcast the TX ourself
    if params.broadcast {
        if let Err(e) = wallet.submit_transaction(&tx).await {
            warn!("Clearing Tx cache & unconfirmed balances because of broadcasting error: {}", e);
            debug!("TX HEX: {}", tx.to_hex()?);
            storage.clear_tx_cache().await;
            storage.delete_unconfirmed_balances().await;
            return Err(e.into());
        }
    }

    state.apply_changes(&mut storage, wallet, &tx).await
        .context("Error while applying state changes")?;

    let tx_hash = tx.hash();
    let size = tx.size();
    // returns the created TX and its hash
    Ok(TransactionResponse {
        tx_as_hex: if params.tx_as_hex {
            Some(hex::encode(tx.to_bytes()?))
        } else {
            None
        },
        inner: RPCTransaction::from_tx_owned(tx, tx_hash, size, None, wallet.get_network().is_mainnet())
    })
}

// Build a transaction by giving the encrypted balances directly
async fn build_transaction_offline(context: &Context<'_, '_>, params: BuildTransactionOfflineParams) -> Result<TransactionResponse<'static>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;

    // Create the state with the provided balances
    let mut state = TransactionBuilderState::new(wallet.get_network().is_mainnet(), params.reference, params.nonce, params.fee_limit);
    state.set_base_fee(params.base_fee);

    for (hash, mut ciphertext) in params.balances {
        let compressed = ciphertext.decompressed()
            .context(format!("Error decompressing ciphertext {}", hash))?;
        let amount = wallet.decrypt_ciphertext_with(compressed.clone(), None).await?
            .context(format!("Couldn't decrypt ciphertext for asset {}", hash))?;

        state.add_balance(hash, Balance {
            amount,
            ciphertext,
            topoheight: state.get_reference().topoheight,
        });
    }

    if params.signers.len() > u8::MAX as usize {
        return Err(InternalRpcError::InvalidParams("Too many signers".into()))
    }

    let version = if let Some(v) = params.tx_version {
        v
    } else {
        let storage = wallet.get_storage().read().await;
        storage.get_tx_version().await?
    };

    let tx = if params.signers.is_empty() {
        wallet.create_transaction_with(&mut state, None, version, params.tx_type, params.fee)?
    } else {
        let builder = TransactionBuilder::new(version, wallet.get_public_key().clone(), Some(params.signers.len() as u8), params.tx_type, params.fee);
        let mut unsigned = builder.build_unsigned(&mut state, wallet.get_keypair())
            .context("Error while building unsigned transaction")?;

        for signer in params.signers {
            let keypair = KeyPair::from_private_key(signer.private_key);
            unsigned.sign_multisig(&keypair, signer.id)?;
        }

        unsigned.finalize(wallet.get_keypair())?
    };

    let tx_hash = tx.hash();
    let size = tx.size();
    Ok(TransactionResponse {
        tx_as_hex: if params.tx_as_hex {
            Some(hex::encode(tx.to_bytes()?))
        } else {
            None
        },
        inner: RPCTransaction::from_tx_owned(tx, tx_hash, size, None, wallet.get_network().is_mainnet())
    })
}

// Get pending transactions from the wallet storage
async fn get_pending_transactions(context: &Context<'_, '_>) -> Result<Vec<TransactionPending<'static>>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let mainnet = wallet.get_network().is_mainnet();
    let storage = wallet.get_storage().read().await;
    let pending_txs = storage.get_pending_txs()
        .iter()
        .cloned()
        .map(|tx| tx.serializable(mainnet))
        .collect();

    Ok(pending_txs)
}

async fn build_unsigned_transaction(context: &Context<'_, '_>, params: BuildUnsignedTransactionParams) -> Result<UnsignedTransactionResponse, InternalRpcError> {
    let wallet = wallet_from_context(context)?;

    let storage = wallet.get_storage().read().await;
    let mut state = wallet.create_transaction_state_with_storage(&storage, &params.tx_type, params.fee, params.base_fee, params.nonce, params.fee_limit).await?;

    let version = match params.tx_version {
        Some(version) => version,
        None => storage.get_tx_version().await?,
    };
    let threshold = storage.get_multisig_state().await?
        .map(|state| state.payload.threshold);
    let unsigned = wallet.create_unsigned_transaction(&mut state, threshold, params.tx_type, params.fee, version)?;
    let hash = unsigned.get_hash_for_multisig()?;
    let tx_as_hex = if params.tx_as_hex {
        Some(unsigned.to_hex()?)
    } else {
        None
    };

    Ok(UnsignedTransactionResponse { tx_as_hex, hash, inner: unsigned, threshold })
}

// The unsigned transaction may already carry some or all of its cosignatures.
fn prepare_unsigned_transaction(
    unsigned: &mut UnsignedTransaction,
    signatures: Vec<SignatureId>,
    config: Option<&MultiSigPayload>,
) -> Result<(), InternalRpcError> {
    if let Some(config) = config {
        let hash = unsigned.get_hash_for_multisig()?;
        let mut multisig = unsigned.multisig()
            .cloned()
            .unwrap_or_else(MultiSig::new);

        for signature in signatures {
            if !multisig.add_signature(signature) {
                return Err(InternalRpcError::InvalidParams("Duplicate signer".into()));
            }
        }

        if multisig.len() != config.threshold as usize {
            return Err(InternalRpcError::InvalidParams("Invalid signature count".into()));
        }

        for signature in multisig.get_signatures() {
            let key = config.participants.get_index(signature.id as usize)
                .ok_or(InternalRpcError::InvalidParams("Invalid signer ID".into()))?;

            if !signature.signature.verify(hash.as_bytes(), &key.decompress().context("Invalid signer key")?) {
                return Err(WalletError::InvalidSignature.into());
            }
        }

        unsigned.set_multisig(multisig);
    } else if unsigned.multisig().is_some() || !signatures.is_empty() {
        return Err(InternalRpcError::InvalidParams("Account has no multisig configuration".into()));
    }
    Ok(())
}

// Finalize an unsigned transaction by signing it
async fn finalize_unsigned_transaction(context: &Context<'_, '_>, params: FinalizeUnsignedTransactionParams) -> Result<TransactionResponse<'static>, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let mut unsigned = params.unsigned.0;
    if unsigned.source() != wallet.get_public_key() {
        return Err(InternalRpcError::InvalidParams("Invalid source".into()))
    }

    let mut storage = wallet.get_storage().write().await;
    let config = storage.get_multisig_state().await?.map(|state| &state.payload);
    prepare_unsigned_transaction(&mut unsigned, params.signatures, config)?;

    let tx = unsigned.finalize(wallet.get_keypair())?;
    if tx.get_nonce() < storage.get_unconfirmed_nonce()? {
        return Err(InternalRpcError::InvalidParams("Transaction nonce already used".into()));
    }

    let mut state = TransactionBuilderState::from_tx(&storage, &tx, wallet).await?;

    if params.broadcast {
        wallet.submit_transaction(&tx).await?;
    }

    state.apply_changes(&mut storage, wallet, &tx).await
        .context("Error while applying state changes")?;

    let tx_hash = tx.hash();
    let size = tx.size();
    Ok(TransactionResponse {
        tx_as_hex: if params.tx_as_hex {
            Some(hex::encode(tx.to_bytes()?))
        } else {
            None
        },
        inner: RPCTransaction::from_tx_owned(tx, tx_hash, size, None, wallet.get_network().is_mainnet())
    })
}

// Sign a unsigned transaction as a multisig member
async fn sign_unsigned_transaction(context: &Context<'_, '_>, params: SignUnsignedTransactionParams) -> Result<SignatureId, InternalRpcError> {
    let wallet = wallet_from_context(context)?;

    let signature = wallet.sign_data(params.hash.as_bytes());
    Ok(SignatureId {
        id: params.signer_id,
        signature
    })
}

// Clear the transaction cache
async fn clear_tx_cache(context: &Context<'_, '_>) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let mut storage = wallet.get_storage().write().await;
    storage.clear_tx_cache().await;

    Ok(true)
}

// Estimate fees for a transaction
async fn estimate_fees(context: &Context<'_, '_>, params: EstimateFeesParams) -> Result<u64, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let fees = wallet.estimate_fees(params.tx_type, params.fee, params.base_fee).await?;

    Ok(fees)
}

// List transactions from the wallet storage
async fn list_transactions(context: &Context<'_, '_>, params: ListTransactionsParams) -> Result<Vec<TransactionEntry<'static>>, InternalRpcError> {
    if let Some(addr) = &params.address {
        if !addr.is_normal() {
            return Err(InternalRpcError::InvalidParams("Address should be in normal format (not integrated address)".into()))
        }
    }

    let wallet = wallet_from_context(context)?;
    let storage = wallet.get_storage().read().await;
    let address = params.address.map(|addr| Cow::Owned(addr.to_public_key()));
    
    let mainnet = wallet.get_network().is_mainnet();
    let filters = TransactionFilterOptions {
        address,
        asset: params.asset.map(Cow::Owned),
        contract: params.contract.map(Cow::Owned),
        min_topoheight: params.min_topoheight,
        max_topoheight: params.max_topoheight,
        min_timestamp: params.min_timestamp,
        max_timestamp: params.max_timestamp,
        accept_incoming: params.accept_incoming,
        accept_outgoing: params.accept_outgoing,
        accept_coinbase: params.accept_coinbase,
        accept_burn: params.accept_burn,
        accept_blob: params.accept_blob,
        query: params.query.as_ref(),
        limit: params.limit,
        skip: params.skip,
    };
    let txs = storage.get_filtered_transactions(filters)?
        .into_iter()
        .map(|tx| tx.serializable(mainnet))
        .collect::<Vec<_>>();

    Ok(txs)
}

// Check if the wallet is currently connected to a daemon
async fn is_online(context: &Context<'_, '_>) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let is_connected = wallet.is_online().await;
    Ok(is_connected)
}

// Connect the wallet to a daemon if not already connected
async fn set_online_mode(context: &Context<'_, '_>, params: SetOnlineModeParams) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    if wallet.is_online().await {
        return Err(InternalRpcError::InvalidRequest("Wallet is already connected to a daemon".into()))
    }

    cfg_if! {
        if #[cfg(feature = "network_handler")] {
            wallet.set_online_mode(&params.daemon_address, params.auto_reconnect).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

// Connect the wallet to a daemon if not already connected
async fn set_offline_mode(context: &Context<'_, '_>) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    if !wallet.is_online().await {
        return Err(InternalRpcError::InvalidRequest("Wallet is already in offline mode".into()))
    }

    cfg_if! {
        if #[cfg(feature = "network_handler")] {
            wallet.set_offline_mode().await?;

            Ok(true)
        } else {
            Ok(false)
        }
    }
}

// Sign any data converted in bytes format
async fn sign_data(context: &Context<'_, '_>, params: DataElement) -> Result<Signature, InternalRpcError> {
    let wallet = wallet_from_context(context)?;

    let mut message = SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&params.to_bytes()?);
    let signature = wallet.sign_data(&message);
    Ok(signature)
}

// Verify signed data using a public key
async fn verify_signed_data(_: &Context<'_, '_>, params: VerifySignedDataParams) -> Result<bool, InternalRpcError> {
    let key = params.address.get_public_key();
    let key = key.decompress()
        .context("Error decompressing public key")?;

    let mut message = SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&params.data.to_bytes()?);
    let is_valid = params.signature.verify(&message, &key);

    Ok(is_valid)
}

// In EncryptedStorage, custom trees are already prefixed
async fn get_tree_name(context: &Context<'_, '_>, tree: String) -> Result<String, InternalRpcError> {
    // If the API is not used through XSWD, we don't need to prefix the tree name with the app id
    if !context.contains::<&AppStateShared>() {
        return Ok(tree)
    }

    // Retrieve the app data to get its id and to have section of trees between differents dApps
    let app: &AppStateShared = context.get()
        .context("XSWD not found in context")?;

    Ok(format!("{}-{}", app.get_id(), tree))
}

// Returns all keys available in the selected tree using the Query filter
async fn get_matching_keys(context: &Context<'_, '_>, params: GetMatchingKeysParams) -> Result<Vec<DataValue>, InternalRpcError> {
    if let Some(query) = &params.query {
        if query.is_for_element() {
            return Err(InternalRpcError::InvalidParams("Invalid key query, should be a QueryValue".into()))
        }
    }

    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;
    let storage = wallet.get_storage().read().await;
    let keys = storage.get_custom_tree_keys(&tree, &params.query, params.limit, params.skip)?;

    Ok(keys)
}

// Count all entries available in the selected tree using the Query filter
async fn count_matching_entries(context: &Context<'_, '_>, params: CountMatchingEntriesParams) -> Result<usize, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;
    let storage = wallet.get_storage().read().await;
    let count = storage.count_custom_tree_entries(&tree, &params.key, &params.value)?;

    Ok(count)
}

// Retrieve the data from the encrypted storage using its key and tree
async fn get_value_from_key(context: &Context<'_, '_>, params: GetValueFromKeyParams) -> Result<DataElement, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;

    let storage = wallet.get_storage().read().await;
    let value = storage.get_custom_data(&tree, &params.key)?;

    Ok(value)
}

// Store data in the requested tree with the key set
async fn store(context: &Context<'_, '_>, params: StoreParams) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;
    let mut storage = wallet.get_storage().write().await;
    storage.set_custom_data(&tree, &params.key, &params.value)?;
    Ok(true)
}

// Delete data in the requested tree with the key set
async fn delete(context: &Context<'_, '_>, params: DeleteParams) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;
    let mut storage = wallet.get_storage().write().await;
    storage.delete_custom_data(&tree, &params.key)?;
    Ok(true)
}

// Delete all entries in the requested tree
async fn delete_tree_entries(context: &Context<'_, '_>, params: DeleteTreeEntriesParams) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;
    let mut storage = wallet.get_storage().write().await;
    storage.clear_custom_tree(&tree)?;
    Ok(true)
}

// Verify if the key is present in the requested tree
async fn has_key(context: &Context<'_, '_>, params: HasKeyParams) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;

    let storage = wallet.get_storage().read().await;
    Ok(storage.has_custom_data(&tree, &params.key)?)
}

// Search in DB all entries based on filters set
async fn query_db(context: &Context<'_, '_>, params: QueryDBParams) -> Result<QueryResult, InternalRpcError> {
    if let Some(query) = &params.key {
        if query.is_for_element() {
            return Err(InternalRpcError::InvalidParams("Invalid key query, should be a QueryValue".into()))
        }
    }

    let wallet = wallet_from_context(context)?;
    let tree = get_tree_name(&context, params.tree).await?;
    let storage = wallet.get_storage().read().await;
    let result = storage.query_db(&tree, params.key, params.value, params.limit, params.skip)?;
    Ok(result)
}

// Track a new wallet asset
async fn track_asset(context: &Context<'_, '_>, params: TrackAssetParams<'_>) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let tracked = wallet.track_asset(params.asset.into_owned()).await?;

    Ok(tracked)
}

// Untrack a wallet asset
async fn untrack_asset(context: &Context<'_, '_>, params: TrackAssetParams<'_>) -> Result<bool, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let untracked = wallet.untrack_asset(params.asset.into_owned()).await?;
    Ok(untracked)
}

async fn create_ownership_proof(context: &Context<'_, '_>, params: CreateOwnershipProofParams<'_>) -> Result<HumanReadableProof, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let asset = params.asset.into_owned();
    let (proof, topoheight) = match params.topoheight {
        Some(topoheight) => {
            cfg_if! {
                if #[cfg(feature = "network_handler")] {
                    let network_handler = wallet.get_network_handler().lock().await;
                    if let Some(handler) = network_handler.as_ref() {
                        let api = handler.get_api();
                        let ciphertext = api.get_balance_at_topoheight(&wallet.get_address(), &asset, topoheight).await?
                            .consume()
                            .0
                            .take_ciphertext()
                            .context("Failed to decompress balance ciphertext")?;

                        let balance = wallet.decrypt_ciphertext_of_asset(ciphertext.clone(), &asset).await?
                            .ok_or(WalletError::CiphertextDecode)?;

                        let proof = OwnershipProof::new(wallet.get_keypair(), balance, params.amount, ciphertext)
                            .map_err(WalletError::from)?;

                        (proof, topoheight)
                    } else {
                        return Err(WalletError::NotOnlineMode.into())
                    }
                } else {
                    return Err(WalletError::Unsupported.into())
                }
            }
        },
        None => wallet.create_ownership_proof(&asset, params.amount).await?,
    };

    let proof = HumanReadableProof::Ownership { proof, asset, topoheight };
    Ok(proof)
}

async fn create_balance_proof(context: &Context<'_, '_>, params: CreateBalanceProofParams<'_>) -> Result<HumanReadableProof, InternalRpcError> {
    let wallet = wallet_from_context(context)?;
    let asset = params.asset.into_owned();
    let (proof, topoheight) = match params.topoheight {
        Some(topoheight) => {
            cfg_if! {
                if #[cfg(feature = "network_handler")] {
                    let network_handler = wallet.get_network_handler().lock().await;
                    if let Some(handler) = network_handler.as_ref() {
                        let api = handler.get_api();
                        let ciphertext = api.get_balance_at_topoheight(&wallet.get_address(), &asset, topoheight).await?
                            .consume()
                            .0
                            .take_ciphertext()
                            .context("Failed to decompress balance ciphertext")?;

                        let balance = wallet.decrypt_ciphertext_of_asset(ciphertext.clone(), &asset).await?
                            .ok_or(WalletError::CiphertextDecode)?;

                        let proof = BalanceProof::new(wallet.get_keypair(), balance, ciphertext);

                        (proof, topoheight)
                    } else {
                        return Err(WalletError::NotOnlineMode.into())
                    }
                } else {
                    return Err(WalletError::Unsupported.into())
                }
            }
        },
        None => wallet.create_balance_proof(&asset).await?,
    };

    let proof = HumanReadableProof::Balance { proof, asset, topoheight };
    Ok(proof)
}

async fn verify_human_readable_proof(context: &Context<'_, '_>, params: VerifyHumanReadableProofParams<'_>) -> Result<bool, InternalRpcError> {
    cfg_if! {
        if #[cfg(feature = "network_handler")] {
            let wallet = wallet_from_context(&context)?;
            let proof = params.proof.as_ref();
            let asset = proof.get_asset();
            let topoheight = proof.get_topoheight();

            let network_handler = wallet.get_network_handler().lock().await;
            if let Some(handler) = network_handler.as_ref() {
                let api = handler.get_api();
                let ciphertext = api.get_balance_at_topoheight(&params.address, &asset, topoheight).await?
                    .consume()
                    .0
                    .take_ciphertext()
                    .context("Failed to decompress address balance ciphertext")?;

                let key = params.address.get_public_key()
                    .decompress()
                    .context("Error decompressing public key")?;

                match proof {
                    HumanReadableProof::Ownership { proof, .. } => proof.verify(&key, ciphertext),
                    HumanReadableProof::Balance { proof, .. } => proof.verify(&key, ciphertext),
                }.context("Error verifying proof")?;

                Ok(true)
            } else {
                Err(WalletError::NotOnlineMode.into())
            }
        } else {
            Err(WalletError::Unsupported.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xelis_common::{
        config::COIN_VALUE,
        transaction::{
            Reference, TxVersion,
            builder::{TransactionTypeBuilder, TransferBuilder},
            mock::{TrackedAccount, TrackedAccountState},
        },
    };

    fn draft(threshold: Option<u8>) -> UnsignedTransaction {
        let mut sender = TrackedAccount::new();
        sender.set_balance(XELIS_ASSET, 10 * COIN_VALUE);
        let builder = TransactionBuilder::new(
            TxVersion::V2, sender.get_public_key(), threshold,
            TransactionTypeBuilder::Transfers(vec![TransferBuilder {
                asset: XELIS_ASSET, amount: COIN_VALUE, destination: TrackedAccount::new().address(),
                extra_data: None, encrypt_extra_data: true,
            }]), Default::default(),
        );
        let mut state = TrackedAccountState {
            balances: sender.balances, nonce: 0,
            reference: Reference { topoheight: 0, hash: Hash::zero() },
        };
        builder.build_unsigned(&mut state, &sender.keypair).unwrap()
    }

    #[test]
    fn ordinary_draft_needs_no_cosignatures() {
        let mut unsigned = draft(None);
        let hash = unsigned.get_hash_for_multisig().unwrap();
        prepare_unsigned_transaction(&mut unsigned, vec![], None).unwrap();
        assert_eq!(unsigned.get_hash_for_multisig().unwrap(), hash);
        assert!(unsigned.multisig().is_none());
    }

    #[test]
    fn merge_embedded_and_supplied_cosignatures() {
        let mut unsigned = draft(Some(2));
        let first = TrackedAccount::new();
        let second = TrackedAccount::new();
        let config = MultiSigPayload {
            threshold: 2,
            participants: [first.get_public_key(), second.get_public_key()].into_iter().collect(),
        };
        let hash = unsigned.get_hash_for_multisig().unwrap();
        unsigned.sign_multisig(&first.keypair, 0).unwrap();
        assert!(prepare_unsigned_transaction(&mut unsigned, vec![], Some(&config)).is_err());
        let signature = SignatureId { id: 1, signature: second.keypair.sign(hash.as_bytes()) };
        prepare_unsigned_transaction(&mut unsigned, vec![signature.clone()], Some(&config)).unwrap();
        prepare_unsigned_transaction(&mut unsigned, vec![], Some(&config)).unwrap();
        assert_eq!(unsigned.get_hash_for_multisig().unwrap(), hash);
        assert!(prepare_unsigned_transaction(&mut unsigned, vec![signature], Some(&config)).is_err());
    }
}
