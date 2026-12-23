use futures::StreamExt;
use human_bytes::human_bytes;
use humantime::{format_duration, Duration as HumanDuration};
use log::{debug, error, info, trace, warn};
use xelis_daemon::rpc::rpc::get_block_response_for_hash;
use tokio::pin;
use silex_assembler::Disassembler;
use xelis_common::{
    async_handler,
    config::{init, VERSION, XELIS_ASSET, FEE_PER_KB},
    context::Context,
    block::Block,
    contract::{vm::HOOK_CONSTRUCTOR_ID, ContractLog, ScheduledExecutionKindLog},
    crypto::{
        Address,
        Hashable
    },
    immutable::Immutable,
    network::Network,
    prompt::{
        argument::{
            Arg,
            ArgType,
            ArgumentManager
        },
        command::{
            Command,
            CommandError,
            CommandHandler,
            CommandManager
        },
        Color,
        Prompt,
        PromptError,
        ShareablePrompt,
    },
    rpc::server::WebSocketServerHandler,
    serializer::Serializer,
    transaction::{verify::NoZKPCache, Transaction, TransactionType},
    utils::{
        format_difficulty,
        format_hashrate,
        format_xelis
    }
};
use xelis_vm::Access;
use xelis_daemon::config::{DEV_PUBLIC_KEY, MILLIS_PER_SECOND, get_stable_limit};
use xelis_daemon::core::{
    state::{ChainState, ApplicableChainState},
    blockchain::{
        get_block_reward,
        get_block_rewards,
        Blockchain,
        BroadcastOption,
        PreVerifyBlock,
    },
    blockdag::{self, VerificationOrder},
    config::StorageBackend,
    hard_fork::{
        get_block_time_target_for_version,
        get_pow_algorithm_for_version,
        get_version_at_height
    },
    storage::{Storage, MemoryStorage}
};

#[cfg(feature = "rocksdb")]
use xelis_daemon::core::storage::RocksStorage;

#[cfg(feature = "sled")]
use xelis_daemon::core::storage::SledStorage;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::File,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::{Duration, Instant}
};
use clap::Parser;
use xelis_daemon::cli_config::CliConfig;
use anyhow::{
    Result,
    Context as AnyContext
};

#[tokio::main]
async fn main() -> Result<()> {
    init();

    let mut config: CliConfig = CliConfig::parse();
    if let Some(path) = config.config_file.as_ref() {
        if config.generate_config_template {
            if Path::new(path).exists() {
                eprintln!("Config file already exists at {}", path);
                return Ok(());
            }

            let mut file = File::create(path)
                .context("Error while creating config file")?;
            let json = serde_json::to_string_pretty(&config)
                .context("Error while serializing config file")?;

            file.write_all(json.as_bytes())
                .context("Error while writing config file")?;

            println!("Config file template generated at {}", path);
            return Ok(());
        }

        println!("Using config from '{}', any launch option set will be discarded", path);

        let file = File::open(path)
            .context("Error while opening config file")?;
        config = serde_json::from_reader(file)
            .context("Error while reading config file")?;
    } else if config.generate_config_template {
        eprintln!("Provided config file path is required to generate the template with --config-file");
        return Ok(());
    }

    let blockchain_config = &config.core;
    if let Some(path) = blockchain_config.dir_path.as_ref() {
        if !(path.ends_with("/") || path.ends_with("\\")) {
            return Err(anyhow::anyhow!("Path must ends with / or \\"));
        }

        // If logs path is default, we will change it to be in the same directory as the blockchain
        if config.log.logs_path == "logs/" {
            config.log.logs_path = format!("{}logs/", path);
        }
    }

    if blockchain_config.simulator.is_some() && config.network != Network::Devnet {
        config.network = Network::Devnet;
        warn!("Switching automatically to network {} because of simulator enabled", config.network);
    }

    let log_config = &config.log;
    let prompt = Prompt::new(
        log_config.log_level,
        &log_config.logs_path,
        &log_config.filename_log,
        log_config.disable_file_logging,
        log_config.disable_file_log_date_based,
        log_config.disable_log_color,
        log_config.auto_compress_logs,
        !log_config.disable_interactive_mode,
        log_config.logs_modules.clone(),
        log_config.file_log_level.unwrap_or(log_config.log_level),
        !log_config.disable_ascii_art,
        log_config.datetime_format.clone(),
    )?;

    info!("XELIS Blockchain running version: {}", VERSION);
    info!("----------------------------------------------");

    let dir_path = blockchain_config.dir_path.as_deref()
        .unwrap_or_default();

    match config.use_db_backend {
        #[cfg(feature = "sled")]
        StorageBackend::Sled => {
            let use_cache = if config.sled.cache_size > 0 {
                Some(config.sled.cache_size)
            } else {
                None
            };

            let storage = SledStorage::new(dir_path.to_owned(), use_cache, config.network, config.sled.internal_cache_size, config.sled.internal_db_mode, blockchain_config.concurrency)?;
            start_chain(prompt, storage, config).await
        },
        #[cfg(feature = "rocksdb")]
        StorageBackend::RocksDB => {
            let storage = RocksStorage::new(&dir_path, config.network, &config.rocksdb, blockchain_config.concurrency)?;
            start_chain(prompt, storage, config).await
        },
        StorageBackend::Memory => {
            let storage = MemoryStorage::new(config.network, blockchain_config.concurrency);
            start_chain(prompt, storage, config).await
        }
    }
}

async fn start_chain<S: Storage>(prompt: ShareablePrompt, storage: S, config: CliConfig) -> Result<()> {
    let blockchain = Blockchain::new(config.core.clone(), config.network, storage).await?;
    if let Err(e) = run_prompt(prompt, blockchain.clone(), config).await {
        error!("Error while running prompt: {}", e);
    }

    blockchain.stop().await;
    Ok(())
}

async fn run_prompt<S: Storage>(prompt: ShareablePrompt, blockchain: Arc<Blockchain<S>>, config: CliConfig) -> Result<(), PromptError> {
    let network = config.network;

    let mut context = Context::default();
    context.store(blockchain.clone());
    context.store(config);

    let command_manager = CommandManager::with_context(context, prompt.clone());
    command_manager.register_default_commands()?;

    // Register all our commands
    command_manager.add_command(Command::with_optional_arguments("list_miners", "List all miners connected", vec![Arg::new("page", ArgType::Number)], CommandHandler::Async(async_handler!(list_miners::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("list_rpc_connections", "List all RPC WebSocket connection IPs", vec![Arg::new("page", ArgType::Number)], CommandHandler::Async(async_handler!(list_rpc_connections::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("list_peers", "List all peers connected", vec![Arg::new("page", ArgType::Number)], CommandHandler::Async(async_handler!(list_peers::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("list_assets", "List all assets registered on chain", vec![Arg::new("page", ArgType::Number)], CommandHandler::Async(async_handler!(list_assets::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("show_peerlist", "Show the stored peerlist", vec![Arg::new("page", ArgType::Number)], CommandHandler::Async(async_handler!(show_stored_peerlist::<S>))))?;
    command_manager.add_command(Command::new("show_account", "Show account of an address", CommandHandler::Async(async_handler!(show_account::<S>))))?;
    command_manager.add_command(Command::with_arguments("show_balance", "Show balance of an address", vec![], vec![Arg::new("history", ArgType::Number)], CommandHandler::Async(async_handler!(show_balance::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("export_account_txs", "Export account transactions as CSV", vec![Arg::new("address", ArgType::String), Arg::new("output", ArgType::String)], CommandHandler::Async(async_handler!(export_account_txs::<S>))))?;
    command_manager.add_command(Command::with_arguments("show_multisig", "Show multisig history of an address", vec![], vec![], CommandHandler::Async(async_handler!(show_multisig::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("print_block", "Print block in json format", vec![Arg::new("hash", ArgType::Hash)], CommandHandler::Async(async_handler!(print_block::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("dump_tx", "Dump TX in hexadecimal format", vec![Arg::new("hash", ArgType::Hash)], CommandHandler::Async(async_handler!(dump_tx::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("dump_block", "Dump block in hexadecimal format", vec![Arg::new("hash", ArgType::Hash)], CommandHandler::Async(async_handler!(dump_block::<S>))))?;
    command_manager.add_command(Command::new("top_block", "Print top block", CommandHandler::Async(async_handler!(top_block::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("pop_blocks", "Delete last N blocks", vec![Arg::new("amount", ArgType::Number)], CommandHandler::Async(async_handler!(pop_blocks::<S>))))?;
    command_manager.add_command(Command::new("clear_mempool", "Clear all transactions in mempool", CommandHandler::Async(async_handler!(clear_mempool::<S>))))?;
    command_manager.add_command(Command::with_arguments("add_tx", "Add a TX in hex format in mempool", vec![Arg::new("hex", ArgType::String)], vec![Arg::new("broadcast", ArgType::Bool)], CommandHandler::Async(async_handler!(add_tx::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("prune_chain", "Prune the chain until the specified topoheight", vec![Arg::new("topoheight", ArgType::Number)], CommandHandler::Async(async_handler!(prune_chain::<S>))))?;
    command_manager.add_command(Command::new("status", "Current daemon status", CommandHandler::Async(async_handler!(status::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("blacklist", "View blacklist or add a peer ip in it", vec![Arg::new("ip", ArgType::String)], CommandHandler::Async(async_handler!(blacklist::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("whitelist", "View whitelist or add a peer ip in it", vec![Arg::new("ip", ArgType::String)], CommandHandler::Async(async_handler!(whitelist::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("verify_chain", "Check chain supply", vec![Arg::new("topoheight", ArgType::Number)], CommandHandler::Async(async_handler!(verify_chain::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("kick_peer", "Kick a peer using its ip:port", vec![Arg::new("address", ArgType::String)], CommandHandler::Async(async_handler!(kick_peer::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("temp_ban_address", "Temporarily ban an IP address with its formatted duration (ex: 1h)", vec![Arg::new("address", ArgType::String), Arg::new("duration", ArgType::String)], CommandHandler::Async(async_handler!(temp_ban_address::<S>))))?;
    command_manager.add_command(Command::new("clear_caches", "Clear storage caches", CommandHandler::Async(async_handler!(clear_caches::<S>))))?;
    command_manager.add_command(Command::new("clear_rpc_connections", "Clear all WS connections from RPC", CommandHandler::Async(async_handler!(clear_rpc_connections::<S>))))?;
    command_manager.add_command(Command::new("clear_getwork_connections", "Clear all WS connections from GetWork", CommandHandler::Async(async_handler!(clear_miners_connections::<S>))))?;
    command_manager.add_command(Command::new("clear_p2p_connections", "Clear all P2P connections", CommandHandler::Async(async_handler!(clear_p2p_connections::<S>))))?;
    command_manager.add_command(Command::new("clear_p2p_peerlist", "Clear P2P peerlist", CommandHandler::Async(async_handler!(clear_p2p_peerlist::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("difficulty_dataset", "Create a dataset for difficulty from chain", vec![Arg::new("output", ArgType::String)], CommandHandler::Async(async_handler!(difficulty_dataset::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("circulating_supply_dataset", "Create a dataset for circulating supply of specific asset from chain", vec![Arg::new("output", ArgType::String), Arg::new("asset", ArgType::Hash)], CommandHandler::Async(async_handler!(circulating_supply_dataset::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("block_size_dataset", "Create a dataset for block size from chain", vec![Arg::new("output", ArgType::String)], CommandHandler::Async(async_handler!(block_size_dataset::<S>))))?;
    command_manager.add_command(Command::with_arguments("export_miner_rewards", "Export miner rewards sums in CSV for a topoheight range", vec![Arg::new("start", ArgType::Number), Arg::new("end", ArgType::Number)], vec![Arg::new("output", ArgType::String)], CommandHandler::Async(async_handler!(export_miner_rewards::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("mine_block", "Mine a block on testnet", vec![Arg::new("address", ArgType::String), Arg::new("count", ArgType::Number)], CommandHandler::Async(async_handler!(mine_block::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("add_peer", "Connect to a new peer using ip:port format", vec![Arg::new("address", ArgType::String)], CommandHandler::Async(async_handler!(add_peer::<S>))))?;
    command_manager.add_command(Command::new("list_unexecuted_transactions", "List all unexecuted transactions", CommandHandler::Async(async_handler!(list_unexecuted_transactions::<S>))))?;
    command_manager.add_command(Command::new("swap_blocks_executions_positions", "Swap the position of two blocks executions", CommandHandler::Async(async_handler!(swap_blocks_executions_positions::<S>))))?;
    command_manager.add_command(Command::new("show_block_execution_position", "Show the position of a block execution", CommandHandler::Async(async_handler!(show_block_execution_position::<S>))))?;
    command_manager.add_command(Command::new("print_balance", "Print the encrypted balance at a specific topoheight", CommandHandler::Async(async_handler!(print_balance::<S>))))?;
    command_manager.add_command(Command::new("estimate_db_size", "Estimate the database total size", CommandHandler::Async(async_handler!(estimate_db_size::<S>))))?;
    command_manager.add_command(Command::new("list_orphaned_blocks", "List all orphaned blocks we currently hold", CommandHandler::Async(async_handler!(list_orphaned_blocks::<S>))))?;
    command_manager.add_command(Command::new("show_json_config", "Show the current config in JSON", CommandHandler::Async(async_handler!(show_json_config::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("export_json_config", "Export the current config in JSON", vec![Arg::new("filename", ArgType::String)], CommandHandler::Async(async_handler!(export_json_config::<S>))))?;
    command_manager.add_command(Command::new("broadcast_txs", "Broadcast all TXs in mempool if not done", CommandHandler::Async(async_handler!(broadcast_txs::<S>))))?;
    command_manager.add_command(Command::new("request_peers_inventory", "Request peers inventory", CommandHandler::Async(async_handler!(request_peers_inventory::<S>))))?;
    command_manager.add_command(Command::new("snapshot_mode", "Force to be in snapshot mode (memory only)", CommandHandler::Async(async_handler!(snapshot_mode::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("inspect_contract", "Inspect a smart contract by its hash", vec![Arg::new("contract", ArgType::Hash), Arg::new("show-storage", ArgType::Bool)], CommandHandler::Async(async_handler!(inspect_contract::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("list_scheduled_executions", "List scheduled executions that ran at a topoheight and their logs", vec![Arg::new("topoheight", ArgType::Number)], CommandHandler::Async(async_handler!(list_scheduled_executions::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("show_mempool", "Show information about the mempool", vec![Arg::new("show_transactions", ArgType::Bool)], CommandHandler::Async(async_handler!(show_mempool::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("import_block", "Import a block in hexadecimal format", vec![Arg::new("hex", ArgType::String)], CommandHandler::Async(async_handler!(import_block::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("import_tx", "Import a TX in hexadecimal format", vec![Arg::new("hex", ArgType::String)], CommandHandler::Async(async_handler!(import_tx::<S>))))?;
    command_manager.add_command(Command::with_optional_arguments("show_emitted_supply_at_topoheight", "Show emitted supply at a specific topoheight", vec![Arg::new("topoheight", ArgType::Number)], CommandHandler::Async(async_handler!(show_emitted_supply_at_topoheight::<S>))))?;
    command_manager.add_command(Command::with_required_arguments("replay_tx", "Replay a transaction by its hash", vec![Arg::new("hash", ArgType::Hash)], CommandHandler::Async(async_handler!(replay_tx::<S>))))?;
    command_manager.add_command(Command::with_arguments("block_time", "Show the block time for the requested blocks count", vec![], vec![Arg::new("count", ArgType::Number)], CommandHandler::Async(async_handler!(block_time::<S>))))?;

    // Don't keep the lock for ever
    let p2p = {
        blockchain.get_p2p().read().await.as_ref().cloned()
    };

    let rpc = {
        let rpc = blockchain.get_rpc().read().await;
        rpc.clone()
    };

    let closure = |_: &_, _: _| async {
        trace!("Retrieving P2P peers and median topoheight");
        let topoheight = blockchain.get_topo_height().await;
        let (peers, median, syncing_rate) = match &p2p {
            Some(p2p) => {
                let peer_list = p2p.get_peer_list();
                (
                    peer_list.size().await,
                    peer_list.get_median_topoheight(Some(topoheight)).await,
                    p2p.get_syncing_rate_bps(),
                )
            },
            None => (0, topoheight, None)
        };

        trace!("Retrieving RPC connections count");
        let rpc_count = match &rpc {
            Some(rpc) => rpc.get_websocket().count_connections().await,
            None => 0
        };

        trace!("Retrieving miners count");
        let miners = {
            match blockchain.get_rpc().read().await.as_ref().map(|v| v.getwork_server()) {
                Some(Some(getwork)) => getwork.get_handler().count_miners().await,
                _ => 0
            }
        };

        trace!("Retrieving mempool size");
        let mempool = blockchain.get_mempool_size().await;

        trace!("Retrieving network hashrate");
        let version = get_version_at_height(blockchain.get_network(), blockchain.get_height().await);
        let block_time_target = get_block_time_target_for_version(version);
        let network_hashrate: f64 = (blockchain.get_difficulty().await * MILLIS_PER_SECOND / block_time_target).into();
        let block_time = {
            let storage = blockchain.get_storage().read().await;
            blockchain.get_average_block_time(&*storage).await
                .context("Error while calculating average block time")?
        };

        trace!("Building prompt message");
        Ok( 
            build_prompt_message(
                &prompt,
                topoheight,
                median,
                network_hashrate,
                peers,
                rpc_count,
                miners,
                mempool,
                network,
                syncing_rate,
                block_time
            )
        )
    };

    prompt.start(Duration::from_secs(1), Box::new(async_handler!(closure)), Some(&command_manager)).await
}

fn build_prompt_message(
    prompt: &ShareablePrompt,
    topoheight: u64,
    median_topoheight: u64,
    network_hashrate: f64,
    peers_count: usize,
    rpc_count: usize,
    miners_count: usize,
    mempool: usize,
    network: Network,
    syncing_rate: Option<u64>,
    block_time: u64
) -> String {
    let topoheight_str = format!(
        "{}: {}/{}",
        prompt.colorize_string(Color::Yellow, "TopoHeight"),
        prompt.colorize_string(Color::Green, &format!("{}", topoheight)),
        prompt.colorize_string(Color::Green, &format!("{}", median_topoheight))
    );
    let network_hashrate_str = format!(
        "{}: {}",
        prompt.colorize_string(Color::Yellow, "Network"),
        prompt.colorize_string(Color::Green, &format!("{}", format_hashrate(network_hashrate))),
    );
    let mempool_str = format!(
        "{}: {}",
        prompt.colorize_string(Color::Yellow, "Mempool"),
        prompt.colorize_string(Color::Green, &format!("{}", mempool))
    );
    let blocktime_str = format!(
        "{}: {}",
        prompt.colorize_string(Color::Yellow, "Block Time"),
        prompt.colorize_string(Color::Green, &format!("{:.2}s", block_time as f64 / MILLIS_PER_SECOND as f64))
    );

    let peers_str = format!(
        "{}: {} ",
        prompt.colorize_string(Color::Yellow, "Peers"),
        prompt.colorize_string(Color::Green, &format!("{}", peers_count))
    );
    let rpc_str = if rpc_count > 0 {
        format!(
            "| {}: {} ",
            prompt.colorize_string(Color::Yellow, "RPC"),
            prompt.colorize_string(Color::Green, &format!("{}", rpc_count))
        )
    } else { "".to_owned() };

    let miners_str = if miners_count > 0 {
        format!(
            "| {}: {} ",
            prompt.colorize_string(Color::Yellow, "Miners"),
            prompt.colorize_string(Color::Green, &format!("{}", miners_count))
        )
    } else { "".to_owned() };

    let network_str = if !network.is_mainnet() {
        format!(
            "| {} ",
            prompt.colorize_string(Color::Red, &network.to_string())
        )
    } else { "".to_owned() };

    let syncing_str = if let Some(rate) = syncing_rate {
        format!(
            "| {}: {} ",
            prompt.colorize_string(Color::Yellow, "Sync"),
            prompt.colorize_string(Color::Green, &format!("{} bps", rate))
        )
    } else { "".to_owned() };

    format!(
        "{} | {} | {} | {} | {} | {}{}{}{}{}{} ",
        prompt.colorize_string(Color::Blue, "XELIS"),
        topoheight_str,
        network_hashrate_str,
        mempool_str,
        blocktime_str,
        peers_str,
        rpc_str,
        miners_str,
        syncing_str,
        network_str,
        prompt.colorize_string(Color::BrightBlack, ">>"),
    )
}

async fn verify_chain<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;

    let storage = blockchain.get_storage().read().await;
    let mut pruned_topoheight = storage.get_pruned_topoheight().await.context("Error on pruned topoheight")?.unwrap_or(0);
    let mut expected_supply = if pruned_topoheight > 0 {
        let supply = storage.get_emitted_supply_at_topo_height(pruned_topoheight).await
            .context("Error while retrieving starting expected supply")?;
        pruned_topoheight += 1;

        supply
    } else {
        0
    };

    let topoheight = if args.has_argument("topoheight") {
        args.get_value("topoheight")?.to_number()?
    } else {
        let chain_cache = storage.chain_cache().await;
        chain_cache.topoheight
    };

    info!("Verifying chain supply from {} until topoheight {}", pruned_topoheight, topoheight);
    for topo in pruned_topoheight..=topoheight {
        let hash_at_topo = storage.get_hash_at_topo_height(topo).await.context("Error while retrieving hash at topo")?;
        // Verify that we have a balance for each account updated
        let header = storage.get_block_header_by_hash(&hash_at_topo).await.context("Error while retrieving block header")?;

        let stable_limit = get_stable_limit(header.get_version());
        let block_reward = if pruned_topoheight == 0 || topo - pruned_topoheight > stable_limit {
            let block_reward = blockchain.get_block_reward(&*storage, &hash_at_topo, expected_supply, topo, header.get_version()).await
                .context("Error while calculating block reward")?;
            let expected_block_reward = storage.get_block_reward_at_topo_height(topo).await.context("Error while retrieving block reward")?;
            // Verify the saved block reward
            if block_reward != expected_block_reward {
                manager.error(format!("Block reward saved is incorrect for {} at topoheight {}, got {} while expecting {} with an emitted supply of {}", hash_at_topo, topo, format_xelis(block_reward), format_xelis(expected_block_reward), format_xelis(expected_supply)));
                return Ok(())
            }
            block_reward
        } else {
            // We are too near from the pruned topoheight, as we don't know previous blocks we can't verify if block was side block or not for rewards
            // Let's trust its stored reward
            storage.get_block_reward_at_topo_height(topo).await.context("Error while retrieving block reward for pruned topo")?
        };

        let supply = storage.get_emitted_supply_at_topo_height(topo).await
            .with_context(|| format!("Error while retrieving supply at topoheight {topo}"))?;

        expected_supply += block_reward;

        // Verify the supply at block
        if supply != expected_supply {
            manager.error(format!("Error for block {} at topoheight {}, expected supply {} found {}", hash_at_topo, topo, format_xelis(expected_supply), format_xelis(supply)));
            return Ok(())
        }

        if !storage.has_balance_at_exact_topoheight(header.get_miner(), &XELIS_ASSET, topo).await.context("Error while checking the miner balance version")? {
            manager.error(format!("No balance version found for miner {} at topoheight {} for block {}", header.get_miner().as_address(blockchain.get_network().is_mainnet()), topo, hash_at_topo));
            return Ok(())
        }

        let mut txs = Vec::new();
        let mut outputs = 0;
        for tx_hash in header.get_transactions() {
            if storage.is_tx_executed_in_block(tx_hash, &hash_at_topo).await.context("Error while checking if tx is executed in block")? {
                let transaction = storage.get_transaction(tx_hash).await
                    .context("Error while retrieving transaction")?;

                if !storage.has_nonce_at_exact_topoheight(transaction.get_source(), topo).await.context("Error while checking the tx source nonce version")? {
                    manager.error(format!("No nonce version found for source {} at topoheight {}", transaction.get_source().as_address(blockchain.get_network().is_mainnet()), topo));
                    return Ok(())
                }

                for asset in transaction.get_assets() {
                    if !storage.has_balance_at_exact_topoheight(transaction.get_source(), asset, topo).await.context("Error while checking the tx source balance version")? {
                        manager.error(format!("No balance version found for source {} at topoheight {}", transaction.get_source().as_address(blockchain.get_network().is_mainnet()), topo));
                        return Ok(())
                    }
                }

                outputs += transaction.get_outputs_count();
                txs.push((transaction.into_arc(), tx_hash));
            }
        }

        if !txs.is_empty() {
            info!("Verifying {} txs ({} outputs) at {}", txs.len(), outputs, topo);
            let start = Instant::now();
            let (required_base_fee, _) = blockchain.get_required_base_fee(&*storage, header.get_tips().iter()).await
                .context("Error while calculating required base fee")?;

            let (base, base_height) = blockdag::find_common_base(&*storage, header.get_tips(), header.get_version()).await
                .context("Error while finding common base for tx verification")?;

            let order = VerificationOrder::new(&*storage, &header, &base, topo.saturating_sub(1), topo).await
                .context("Error while retrieving block ancestors")?;
            let mut state = ChainState::new_for_block(&*storage, blockchain.get_contract_environments(), 0, &order, header.get_version(), required_base_fee, base_height);
            Transaction::verify_batch(txs.iter().map(|(tx, hash)| (tx, *hash)), &mut state, &NoZKPCache::default()).await
                .context("Error while verifying txs")?;

            info!("Verified in {}ms", start.elapsed().as_millis());
        }
    }
    manager.message("Supply is valid");

    Ok(())
}

async fn show_emitted_supply_at_topoheight<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;

    let storage = blockchain.get_storage().read().await;

    let topoheight: u64 = if args.has_argument("topoheight") {
        args.get_value("topoheight")?.to_number()?
    } else {
        storage.chain_cache().await.topoheight
    };

    let supply = storage.get_emitted_supply_at_topo_height(topoheight).await
        .context("Error while retrieving emitted supply")?;

    manager.message(format!("Emitted supply at topoheight {}: {}", topoheight, format_xelis(supply)));

    Ok(())
}

// This is a debug command to see all unexecuted transactions in the chain that can happen due to DAG reorgs
async fn list_unexecuted_transactions<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let unexecuted = storage.get_unexecuted_transactions().await
        .context("Error while retrieving unexecuted transactions")?;

    let mut count = 0;
    pin!(unexecuted);
    while let Some(res) = unexecuted.next().await {
        count += 1;
        let tx = res.context("Error on unexecuted tx hash")?;
        manager.message(format!("- {}", tx));
    }

    manager.message(format!("{} TXs were not executed by the DAG", count));

    Ok(())
}

async fn swap_blocks_executions_positions<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let prompt = manager.get_prompt();
    let mut storage = blockchain.get_storage().write().await;

    let left = prompt.read_hash("Hash 1: ").await
        .context("Error while reading hash 1")?;
    let right = prompt.read_hash("Hash 2: ").await
        .context("Error while reading hash 2")?;

    storage.swap_blocks_executions_positions(&left, &right).await
        .context("Swap blocks executions positions")?;

    Ok(())
}

async fn show_block_execution_position<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let prompt = manager.get_prompt();
    let storage = blockchain.get_storage().read().await;

    let hash = prompt.read_hash("Block hash: ").await
        .context("Error while reading block hash")?;

    let position = storage.get_block_position_in_order(&hash).await
        .context("Error while retrieving block execution position")?;

    manager.message(format!("Block {} is at execution position {}", hash, position));

    Ok(())
}

async fn print_balance<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let prompt = manager.get_prompt();
    let storage = blockchain.get_storage().read().await;

    let address = prompt.read_input("Address: ", false).await
        .context("Error while reading address")?;
    let address = Address::from_string(&address)
        .context("Invalid address")?;

    let topoheight: u64 = prompt.read("Topoheight: ").await
        .context("Error while reading topoheight")?;

    let asset = prompt.read_hash("Asset (default XELIS): ").await.ok();
    let asset = asset.unwrap_or(XELIS_ASSET);

    let balance = storage.get_balance_at_exact_topoheight(&address.to_public_key(), &asset, topoheight).await
        .context("Error while retrieving balance")?;

    manager.message(format!("{}", balance));

    Ok(())
}

async fn estimate_db_size<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let size = storage.estimate_size().await.context("Error while estimating size")?;
    manager.message(format!("Estimated size: {}", human_bytes(size as f64)));

    Ok(())
}

async fn list_orphaned_blocks<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let orphaned_blocks = storage.get_orphaned_blocks().await
        .context("Error while counting orphaned blocks")?;

    let mut count = 0;
    for block in orphaned_blocks {
        count += 1;
        let block = block.context("Error on orphaned block hash")?;
        manager.message(format!("- {}", block));
    }

    manager.message(format!("Orphaned blocks: {}", count));

    Ok(())
}

async fn show_json_config<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let config: &CliConfig = context.get()?;
    let json = serde_json::to_string_pretty(config)
        .context("Error while serializing config")?;

    manager.message(json);

    Ok(())
}

async fn export_json_config<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let config: &CliConfig = context.get()?;
    let json = serde_json::to_string_pretty(config)
        .context("Error while serializing config")?;

    let path = if args.has_argument("filename") {
        args.get_value("filename")?.to_string_value()?
    } else {
        manager.get_prompt()
            .read_input("Path to export the config: ", false).await
            .context("Error while reading path")?
    };

    let mut file = File::create(&path)
        .context("Error while creating config file")?;

    file.write_all(json.as_bytes())
        .context("Error while writing config file")?;
    file.flush()
        .context("Error while flushing config file")?;

    manager.message(format!("Config exported to {}", path));

    Ok(())
}

async fn show_mempool<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let mempool = blockchain.get_mempool().read().await;
    let mempool = mempool.read().await;

    manager.message("Mempool:");
    manager.message(format!("- Transactions: {}", mempool.get_txs().iter().len()));
    manager.message(format!("- Sources: {}", mempool.get_caches().len()));
    manager.message(format!("- Memory usage: {}", human_bytes(mempool.memory_usage() as f64)));
    manager.message(format!("- Max memory usage: {}", human_bytes(mempool.get_max_memory_usage() as f64)));

    if args.get_flag("show_transactions")? {
        for (hash, tx) in mempool.get_txs() {
            manager.message(format!("   - {}: {} XEL per kB ({})", hash, format_xelis(tx.get_fee_per_kb()), human_bytes(tx.get_size() as f64)));
        }
    }

    Ok(())
}

async fn import_block<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let prompt = manager.get_prompt();

    let hex = if args.has_argument("hex") {
        args.get_value("hex")?.to_string_value()?
    } else {
        prompt.read_input("Block hex: ", false).await
            .context("Error while reading block hex")?
    };

    let block = Block::from_hex(&hex)
        .context("Error on block")?;
    let hash = block.hash();

    if blockchain.has_block(&hash).await.context("Error while checking block existence")? {
        let mut storage = blockchain.get_storage().write().await;
        debug!("storage write acquired for block forced re-execution");
    
        storage.delete_block_by_hash(&hash).await.context("Error while deleting block")?;
        let mut tips = storage.get_tips().await.context("Error while getting tips")?;
        if tips.remove(&hash) {
            debug!("Block {} was a tip, removing it from tips", hash);
            storage.store_tips(&tips).await.context("Error while storing tips")?;
        }
    
        let mut blocks = storage.get_blocks_at_height(block.get_height()).await.context("Error while getting blocks at height")?;
        if blocks.shift_remove(&hash) {
            debug!("Block {} was at height {}, removing it from blocks at height", hash, block);
            storage.set_blocks_at_height(&blocks, block.get_height()).await.context("Error while setting blocks at height")?;
        }
    }

    blockchain.add_new_block(block, PreVerifyBlock::None, BroadcastOption::None, false).await
        .context("Error while importing block")?;

    manager.message("Block imported successfully");

    Ok(())
}

async fn import_tx<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let prompt = manager.get_prompt();

    let hex = if args.has_argument("hex") {
        args.get_value("hex")?.to_string_value()?
    } else {
        prompt.read_input("TX hex: ", false).await
            .context("Error while reading TX hex")?
    };

    let tx = Transaction::from_hex(&hex)
        .context("Error on TX")?;
    let hash = tx.hash();

    blockchain.add_tx_to_mempool(tx, true).await
        .context("Error while importing TX")?;

    manager.message(format!("TX {} imported successfully", hash));

    Ok(())
}

async fn broadcast_txs<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let p2p = blockchain.get_p2p().read().await;
    let p2p = match p2p.as_ref() {
        Some(p2p) => p2p,
        None => {
            manager.error("P2P is not enabled");
            return Ok(());
        }
    };

    // Don't keep the mempool lock, otherwise we may get a deadlock
    // due to the broadcast_tx_hash locking storage for ping.
    let txs = {
        let mempool = blockchain.get_mempool().read().await;
        let mempool = mempool.read().await;
        mempool.get_txs()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };

    for hash in txs {
        info!("Broadcasting TX {}", hash);
        p2p.broadcast_tx_hash(hash.clone()).await;
    }

    Ok(())
}

async fn request_peers_inventory<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let p2p = blockchain.get_p2p().read().await;
    let p2p = match p2p.as_ref() {
        Some(p2p) => p2p,
        None => {
            manager.error("P2P is not enabled");
            return Ok(());
        }
    };

    p2p.request_peers_inventory().await;
    manager.message("Peers inventory requested");

    Ok(())
}

async fn kick_peer<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            let addr: SocketAddr = args.get_value("address")?.to_string_value()?.parse().context("Error while parsing socket address")?;
            let peer = {
                let peer_list = p2p.get_peer_list();
                peer_list.get_peer_by_addr(&addr).await
            };

            if let Some(peer) = peer {
                peer.signal_exit().await.context("Error while closing peer connection")?;
                manager.message(format!("Peer {} has been kicked", addr));
            } else {
                manager.error(format!("Peer {} not found", addr));
            }
        },
        None => {
            manager.error("P2P is not enabled");
        }
    };

    Ok(())
}

async fn temp_ban_address<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            let addr: IpAddr = args.get_value("address")?.to_string_value()?.parse().context("Error while parsing socket address")?;
            let duration: HumanDuration = args.get_value("duration")?.to_string_value()?.parse().context("Error while parsing duration")?;
            let duration = Duration::from(duration);
            let peer_list = p2p.get_peer_list();

            peer_list.temp_ban_address(&addr, duration, true).await.context("Error while banning address")?;
            manager.message(format!("Address {} has been banned for {}", addr, format_duration(duration)));
        },
        None => {
            manager.error("P2P is not enabled");
        }
    };

    Ok(())
}

const ELEMENTS_PER_PAGE: usize = 10;
const RPC_CONNECTIONS_PER_PAGE: usize = 20;

async fn list_miners<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let page = if arguments.has_argument("page") {
        arguments.get_value("page")?.to_number()? as usize
    } else {
        1
    };

    if page == 0 {
        return Err(CommandError::InvalidArgument("Page must be greater than 0".to_string()));
    }

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_rpc().read().await.as_ref() {
        Some(rpc) => match rpc.getwork_server() {
            Some(getwork) => {
                let miners = getwork.get_handler().get_miners().lock().await;
                if miners.is_empty() {
                    manager.message("No miners connected");
                    return Ok(());
                }

                let mut max_pages = miners.len() / ELEMENTS_PER_PAGE;
                if miners.len() % ELEMENTS_PER_PAGE != 0 {
                    max_pages += 1;
                }

                if page > max_pages {
                    return Err(CommandError::InvalidArgument(format!("Page must be less than maximum pages ({})", max_pages - 1)));
                }

                manager.message(format!("Miners (total {}) page {}/{}:", miners.len(), page, max_pages));
                for miner in miners.values().skip((page - 1) * ELEMENTS_PER_PAGE).take(ELEMENTS_PER_PAGE) {
                    manager.message(format!("- {}", miner));
                }
            },
            None => {
                manager.message("No miners running!");
            }
        },
        None => {
            manager.message("No RPC server running!");
        }
    };

    Ok(())
}

async fn list_rpc_connections<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let page = if arguments.has_argument("page") {
        arguments.get_value("page")?.to_number()? as usize
    } else {
        1
    };

    if page == 0 {
        return Err(CommandError::InvalidArgument("Page must be greater than 0".to_string()));
    }

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_rpc().read().await.as_ref() {
        Some(rpc) => {
            let sessions = rpc.get_websocket().get_sessions().read().await;
            if sessions.is_empty() {
                manager.message("No RPC connections");
                return Ok(());
            }

            let mut ip_sessions = HashMap::<String, (usize, HashSet<String>, HashSet<String>)>::new();
            for session in sessions.iter() {
                let (count, referers, user_agents) = ip_sessions
                    .entry(session.get_ip_addr().to_string())
                    .or_insert_with(|| (0, HashSet::new(), HashSet::new()));
                *count += 1;

                if let Some(referer) = session.get_request().headers().get("referer")
                    .and_then(|value| value.to_str().ok())
                {
                    referers.insert(referer.to_owned());
                }

                if let Some(user_agent) = session.get_request().headers().get("user-agent")
                    .and_then(|value| value.to_str().ok())
                {
                    user_agents.insert(user_agent.to_owned());
                }
            }

            let mut ips: Vec<(String, (usize, HashSet<String>, HashSet<String>))> = ip_sessions.into_iter().collect();
            ips.sort_by(|(left, _), (right, _)| left.cmp(right));

            let mut max_pages = ips.len() / RPC_CONNECTIONS_PER_PAGE;
            if ips.len() % RPC_CONNECTIONS_PER_PAGE != 0 {
                max_pages += 1;
            }

            if page > max_pages {
                return Err(CommandError::InvalidArgument(format!("Page must be less than maximum pages ({})", max_pages)));
            }

            manager.message(format!("RPC connections (total {}) page {}/{}:", sessions.len(), page, max_pages));
            for (ip, (count, referers, user_agents)) in ips.iter().skip((page - 1) * RPC_CONNECTIONS_PER_PAGE).take(RPC_CONNECTIONS_PER_PAGE) {
                let mut referers: Vec<&str> = referers.iter().map(String::as_str).collect();
                referers.sort_unstable();
                let mut user_agents: Vec<&str> = user_agents.iter().map(String::as_str).collect();
                user_agents.sort_unstable();

                let referer = if referers.is_empty() {
                    String::new()
                } else {
                    format!(", referer: {}", referers.join(", "))
                };
                let user_agent = if user_agents.is_empty() {
                    String::new()
                } else {
                    format!(", user-agent: {}", user_agents.join(", "))
                };

                manager.message(format!("- {} ({} session{}){}{}", ip, count, if *count == 1 { "" } else { "s" }, referer, user_agent));
            }
        },
        None => {
            manager.message("No RPC server running!");
        }
    };

    Ok(())
}

async fn list_peers<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let page = if arguments.has_argument("page") {
        arguments.get_value("page")?.to_number()? as usize
    } else {
        1
    };

    if page == 0 {
        return Err(CommandError::InvalidArgument("Page must be greater than 0".to_string()));
    }

    let context: std::sync::MutexGuard<Context> = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            let peer_list = p2p.get_peer_list();
            let peers = peer_list.get_peers().read().await;
            if peers.is_empty() {
                manager.message("No peers connected");
                return Ok(());
            }

            let mut max_pages = peers.len() / ELEMENTS_PER_PAGE;
            if peers.len() % ELEMENTS_PER_PAGE != 0 {
                max_pages += 1;
            }

            if page > max_pages {
                return Err(CommandError::InvalidArgument(format!("Page must be less than maximum pages ({})", max_pages - 1)));
            }

            manager.message(format!("Peers (total {}) page {}/{}:", peers.len(), page, max_pages));
            for peer in peers.values().skip((page - 1) * ELEMENTS_PER_PAGE).take(ELEMENTS_PER_PAGE) {
                manager.message(format!("{}", peer));
            }
        },
        None => {
            manager.message("No P2p server running!");
        }
    };
    Ok(())
}

async fn list_assets<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let page = if arguments.has_argument("page") {
        arguments.get_value("page")?.to_number()? as usize
    } else {
        1
    };

    if page == 0 {
        return Err(CommandError::InvalidArgument("Page must be greater than 0".to_string()));
    }

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let assets = storage.get_assets().await
        .context("Error while fetching assets")?
        .collect::<Result<Vec<_>, _>>()
        .context("Error while retrieving assets")?;

    if assets.is_empty() {
        manager.message("No assets registered");
        return Ok(());
    }

    let mut max_pages = assets.len() / ELEMENTS_PER_PAGE;
    if assets.len() % ELEMENTS_PER_PAGE != 0 {
        max_pages += 1;
    }

    if page > max_pages {
        return Err(CommandError::InvalidArgument(format!("Page must be less than maximum pages ({})", max_pages - 1)));
    }

    manager.message(format!("Registered assets (total {}) page {}/{}:", assets.len(), page, max_pages));
    for asset in assets.iter().skip((page - 1) * ELEMENTS_PER_PAGE).take(ELEMENTS_PER_PAGE) {
        manager.message(format!("- {}", asset));
    }
    Ok(())
}

async fn show_stored_peerlist<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let page = if arguments.has_argument("page") {
        arguments.get_value("page")?.to_number()? as usize
    } else {
        1
    };

    if page == 0 {
        return Err(CommandError::InvalidArgument("Page must be greater than 0".to_string()));
    }

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            let peer_list = p2p.get_peer_list();
            let peerlist: Vec<_> = peer_list.get_peerlist_entries().collect::<Result<Vec<_>, _>>().context("Error while retrieving stored peerlist")?;
            if peerlist.is_empty() {
                manager.message("No peers stored");
                return Ok(());
            }

            let mut max_pages = peerlist.len() / ELEMENTS_PER_PAGE;
            if peerlist.len() % ELEMENTS_PER_PAGE != 0 {
                max_pages += 1;
            }

            if page > max_pages {
                return Err(CommandError::InvalidArgument(format!("Page must be less than maximum pages ({})", max_pages - 1)));
            }

            manager.message(format!("Stored peerlist (total {}) page {}/{}:", peerlist.len(), page, max_pages));
            for (ip, state) in peerlist.iter().skip((page - 1) * ELEMENTS_PER_PAGE).take(ELEMENTS_PER_PAGE) {
                manager.message(format!("- {:15} | {}", ip, state));
            }
        },
        None => {
            manager.message("No P2p server running!");
        }
    };

    Ok(())
}

async fn show_account<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let prompt = manager.get_prompt();
    // read address
    let str_address = prompt.read_input(
        prompt.colorize_string(Color::Green, "Address: "),
        false
    ).await.context("Error while reading address")?;
    let address = Address::from_string(&str_address).context("Invalid address")?;

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;

    let chain_cache = storage.chain_cache().await;

    if !storage.account_exists(address.get_public_key(), chain_cache.topoheight).await.context("Error while checking account existence")? {
        manager.message(format!("Account {} does not exist", address));
    }
    
    manager.message(format!("Account {}:", address));
    let registration_topoheight = storage.get_account_registration_topoheight(address.get_public_key()).await
        .context("Error while retrieving account registration topoheight")?;
    manager.message(format!("- Registration topoheight: {}", registration_topoheight));

    let (_, nonce) = storage.get_last_nonce(address.get_public_key()).await
        .context("Error while retrieving last nonce")?;
    manager.message(format!("- Last nonce: {}", nonce.get_nonce()));

    // Show all assets with balance for the account
    let assets = storage.get_assets_for(address.get_public_key()).await
        .context("Error while retrieving account assets")?;
    manager.message("- Assets:");
    for asset in assets {
        let asset = asset.context("Error on account asset")?;
        manager.message(format!("  - {}", asset));
    }

    Ok(())
}

async fn show_balance<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let prompt = manager.get_prompt();
    // read address
    let str_address = prompt.read_input(
        prompt.colorize_string(Color::Green, "Address: "),
        false
    ).await.context("Error while reading address")?;
    let address = Address::from_string(&str_address).context("Invalid address")?;

    // Read asset
    let asset = prompt.read_hash(
        prompt.colorize_string(Color::Green, "Asset (default XELIS): ")
    ).await.ok();

    let asset = asset.unwrap_or(XELIS_ASSET);

    let mut history = if arguments.has_argument("history") {
        let value = arguments.get_value("history")?.to_number()?;
        if value == 0 {
            return Err(CommandError::InvalidArgument("history must be a positive number".into()));
        }
        value
    } else {
        1
    };

    let key = address.to_public_key();
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    if !storage.has_balance_for(&key, &asset).await.context("Error while checking if address has balance")? {
        manager.message("No balance found for address");
        return Ok(());
    }

    let (mut topo, mut version) = storage.get_last_balance(&key, &asset).await.context("Error while retrieving last balance")?;
    loop {
        history -= 1;
        manager.message(format!("Version at topoheight {}: {}", topo, version));

        if history == 0 || topo == 0 {
            break;
        }

        if let Some(previous) = version.get_previous_topoheight() {
            version = storage.get_balance_at_exact_topoheight(&key, &asset, previous).await.context("Error while retrieving history balance")?;
            topo = previous;
        } else {
            break;
        }
    }

    Ok(())
}

async fn export_account_txs<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let prompt = manager.get_prompt();
    let str_address = if arguments.has_argument("address") {
        arguments.get_value("address")?.to_string_value()?
    } else {
        prompt.read_input(
            prompt.colorize_string(Color::Green, "Address: "),
            false
        ).await.context("Error while reading address")?
    };
    let address = Address::from_string(&str_address).context("Invalid address")?;

    let output = if arguments.has_argument("output") {
        arguments.get_value("output")?.to_string_value()?
    } else {
        prompt.read_input("CSV output path: ", false).await
            .context("Error while reading output path")?
    };

    let key = address.to_public_key();
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;

    if !storage.has_nonce(&key).await.context("Error while checking account nonce")? {
        manager.message("No transaction found for address");
        return Ok(());
    }

    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    let (mut topoheight, mut nonce) = storage.get_last_nonce(&key).await
        .context("Error while retrieving last nonce")?;

    loop {
        let (_, header) = storage.get_block_header_at_topoheight(topoheight).await
            .context("Error while retrieving block at nonce topoheight")?;

        for tx_hash in header.get_transactions() {
            if !seen.insert(tx_hash.clone()) {
                continue;
            }

            let tx = storage.get_transaction(tx_hash).await
                .context("Error while retrieving transaction")?;
            if tx.get_source() == &key {
                rows.push((topoheight, tx_hash.clone(), transaction_type_name(tx.get_data())));
            }
        }

        if let Some(previous) = nonce.get_previous_topoheight() {
            nonce = storage.get_nonce_at_exact_topoheight(&key, previous).await
                .context("Error while retrieving nonce history")?;
            topoheight = previous;
        } else {
            break;
        }
    }

    rows.sort_by_key(|(topoheight, _, _)| *topoheight);

    let mut file = File::create(&output)
        .context("Error while creating CSV file")?;
    file.write_all(b"topoheight,hash,type\n")
        .context("Error while writing CSV header")?;
    for (topoheight, hash, tx_type) in rows.iter() {
        writeln!(file, "{},{},{}", topoheight, hash, tx_type)
            .context("Error while writing CSV row")?;
    }
    file.flush()
        .context("Error while flushing CSV file")?;

    manager.message(format!("Exported {} transactions to {}", rows.len(), output));

    Ok(())
}

fn transaction_type_name(tx_type: &TransactionType) -> &'static str {
    match tx_type {
        TransactionType::Transfers(_) => "transfers",
        TransactionType::Burn(_) => "burn",
        TransactionType::MultiSig(_) => "multisig",
        TransactionType::InvokeContract(_) => "invoke_contract",
        TransactionType::DeployContract(_) => "deploy_contract",
        TransactionType::Blob(_) => "blob",
    }
}

async fn show_multisig<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let prompt = manager.get_prompt();
    // read address
    let str_address = prompt.read_input(
        prompt.colorize_string(Color::Green, "Address: "),
        false
    ).await.context("Error while reading address")?;
    let address = Address::from_string(&str_address)
        .context("Invalid address")?;

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let (topoheight, multisig) = storage.get_last_multisig(address.get_public_key()).await
        .context("Error while retrieving multisig")?;

    let mut version = Some(multisig);
    while let Some(multisig) = version.take() {
        manager.message(format!("Multisig at topoheight {}:", topoheight));
        if let Some(multisig) = multisig.get() {
            manager.message(format!("- Participants: {}", multisig.participants.len()));
            for owner in multisig.participants.iter() {
                manager.message(format!("  - {}", owner.as_address(blockchain.get_network().is_mainnet())));
            }
    
            manager.message(format!("- Threshold: {}", multisig.threshold));
        }

        if let Some(previous) = multisig.get_previous_topoheight() {
            version = Some(storage.get_multisig_at_topoheight_for(address.get_public_key(), previous).await
                .context("Error while retrieving history multisig")?);
        }
    }

    Ok(())
}

async fn print_block<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let hash = arguments.get_value("hash")?.to_hash()?;
    let response = get_block_response_for_hash(blockchain, &storage, &hash, false).await.context("Error while building block response")?;
    let json = serde_json::to_string_pretty(&response).context("Error while serializing")?;

    manager.message(json);

    Ok(())
}

async fn dump_tx<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let hash = arguments.get_value("hash")?.to_hash()?;
    let tx = storage.get_transaction(&hash).await.context("Error while retrieving transaction")?;
    let hex = tx.to_hex()?;
    manager.message(format!("TX: {}", hex));

    Ok(())
}

async fn dump_block<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let hash = arguments.get_value("hash")?.to_hash()?;
    let block = storage.get_block_by_hash(&hash).await.context("Error while retrieving block")?;
    let hex = block.to_hex()?;
    manager.message(format!("Block: {}", hex));

    Ok(())
}

async fn top_block<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let hash = blockchain.get_top_block_hash_for_storage(&storage).await.context("Error on top block hash")?;
    let response = get_block_response_for_hash(blockchain, &storage, &hash, false).await.context("Error while building block response")?;
    let json = serde_json::to_string_pretty(&response).context("Error while serializing")?;

    manager.message(json);

    Ok(())
}

async fn pop_blocks<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let amount = arguments.get_value("amount")?.to_number()?;
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    if amount == 0 || amount >= blockchain.get_topo_height().await {
        return Err(anyhow::anyhow!("Invalid amount of blocks to pop").into());
    }

    info!("Trying to pop {} blocks from chain...", amount);
    let (topoheight, txs) = blockchain.rewind_chain(amount, false).await.context("Error while rewinding chain")?;
    info!("Chain as been rewinded until topoheight {}, {} rewinded txs", topoheight, txs.len());

    Ok(())
}

async fn clear_mempool<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    info!("Clearing mempool...");
    let mut mempool = blockchain.get_mempool().write().await;
    mempool.clear();
    info!("Mempool cleared");

    Ok(())
}

async fn list_scheduled_executions<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let topoheight = arguments.get_value("topoheight")?.to_number()?;
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let (block_hash, header) = storage.get_block_header_at_topoheight(topoheight).await
        .context("Error while retrieving block header at topoheight")?;

    let mut callers = VecDeque::new();
    for entry in storage.get_contract_scheduled_executions_at_topoheight(topoheight).await
        .context("Error while retrieving scheduled executions")?
    {
        let execution = entry.context("Error while reading scheduled execution")?;
        callers.push_back((execution.hash.as_ref().clone(), Some((execution.contract, execution.chunk_id, "topoheight"))));
    }

    // Executed transactions can schedule block-end calls. Only show the calls themselves.
    for hash in header.get_transactions() {
        if storage.is_tx_executed_in_block(hash, &block_hash).await
            .context("Error while checking transaction execution")?
        {
            callers.push_back((hash.clone(), None));
        }
    }

    let mut seen = HashSet::new();
    let mut count = 0;
    while let Some((hash, execution)) = callers.pop_front() {
        if !seen.insert(hash.clone()) || !storage.has_contract_logs_for_caller(&hash).await
            .context("Error while checking for contract logs")?
        {
            continue;
        }

        let logs = storage.get_contract_logs_for_caller(&hash).await
            .context("Error while retrieving contract logs")?;
        if let Some((contract, chunk_id, kind)) = &execution {
            count += 1;
            manager.message(format!("Execution {} ({}), contract {}, chunk {}", hash, kind, contract, chunk_id));
        }

        for log in logs {
            if execution.is_some() {
                manager.message(format!("  - {:?}", log));
            }

            // Block-end executions can themselves trigger more callbacks.
            if let ContractLog::ScheduledExecution { hash, contract, kind: ScheduledExecutionKindLog::BlockEnd { chunk_id, .. } } = log {
                callers.push_back((hash, Some((contract, chunk_id, "block end"))));
            }
        }
    }

    manager.message(format!("{} scheduled executions at topoheight {}", count, topoheight));
    Ok(())
}

async fn inspect_contract<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;
    let topoheight = storage.chain_cache().await.topoheight;

    let contract = if arguments.has_argument("contract") {
        arguments.get_value("contract")?.to_hash()?
    } else {
        manager.get_prompt()
            .read_hash("Contract: ").await
            .context("Error while reading contract address")?
    };

    let (topo, data) = storage.get_contract_at_maximum_topoheight_for(&contract, topoheight).await
        .context("Error while retrieving contract")?
        .context("No contract found")?;

    let module = match data.take() {
        Some(contract) => contract,
        None => {
            manager.message("Contract has been deleted");
            return Ok(());
        }
    };

    manager.message(format!("Contract {} deployed at topoheight {}", contract, topo));
    manager.message(format!("- Contract: {}", module.to_hex()?));
    manager.message(format!("- Bytecode size: {}", human_bytes(module.module.size() as f64)));
    manager.message(format!("- Version: {}", module.version));
    manager.message(format!("- Constructor: {}", module.module.hook_chunk_ids().contains_key(&HOOK_CONSTRUCTOR_ID)));

    let entries = module.module.chunks()
        .iter()
        .enumerate()
        .filter(|(_, chunk)| matches!(chunk.access, Access::Entry { .. }))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();

    manager.message(format!("- Callable functions (entry): {:?}", entries));
    let show_storage = if arguments.has_argument("show-storage") {
        true
    } else {
        manager.get_prompt()
            .read_valid_str_value("Show contract storage? (Y/N): ".to_owned(), &["y", "n"]).await?
            == "y"
    };

    if show_storage {
        manager.message(format!("- Contract storage:"));
    }

    let stream = storage.get_contract_data_entries_at_maximum_topoheight(&contract, topoheight).await
        .context("Error while retrieving contract data entries")?;

    let mut total_size = 0;
    let mut stream = stream.boxed();
    while let Some(res) = stream.next().await {
        let (key, Some(value)) = res.context("Error on contract data entry")? else {
            continue;
        };
        let key_size = key.size();
        total_size += key_size;
        let value_size = value.size();
        total_size += value_size;

        if show_storage {
            manager.message(format!("  - {} ({}): {} ({})", key, human_bytes(key_size as f64), value, human_bytes(value_size as f64)));
        }
    }

    manager.message(format!("Total storage size: {}", human_bytes(total_size as f64)));

    let disassemble = if arguments.has_argument("disassemble") {
        true
    } else {
        manager.get_prompt()
            .read_valid_str_value("Disassemble contract? (Y/N): ".to_owned(), &["y", "n"]).await?
            == "y"
    };

    if disassemble {
        let mut disassembler = Disassembler::new(&module.module);
        let dump = disassembler.disasemble().context("Error while disassembling contract")?;

        for (i, (instructions, access)) in dump.chunks.into_iter().enumerate() {
            manager.message(format!("Chunk {} #{}:", i, access));
            for instruction in instructions {
                manager.message(format!("  - {}", instruction));
            }
        }
    }

    Ok(())
}

async fn replay_tx<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;

    let hash = arguments.get_value("hash")?.to_hash()?;
    let tx = storage.get_transaction(&hash)
        .await.context("Error while retrieving transaction")?;

    manager.message(format!("Replaying transaction {}...", hash));
    let Some(executed_at) = storage.get_block_executor_for_tx(&hash).await
        .context("Error while retrieving transaction execution block")? else {
            manager.message("Transaction was not executed in any block");
            return Ok(());
        };

    let block = storage.get_block_by_hash(&executed_at).await
        .context("Error while retrieving execution block")?;

    let topoheight = storage.get_topo_height_for_hash(&executed_at)
        .await.context("Error while retrieving topoheight for block")?;

    let (required_base_fee, _) = blockchain.get_required_base_fee(&*storage, block.get_tips().iter()).await
        .context("Error while calculating required base fee")?;

    let base_height = blockdag::find_common_base_height(&*storage, block.get_tips(), block.get_version()).await
        .context("Error while finding common base for tx verification")?;

    let mut state = ApplicableChainState::new(
        &*storage,
        blockchain.get_contract_environments(),
        0,
        topoheight - 1,
        block.get_version(),
        &executed_at,
        &block,
        false, // weither it is side block or not, it is only used as an hint for future storage
        required_base_fee,
        base_height,
        blockchain.contracts_log_level(),
    );

    let tx = tx.as_arc();
    tx.apply_with_partial_verify(&hash, &mut state).await
        .context("Error while re executing transaction")?;

    if let Some(logs) = state.get_contract_logs_for_tx(&hash) {
        manager.message(format!("- Contract logs:"));
        for log in logs {
            manager.message(format!("  - {:?}", log));
        }
    }

    manager.message(format!("Transaction executed at block {}", executed_at));

    Ok(())
}

async fn snapshot_mode<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let mut storage = blockchain.get_storage().write().await;
    if storage.has_snapshot().await.context("checking has commit point")? {
        manager.message("Snapshot mode is already enabled, do you want to apply it?");
        let apply = manager.get_prompt()
            .ask_confirmation().await?;

        storage.end_snapshot(apply).await
            .context("End commit point")?;
    } else {
        manager.message("Starting snapshot mode...");
        storage.start_snapshot().await
            .context("Error on commit point")?;
        manager.message("Snapshot mode enabled");
    }

    Ok(())
}

async fn export_miner_rewards<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let start: u64 = arguments.get_value("start")?.to_number()?;
    let end: u64 = arguments.get_value("end")?.to_number()?;
    if start > end {
        manager.error("Start topoheight must be <= end topoheight");
        return Ok(())
    }

    let output_path = if arguments.has_argument("output") {
        arguments.get_value("output")?.to_string_value()?
    } else {
        format!("miner_rewards_{}_{}.csv", start, end)
    };

    manager.message(format!("Creating file {}...", output_path));
    let mut file = File::create(&output_path).context("Error while creating file")?;
    file.write(b"miner,reward_atomic,reward_xelis\n")
        .context("Error while writing header to file")?;

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let mainnet = blockchain.get_network().is_mainnet();
    let storage = blockchain.get_storage().read().await;
    let chain_cache = storage.chain_cache().await;

    if end > chain_cache.topoheight {
        manager.error(format!("End topoheight {} is above current topoheight {}", end, chain_cache.topoheight));
        return Ok(())
    }

    let mut rewards = HashMap::new();
    for topoheight in start..=end {
        let (_, header) = storage.get_block_header_at_topoheight(topoheight).await
            .with_context(|| format!("Error while retrieving block header at topoheight {topoheight}"))?;
        let metadata = storage.get_metadata_at_topoheight(topoheight).await
            .with_context(|| format!("Error while retrieving metadata at topoheight {topoheight}"))?;

        let (_, miner_reward) = get_block_rewards(header.get_height(), metadata.block_reward);

        let total = rewards.entry(header.get_miner().clone()).or_insert(0u64);
        *total = total.checked_add(miner_reward)
            .context("Miner reward sum overflow")?;
    }

    let mut rows: Vec<_> = rewards.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));

    for (miner, reward) in rows.iter() {
        file.write(format!("{},{},{}\n", miner.as_address(mainnet), reward, format_xelis(*reward)).as_bytes())
            .context("Error while writing miner reward row")?;
    }

    manager.message("Flushing file...");
    file.flush().context("Error while flushing file")?;
    manager.message(format!("Exported {} miners rewards from topoheight {} to {} into {}", rows.len(), start, end, output_path));

    Ok(())
}

async fn block_size_dataset<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let output_path: String = if arguments.has_argument("output") {
        arguments.get_value("output")?.to_string_value()?
    } else {
        "block_size_dataset.csv".to_string()
    };

    manager.message(format!("Creating file {}...", output_path));
    let mut file = File::create(&output_path).context("Error while creating file")?;
    file.write(b"topoheight,block_size,block_size_ema,base_fee\n")
        .context("Error while writing header to file")?;

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;

    manager.message("Creating block size dataset...");
    let storage = blockchain.get_storage().read().await;
    let chain_cache = storage.chain_cache().await;

    for topoheight in (0..=chain_cache.topoheight).rev() {
        let hash_at_topo = storage.get_hash_at_topo_height(topoheight).await
            .context("Fetching hash at topo")?;
        let tips = storage.get_past_blocks_for_block_hash(&hash_at_topo).await
            .context("Fetching past blocks")?;
        let block_size = storage.get_block_size(&hash_at_topo).await
            .context("Fetching block size")?;
        let (base_fee, _) = blockchain.get_required_base_fee(&*storage, tips.iter()).await
            .context("Calculating base fee")?;
        let block_size_ema = storage.get_block_size_ema(&hash_at_topo).await
            .context("Fetching new block size ema")?;

        // Write to file
        file.write(format!("{},{},{},{}\n", topoheight, block_size, block_size_ema, base_fee).as_bytes())
            .context("Error while writing to file")?;
    }

    manager.message("Flushing file...");
    file.flush().context("Error while flushing file")?;
    manager.message(format!("Dataset written to {}", output_path));

    Ok(())
}

async fn circulating_supply_dataset<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let output_path = if arguments.has_argument("output") {
        arguments.get_value("output")?.to_string_value()?
    } else {
        "circulating_supply_dataset.csv".to_string()
    };

    let asset = if arguments.has_argument("asset") {
        arguments.get_value("asset")?.to_hash()?
    } else {
        XELIS_ASSET
    };

    manager.message(format!("Creating file {}...", output_path));
    let mut file = File::create(&output_path).context("Error while creating file")?;
    file.write(b"topoheight,circulating_supply\n")
        .context("Error while writing header to file")?;

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;

    manager.message("Creating circulating supply dataset...");
    let storage = blockchain.get_storage().read().await;
    let chain_cache = storage.chain_cache().await;

    let mut prev_topo = Some(chain_cache.topoheight);

    while let Some(topo) = prev_topo.take() {
        let version = storage.get_circulating_supply_for_asset_at_exact_topoheight(&asset, topo).await
                .context("Error while retrieving circulating supply")?;

        // Write to file
        file.write(format!("{},{}\n", topo, version.get()).as_bytes())
            .context("Error while writing to file")?;

        prev_topo = version.get_previous_topoheight();
    }

    manager.message("Flushing file...");
    file.flush().context("Error while flushing file")?;
    manager.message(format!("Dataset written to {}", output_path));

    Ok(())
}

// add manually a TX in mempool
async fn add_tx<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let hex = arguments.get_value("hex")?.to_string_value()?;
    let broadcast = if arguments.has_argument("broadcast") {
        arguments.get_value("broadcast")?.to_bool()?
    } else {
        true
    };

    let tx = Transaction::from_hex(&hex).context("Error while decoding tx in hexadecimal format")?;
    let hash = tx.hash();
    manager.message(format!("Adding TX {} to mempool...", hash));

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    blockchain.add_tx_to_mempool(tx, broadcast).await.context("Error while adding TX to mempool")?;
    manager.message("TX has been added to mempool");
    Ok(())
}

async fn prune_chain<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let topoheight = arguments.get_value("topoheight")?.to_number()?;
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    manager.message(format!("Pruning chain until maximum topoheight {}", topoheight));
    let pruned_topoheight = match blockchain.prune_until_topoheight(topoheight).await {
        Ok(topoheight) => topoheight,
        Err(e) => {
            manager.error(format!("Error while pruning chain: {}", e));
            return Ok(());
        }
    };
    manager.message(format!("Chain has been pruned until topoheight {}", pruned_topoheight));
    Ok(())
}

async fn status<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;

    debug!("Retrieving blockchain status");


    debug!("Retrieving blockchain info from storage");
    let storage = blockchain.get_storage().read().await;
    debug!("storage read lock acquired");
    let chain_cache = storage.chain_cache().await;

    let height = chain_cache.height;
    let topoheight = chain_cache.topoheight;
    let stableheight = chain_cache.stable_height;
    let stable_topoheight = chain_cache.stable_topoheight;
    let difficulty = chain_cache.difficulty;
    let tips = &chain_cache.tips;

    let top_block_hash = blockchain.get_top_block_hash_for_storage(&storage).await
        .context("Error while retrieving top block hash")?;
    let avg_block_time = blockchain.get_average_block_time::<S>(&storage).await
        .context("Error while retrieving average block time")?;
    let total_block_time = blockchain.get_average_block_time_n::<S>(&storage, topoheight).await
        .context("Error while retrieving total block time")?;
    let avg_block_size = blockchain.get_average_block_size::<S>(&storage).await
        .context("Error while retrieving average block size")?;
    let (required_base_fee, ema_block_size) = blockchain.get_required_base_fee::<S>(&storage, tips.iter()).await
        .context("Error while calculating required base fee")?;
    let emitted_supply = storage.get_emitted_supply_at_topo_height(topoheight).await
        .context("Error while retrieving supply")?;
    let circulating_supply = storage.get_circulating_supply_for_asset_at_maximum_topoheight(&XELIS_ASSET, topoheight).await
        .context("Error while retrieving circulating supply")?
        .map(|(_, v)| v.take())
        .unwrap_or(0);
    let accounts_count = storage.count_accounts().await
        .context("Error while counting accounts")?;
    let transactions_count = storage.count_transactions().await
        .context("Error while counting transactions")?;
    let blocks_count = storage.count_blocks().await
        .context("Error while counting blocks")?;
    let assets = storage.count_assets().await
        .context("Error while counting assets")?;
    let contracts = storage.count_contracts().await
        .context("Error while counting contracts")?;
    let pruned_topoheight = storage.get_pruned_topoheight().await
        .context("Error while retrieving pruned topoheight")?;
    let snapshot = storage.has_snapshot().await
        .context("Error while checking snapshot")?;
    let version = get_version_at_height(blockchain.get_network(), height);
    let block_time_target = get_block_time_target_for_version(version);
    let size_on_disk = storage.get_size_on_disk().await
        .context("Error while retrieving size on disk")?;

    let burned_supply = emitted_supply.checked_sub(circulating_supply)
        .context("Circulating supply exceeds emitted supply")?;

    manager.message(format!("Height: {}", height));
    manager.message(format!("Stable Height: {}", stableheight));
    manager.message(format!("Stable Topo Height: {}", stable_topoheight));
    manager.message(format!("Topo Height: {}", topoheight));
    manager.message(format!("Difficulty: {}", format_difficulty(difficulty)));
    manager.message(format!("Network Hashrate: {}", format_hashrate((difficulty * MILLIS_PER_SECOND / block_time_target).into())));
    manager.message(format!("Top block hash: {}", top_block_hash));
    manager.message(format!("Block Size EMA: {}", human_bytes(ema_block_size as f64)));
    manager.message(format!("Average Block Size: {}", human_bytes(avg_block_size as f64)));
    manager.message(format!("Average Block Time: {:.2}s", avg_block_time as f64 / MILLIS_PER_SECOND as f64));
    manager.message(format!("Total Block Time: {:.2}s", total_block_time as f64 / MILLIS_PER_SECOND as f64));
    manager.message(format!("Target Block Time: {:.2}s", block_time_target as f64 / MILLIS_PER_SECOND as f64));
    manager.message(format!("Required base fee: {} XELIS / min: {} XELIS", format_xelis(required_base_fee), format_xelis(FEE_PER_KB)));
    manager.message(format!("Emitted Supply: {} XELIS", format_xelis(emitted_supply)));
    manager.message(format!("Burned Supply: {} XELIS", format_xelis(burned_supply)));
    manager.message(format!("Circulating Supply: {} XELIS", format_xelis(circulating_supply)));
    manager.message(format!("Current Block Reward: {} XELIS", format_xelis(get_block_reward(emitted_supply, block_time_target))));
    manager.message(format!("Accounts/Transactions/Blocks/Assets/Contracts: {}/{}/{}/{}/{}", accounts_count, transactions_count, blocks_count, assets, contracts));
    manager.message(format!("Block Version: {}", version));
    manager.message(format!("POW Algorithm: {}", get_pow_algorithm_for_version(version)));
    manager.message(format!("Snapshot: {}", snapshot));
    manager.message(format!("Size on Disk: {}", human_bytes(size_on_disk as f64)));

    manager.message(format!("Tips ({}):", tips.len()));
    for entry in tips.entries() {
        manager.message(format!("- {} ({})", entry.hash, format_difficulty(entry.cumulative_difficulty)));
    }

    if let Some(pruned_topoheight) = pruned_topoheight {
        manager.message(format!("Chain is pruned until topoheight {}", pruned_topoheight));
    } else {
        manager.message("Chain is in full mode");
    }

    let elapsed_seconds = manager.running_since().as_secs();
    let elapsed = format_duration(Duration::from_secs(elapsed_seconds)).to_string();
    manager.message(format!("Uptime: {}", elapsed));
    manager.message(format!("Running on version {}", VERSION));
    Ok(())
}

async fn clear_rpc_connections<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_rpc().read().await.as_ref() {
        Some(rpc) => match rpc.get_websocket().clear_connections().await {
            Ok(_) => {
                manager.message("All RPC connections cleared");
            },
            Err(e) => {
                manager.error(format!("Error while clearing RPC connections: {}", e));
            }
        },
        None => {
            manager.error("RPC is not enabled");
        }
    };

    Ok(())
}

async fn clear_miners_connections<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_rpc().read().await.as_ref().and_then(|rpc| rpc.getwork_server().as_ref()) {
        Some(getwork) => match getwork.clear_connections().await {
            Ok(_) => {
                manager.message("All GetWork connections cleared");
            },
            Err(e) => {
                manager.error(format!("Error while clearing GetWork connections: {}", e));
            }
        },
        None => {
            manager.error("GetWork is not enabled");
        }
    };

    Ok(())
}

async fn clear_p2p_connections<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            p2p.clear_connections().await;
            manager.message("All P2P connections cleared");
        },
        None => {
            manager.error("P2P is not enabled");
        }
    };

    Ok(())
}

async fn clear_p2p_peerlist<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            let peerlist = p2p.get_peer_list();
            peerlist.clear_peerlist().await.context("Error while clearing peerlist")?;
            manager.message("P2P peerlist cleared");
        },
        None => {
            manager.error("P2P is not enabled");
        }
    };

    Ok(())
}

async fn clear_caches<S: Storage>(manager: &CommandManager, _: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let mut storage = blockchain.get_storage().write().await;

    storage.clear_objects_cache().await.context("Error while clearing caches")?;
    manager.message("Caches cleared");
    Ok(())
}

async fn blacklist<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            if arguments.has_argument("ip") {
                let address: IpAddr = arguments.get_value("ip")?.to_string_value()?.parse().context("Error while parsing socket address")?;
                let peer_list = p2p.get_peer_list();
                if peer_list.is_blacklisted(&address).await.context("Error while checking if peer is blacklisted")? {
                    peer_list.set_graylist_for_peer(&address).await.context("Error while setting graylist")?;
                    manager.message(format!("Peer {} is not blacklisted anymore", address));
                } else {
                    peer_list.blacklist_address(&address).await.context("Error while blacklisting peer")?;
                    manager.message(format!("Peer {} has been blacklisted", address));
                }
            } else {
                let peer_list = p2p.get_peer_list();
                let blacklist = peer_list.get_blacklist().context("Error while retrieving blacklist")?;
                manager.message(format!("Current blacklist ({}):", blacklist.len()));
                for (ip, peer) in blacklist {
                    manager.message(format!("- {}: {}", ip, peer));
                }
            }
        },
        None => {
            manager.error("P2P is not enabled");
        }
    };

    Ok(())
}

async fn whitelist<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            if arguments.has_argument("ip") {
                let address: IpAddr = arguments.get_value("ip")?.to_string_value()?.parse().context("Error while parsing socket address")?;
                let peer_list = p2p.get_peer_list();
                if peer_list.is_whitelisted(&address).await.context("Error while checking if peer is whitelisted")? {
                    peer_list.set_graylist_for_peer(&address).await.context("Error while setting graylist")?;
                    manager.message(format!("Peer {} is not whitelisted anymore", address));
                } else {
                    peer_list.whitelist_address(&address).await.context("Error while whitelisting peer")?;
                    manager.message(format!("Peer {} has been whitelisted", address));
                }
            } else {
                let peer_list = p2p.get_peer_list();
                let whitelist = peer_list.get_whitelist().context("Error while retrieving whitelist")?;
                manager.message(format!("Current whitelist ({}):", whitelist.len()));
                for (ip, peer) in whitelist {
                    manager.message(format!("- {}: {}", ip, peer));
                }
            }
        },
        None => {
            manager.error("P2P is not enabled");
        }
    };

    Ok(())
}

// Create a dataset from chain with solve time and difficulty at each block
async fn difficulty_dataset<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let output_path = if arguments.has_argument("output") {
        arguments.get_value("output")?.to_string_value()?
    } else {
        "difficulty_dataset.csv".to_string()
    };

    manager.message(format!("Creating file {}...", output_path));
    let mut file = File::create(&output_path).context("Error while creating file")?;
    file.write(b"topoheight,height,solve_time_ms,difficulty,hashrate,timestamp\n")
        .context("Error while writing header to file")?;

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;

    manager.message("Creating difficulty dataset...");
    let topoheight = blockchain.get_topo_height().await;
    for topoheight in 0..=topoheight {
        // Retrieve block hash and header
        let (solve_time, height, difficulty, version, timestamp) = {
            let storage = blockchain.get_storage().read().await;
            let (hash, header) = storage.get_block_header_at_topoheight(topoheight).await
                .context("Error while retrieving hash at topo")?;

            let difficulty = storage.get_difficulty_for_block_hash(&hash).await
                .context("Error while retrieving difficulty")?;

            let solve_time = if topoheight == 0 {
                0
            } else {
        
                // Retrieve best tip timestamp
                let (_, tip_timestamp) = blockdag::find_newest_tip_by_timestamp::<S, _>(&storage, header.get_tips().iter()).await
                    .context("Error while finding best tip")?;
                let solve_time = header.get_timestamp() - tip_timestamp;
        
                solve_time
            };

            (solve_time, header.get_height(), difficulty, header.get_version(), header.get_timestamp())
        };

        let block_time_target = get_block_time_target_for_version(version);
        let hashrate = format_hashrate((difficulty / (block_time_target / MILLIS_PER_SECOND)).into());

        // Write to file
        file.write(format!("{},{},{},{},{},{}\n", topoheight, height, solve_time, difficulty, hashrate, timestamp).as_bytes())
            .context("Error while writing to file")?;
    }

    manager.message("Flushing file...");
    file.flush().context("Error while flushing file")?;
    manager.message(format!("Dataset written to {}", output_path));

    Ok(())
}

// Mine a block
async fn mine_block<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let address = if arguments.has_argument("address") {
        arguments.get_value("address")?.to_string_value()?
    } else {
        manager.get_prompt()
        .read("Address: ").await
        .context("Error while reading address")?
    };

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;

    let address = if address.is_empty() {
        Address::new(blockchain.get_network().is_mainnet(), Default::default(), DEV_PUBLIC_KEY.clone())
    } else {
        Address::from_string(&address).context("Invalid address")?
    };

    let count = if arguments.has_argument("count") {
        arguments.get_value("count")?.to_number()?
    } else {
        1
    };

    // Prevent trying to mine a block on mainnet through this as it will keep busy the node for nothing
    if *blockchain.get_network() == Network::Mainnet {
        manager.error("This command is not allowed on mainnet");
        return Ok(())
    }

    let prompt = manager.get_prompt();
    manager.message(format!("Mining can take a while, are you sure you want to mine {} block(s)?", count));
    if !prompt.ask_confirmation().await.context("Error while asking confirmation")? {
        return Ok(())
    }

    manager.message(format!("Mining {} block(s)...", count));
    for _ in 0..count {
        let block = blockchain.mine_block(address.get_public_key()).await.context("Error while mining block")?;
        let block_hash = block.hash();
        manager.message(format!("Block mined: {}", block_hash));

        blockchain.add_new_block(block, PreVerifyBlock::Hash(Immutable::Owned(block_hash)), BroadcastOption::All, true).await
            .context("Error while adding block to chain")?;
    }
    Ok(())
}

async fn add_peer<S: Storage>(manager: &CommandManager, mut args: ArgumentManager) -> Result<(), CommandError> {
    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    match blockchain.get_p2p().read().await.as_ref() {
        Some(p2p) => {
            let addr: SocketAddr = args.get_value("address")?
                .to_string_value()?
                .parse()
                .context("Error while parsing socket address")?;

            manager.message(format!("Trying to connect to peer {}", addr));
            p2p.try_to_connect_to_peer(addr, false).await
                .context("Failed to connect to peer")?;
        },
        None => {
            manager.error("P2P is not enabled");
        }
    };

    Ok(())
}

async fn block_time<S: Storage>(manager: &CommandManager, mut arguments: ArgumentManager) -> Result<(), CommandError> {
    let count = if arguments.has_argument("count") {
        arguments.get_value("count")?.to_number()?
    } else {
        manager.get_prompt()
            .read("Number of blocks to calculate average time: ").await?
    };

    let context = manager.get_context().lock()?;
    let blockchain: &Arc<Blockchain<S>> = context.get()?;
    let storage = blockchain.get_storage().read().await;

    let block_time = blockchain.get_average_block_time_n(&*storage, count).await
        .context("Error while calculating average block time")?;

    manager.message(format!("Average block time for last {} blocks: {:.2}s", count, block_time as f64 / MILLIS_PER_SECOND as f64));

    Ok(())
}
