use std::borrow::Cow;

use indexmap::{IndexMap, IndexSet};
use xelis_common::{
    api::wallet::{
        EntryType as RPCEntryType,
        TransactionEntry as RPCTransactionEntry,
        TransferIn as RPCTransferIn,
        TransferOut as RPCTransferOut,
        DeployInvoke as RPCDeployInvoke,
    },
    config::XELIS_ASSET,
    crypto::{
        Hash,
        PublicKey
    },
    serializer::{
        DecodeError,
        Error as SerializationError,
        Readable,
        Reader,
        ReaderError,
        Serializer,
        Writable,
        Writer,
    },
    time::TimestampMillis,
    transaction::extra_data::{PlaintextExtraData, PlaintextFlag},
    utils::{
        format_coin,
        format_xelis
    }
};
use anyhow::Result;
use crate::storage::EncryptedStorage;

#[derive(Debug, Clone)]
pub struct TransferOut {
    // Destination key
    destination: PublicKey,
    // Asset used
    asset: Hash,
    // Amount spent
    amount: u64,
    // Extra data with good format
    extra_data: Option<PlaintextExtraData>
}

#[derive(Debug, Clone)]
pub struct TransferIn {
    // Asset used
    asset: Hash,
    // Amount spent
    amount: u64,
    // Extra data with good format
    extra_data: Option<PlaintextExtraData>
}

impl TransferOut {
    pub fn new(destination: PublicKey, asset: Hash, amount: u64, extra_data: Option<PlaintextExtraData>) -> Self {
        Self {
            destination,
            asset,
            amount,
            extra_data
        }
    }

    pub fn get_destination(&self) -> &PublicKey {
        &self.destination
    }

    pub fn get_asset(&self) -> &Hash {
        &self.asset
    }

    pub fn get_amount(&self) -> u64 {
        self.amount
    }

    pub fn get_extra_data(&self) -> &Option<PlaintextExtraData> {
        &self.extra_data
    }
}


impl TransferIn {
    pub fn new(asset: Hash, amount: u64, extra_data: Option<PlaintextExtraData>) -> Self {
        Self {
            asset,
            amount,
            extra_data
        }
    }

    pub fn get_asset(&self) -> &Hash {
        &self.asset
    }

    pub fn get_amount(&self) -> u64 {
        self.amount
    }

    pub fn get_extra_data(&self) -> &Option<PlaintextExtraData> {
        &self.extra_data
    }
}

impl Serializer for TransferOut {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let destination = PublicKey::read(reader)?;
            let asset = Hash::read(reader)?;
            let amount = u64::read(reader)?;

            let extra_data = Option::read(reader)?;

            Ok(Self {
                destination,
                asset,
                amount,
                extra_data
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.destination.write(writer)?;
            self.asset.write(writer)?;
            self.amount.write(writer)?;

            self.extra_data.write(writer)
        })
    }

    fn size(&self) -> usize {
        self.destination.size() + self.asset.size() + self.amount.size() + self.extra_data.size()
    }
}

impl Serializer for TransferIn {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let asset = Hash::read(reader)?;
            let amount = u64::read(reader)?;

            let extra_data = Option::read(reader)?;

            Ok(Self {
                asset,
                amount,
                extra_data
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.asset.write(writer)?;
            self.amount.write(writer)?;
            self.extra_data.write(writer)
        })
    }

    fn size(&self) -> usize {
        self.asset.size() + self.amount.size() + self.extra_data.size()
    }
}

#[derive(Debug, Clone)]
pub struct DeployInvoke {
    // Additionnal fees to pay
    // This is the maximum of gas that can be used by the contract
    // If a contract uses more gas than this value, the transaction
    // is still accepted by nodes but the contract execution is stopped
    pub max_gas: u64,
    // Assets deposited with this call
    pub deposits: IndexMap<Hash, u64>,
}

impl Serializer for DeployInvoke {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let max_gas = u64::read(reader)?;
            let deposits_size = u8::read(reader)? as usize;
            let mut deposits = IndexMap::new();
            for _ in 0..deposits_size {
                let asset = Hash::read(reader)?;
                let amount = u64::read(reader)?;
                deposits.insert(asset, amount);
            }


            Ok(Self {
                max_gas,
                deposits,
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.max_gas.write(writer)?;
            (self.deposits.len() as u8).write(writer)?;
            for (asset, amount) in self.deposits.iter() {
                asset.write(writer)?;
                amount.write(writer)?;
            }
            Ok(())
        })
    }
}

#[derive(Debug, Clone)]
pub enum EntryData {
    // Coinbase is only XELIS_ASSET
    Coinbase {
        reward: u64
    },
    Burn {
        // Burned asset
        asset: Hash,
        // Burned amount
        amount: u64,
        // Fee paid
        fee: u64,
        // Nonce used by the TX
        nonce: u64
    },
    Incoming {
        from: PublicKey,
        transfers: Vec<TransferIn>
    },
    Outgoing {
        transfers: Vec<TransferOut>,
        // Fee paid
        fee: u64,
        // Nonce used
        nonce: u64
    },
    MultiSig {
        // Public keys
        participants: IndexSet<PublicKey>,
        // Required signatures
        threshold: u8,
        // Fee paid for the TX
        fee: u64,
        // Nonce used
        nonce: u64,
    },
    InvokeContract {
        // Contract address
        contract: Hash,
        // Deposits made
        deposits: IndexMap<Hash, u64>,
        // Transfers received from each contract, grouped by asset
        received: IndexMap<Hash, IndexMap<Hash, u64>>,
        // Entry id invoked
        entry_id: u16,
        // Fee paid
        fee: u64,
        // max_gas gave
        max_gas: u64,
        // Nonce used
        nonce: u64
    },
    DeployContract {
        // Fee paid
        fee: u64,
        // Nonce used
        nonce: u64,
        // Invoke if any
        invoke: Option<DeployInvoke>
    },
    IncomingContract {
        // Transfers received from each contract, grouped by asset
        transfers: IndexMap<Hash, IndexMap<Hash, u64>>,
    },
    OutgoingBlob {
        destinations: IndexSet<PublicKey>,
        fee: u64,
        nonce: u64,
        data: PlaintextExtraData
    },
    IncomingBlob {
        from: PublicKey,
        destinations: IndexSet<PublicKey>,
        data: PlaintextExtraData
    },
    GasRefund {
        amount: u64
    },
}

impl EntryData {
    pub fn serializable(self, mainnet: bool) -> RPCEntryType<'static> {
        match self {
            EntryData::Coinbase { reward } => RPCEntryType::Coinbase { reward },
            EntryData::Burn { asset, amount, fee, nonce } => RPCEntryType::Burn { asset: Cow::Owned(asset), amount, fee, nonce },
            EntryData::Incoming { from, transfers } => {
                let transfers = transfers.into_iter().map(|t| RPCTransferIn {
                    asset: Cow::Owned(t.asset),
                    amount: t.amount,
                    extra_data: Cow::Owned(t.extra_data)
                }).collect();
                RPCEntryType::Incoming { from: Cow::Owned(from.to_address(mainnet)), transfers }
            },
            EntryData::Outgoing { transfers, fee, nonce } => {
                let transfers = transfers.into_iter().map(|t| RPCTransferOut {
                    destination: Cow::Owned(t.destination.to_address(mainnet)),
                    asset: Cow::Owned(t.asset),
                    amount: t.amount,
                    extra_data: Cow::Owned(t.extra_data)
                }).collect();
                RPCEntryType::Outgoing { transfers, fee, nonce }
            },
            EntryData::MultiSig { participants, threshold, fee, nonce } => {
                let participants = participants.into_iter().map(|p| p.to_address(mainnet)).collect();
                RPCEntryType::MultiSig { participants: Cow::Owned(participants), threshold, fee, nonce }
            },
            EntryData::InvokeContract { contract, deposits, received, entry_id: chunk_id, fee, max_gas, nonce } => {
                RPCEntryType::InvokeContract { contract: Cow::Owned(contract), deposits: Cow::Owned(deposits), received: Cow::Owned(received), chunk_id, fee, max_gas, nonce }
            },
            EntryData::DeployContract { fee, nonce, invoke } => {
                let invoke = invoke.map(|v| RPCDeployInvoke {
                    max_gas: v.max_gas,
                    deposits: v.deposits.clone()
                });
                RPCEntryType::DeployContract { fee, nonce, invoke: invoke.map(Cow::Owned) }
            },
            EntryData::GasRefund { amount } => RPCEntryType::GasRefund { amount },
            EntryData::IncomingContract { transfers } => {
                RPCEntryType::IncomingContract { transfers: Cow::Owned(transfers) }
            },
            EntryData::OutgoingBlob { destinations, fee, nonce, data } => {
                RPCEntryType::OutgoingBlob {
                    destinations: Cow::Owned(destinations.into_iter().map(|key| key.to_address(mainnet)).collect()),
                    fee,
                    nonce,
                    data: Cow::Owned(data)
                }
            },
            EntryData::IncomingBlob { from, destinations, data } => {
                RPCEntryType::IncomingBlob {
                    from: Cow::Owned(from.to_address(mainnet)),
                    destinations: Cow::Owned(destinations.into_iter().map(|key| key.to_address(mainnet)).collect()),
                    data: Cow::Owned(data)
                }
            },
        }
    }
}

impl Serializer for EntryData {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let id = u8::read(reader)?;
            Ok(match id {
                0 => Self::Coinbase { reward: u64::read(reader)? },
                1 => Self::Burn {
                    asset: Hash::read(reader)?,
                    amount: u64::read(reader)?,
                    fee: u64::read(reader)?,
                    nonce: u64::read(reader)?
                },
                2 => {
                    let key = PublicKey::read(reader)?;
                    let size = u8::read(reader)? as usize;
                    let mut transfers = Vec::new();
                    for _ in 0..size {
                        let transfer = TransferIn::read(reader)?;
                        transfers.push(transfer);
                    }
                    Self::Incoming { from: key, transfers }
                }
                3 => {
                    let size = u8::read(reader)? as usize;
                    let mut transfers = Vec::new();
                    for _ in 0..size {
                        let transfer = TransferOut::read(reader)?;
                        transfers.push(transfer);
                    }
                    let fee = u64::read(reader)?;
                    let nonce = u64::read(reader)?;

                    Self::Outgoing { transfers, fee, nonce }
                }
                4 => {
                    let size = u8::read(reader)? as usize;
                    let mut participants = IndexSet::new();
                    for _ in 0..size {
                        let key = PublicKey::read(reader)?;
                        participants.insert(key);
                    }
                    let threshold = u8::read(reader)?;
                    let fee = u64::read(reader)?;
                    let nonce = u64::read(reader)?;
                    Self::MultiSig { participants, threshold, fee, nonce }
                },
                5 => {
                    let contract = Hash::read(reader)?;
                    let chunk_id = u16::read(reader)?;
                    let deposits_size = u8::read(reader)? as usize;
                    let mut deposits = IndexMap::new();
                    for _ in 0..deposits_size {
                        let asset = Hash::read(reader)?;
                        let amount = u64::read(reader)?;
                        deposits.insert(asset, amount);
                    }

                    let received_contracts_size = u16::read(reader)? as usize;
                    let mut received = IndexMap::new();
                    for _ in 0..received_contracts_size {
                        let contract = Hash::read(reader)?;
                        let assets_size = u16::read(reader)? as usize;
                        let mut assets = IndexMap::new();
                        for _ in 0..assets_size {
                            let asset = Hash::read(reader)?;
                            let amount = u64::read(reader)?;
                            assets.insert(asset, amount);
                        }
                        received.insert(contract, assets);
                    }

                    let fee = u64::read(reader)?;
                    let max_gas = u64::read(reader)?;
                    let nonce = u64::read(reader)?;
                    Self::InvokeContract { contract, deposits, received, entry_id: chunk_id, fee, max_gas, nonce }
                },
                6 => {
                    let fee = u64::read(reader)?;
                    let nonce = u64::read(reader)?;
                    let invoke = Option::read(reader)?;
                    Self::DeployContract { fee, nonce, invoke }
                }
                7 => {
                    let contracts_size = u16::read(reader)? as usize;
                    let mut transfers = IndexMap::new();
                    for _ in 0..contracts_size {
                        let contract = Hash::read(reader)?;
                        let assets_size = u16::read(reader)? as usize;
                        let mut assets = IndexMap::new();
                        for _ in 0..assets_size {
                            let asset = Hash::read(reader)?;
                            let amount = u64::read(reader)?;
                            assets.insert(asset, amount);
                        }
                        transfers.insert(contract, assets);
                    }
                    Self::IncomingContract { transfers }
                }
                8 => {
                    let from = PublicKey::read(reader)?;
                    let size = u8::read(reader)? as usize;
                    let mut destinations = IndexSet::new();
                    for _ in 0..size {
                        let key = PublicKey::read(reader)?;
                        destinations.insert(key);
                    }
                    let data = PlaintextExtraData::read(reader)?;
                    Self::IncomingBlob {
                        from,
                        destinations,
                        data
                    }
                }
                9 => {
                    let size = u8::read(reader)? as usize;
                    let mut destinations = IndexSet::new();
                    for _ in 0..size {
                        destinations.insert(PublicKey::read(reader)?);
                    }
                    let fee = u64::read(reader)?;
                    let nonce = u64::read(reader)?;
                    let data = PlaintextExtraData::read(reader)?;
                    Self::OutgoingBlob {
                        destinations,
                        fee,
                        nonce,
                        data
                    }
                }
                10 => Self::GasRefund { amount: u64::read(reader)? },
                tag => return Err(SerializationError::new(DecodeError::InvalidValue).context(format!("unknown wallet entry data tag {tag}"))),
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            match &self {
                Self::Coinbase { reward } => {
                    0u8.write(writer)?;
                    reward.write(writer)
                },
                Self::Burn { asset, amount, fee, nonce } => {
                    1u8.write(writer)?;
                    asset.write(writer)?;
                    amount.write(writer)?;
                    fee.write(writer)?;
                    nonce.write(writer)
                },
                Self::Incoming { from, transfers } => {
                    2u8.write(writer)?;
                    from.write(writer)?;
                    // Transfers are maximum 255, so we can use u8
                    (transfers.len() as u8).write(writer)?;
                    for transfer in transfers {
                        transfer.write(writer)?;
                    }
                    Ok(())
                },
                Self::Outgoing { transfers, fee, nonce } => {
                    3u8.write(writer)?;
                    // Max 255 transfers per TX, so we can use u8
                    (transfers.len() as u8).write(writer)?;
                    for transfer in transfers {
                        transfer.write(writer)?;
                    }
                    fee.write(writer)?;
                    nonce.write(writer)
                },
                Self::MultiSig { participants: keys, threshold, fee, nonce } => {
                    4u8.write(writer)?;
                    (keys.len() as u8).write(writer)?;
                    for key in keys {
                        key.write(writer)?;
                    }
                    threshold.write(writer)?;
                    fee.write(writer)?;
                    nonce.write(writer)
                },
                Self::InvokeContract { contract, deposits, received, entry_id: chunk_id, fee, max_gas, nonce } => {
                    5u8.write(writer)?;
                    contract.write(writer)?;
                    chunk_id.write(writer)?;
                    (deposits.len() as u8).write(writer)?;
                    for (asset, amount) in deposits {
                        asset.write(writer)?;
                        amount.write(writer)?;
                    }

                    (received.len() as u16).write(writer)?;
                    for (contract, assets) in received {
                        contract.write(writer)?;
                        (assets.len() as u16).write(writer)?;
                        for (asset, amount) in assets {
                            asset.write(writer)?;
                            amount.write(writer)?;
                        }
                    }

                    fee.write(writer)?;
                    max_gas.write(writer)?;
                    nonce.write(writer)
                },
                Self::DeployContract { fee, nonce, invoke } => {
                    6u8.write(writer)?;
                    fee.write(writer)?;
                    nonce.write(writer)?;
                    invoke.write(writer)
                },
                Self::IncomingContract { transfers } => {
                    7u8.write(writer)?;
                    (transfers.len() as u16).write(writer)?;
                    for (contract, assets) in transfers {
                        contract.write(writer)?;
                        (assets.len() as u16).write(writer)?;
                        for (asset, amount) in assets {
                            asset.write(writer)?;
                            amount.write(writer)?;
                        }
                    }
                    Ok(())
                },
                Self::IncomingBlob { from, destinations, data } => {
                    8u8.write(writer)?;
                    from.write(writer)?;
                    (destinations.len() as u8).write(writer)?;
                    for destination in destinations {
                        destination.write(writer)?;
                    }
                    data.write(writer)
                },
                Self::OutgoingBlob { destinations, fee, nonce, data } => {
                    9u8.write(writer)?;
                    (destinations.len() as u8).write(writer)?;
                    for destination in destinations {
                        destination.write(writer)?;
                    }
                    fee.write(writer)?;
                    nonce.write(writer)?;
                    data.write(writer)
                },
                Self::GasRefund { amount } => {
                    10u8.write(writer)?;
                    amount.write(writer)
                },
            }
        })
    }

    fn size(&self) -> usize {
        1 + match &self {
            Self::Coinbase { reward } => reward.size(),
            Self::Burn { asset, amount, fee, nonce } => asset.size() + amount.size() + fee.size() + nonce.size(),
            Self::Incoming { from, transfers } => {
                from.size() + 1 + transfers.iter().map(|t| t.size()).sum::<usize>()
            },
            Self::Outgoing { transfers, fee, nonce } => {
                1 + transfers.iter().map(|t| t.size()).sum::<usize>() + fee.size() + nonce.size()
            },
            Self::MultiSig { participants, threshold, fee, nonce } => {
                1 + participants.iter().map(|k| k.size()).sum::<usize>() + threshold.size() + fee.size() + nonce.size()
            },
            Self::InvokeContract { contract, deposits, received, entry_id: chunk_id, fee, max_gas, nonce } => {
                contract.size()
                + 1 + deposits.iter()
                    .map(|(a, b)| a.size() + b.size())
                    .sum::<usize>()
                + 2 + received.iter()
                    .map(|(contract, assets)| contract.size() + 2 + assets.iter().map(|(a, b)| a.size() + b.size()).sum::<usize>())
                    .sum::<usize>()
                + chunk_id.size()
                + fee.size()
                + max_gas.size()
                + nonce.size()
            },
            Self::DeployContract { fee, nonce, invoke } => {
                fee.size() + nonce.size() + invoke.size()
            },
            Self::IncomingContract { transfers } => {
                2 + transfers.iter().map(|(contract, assets)| {
                    contract.size() + 2 + assets.iter().map(|(asset, amount)| asset.size() + amount.size()).sum::<usize>()
                }).sum::<usize>()
            },
            Self::OutgoingBlob { destinations, fee, nonce, data } => {
                1
                + destinations.iter().map(|key| key.size()).sum::<usize>()
                + fee.size()
                + nonce.size()
                + data.size()
            },
            Self::IncomingBlob { from, destinations, data } => {
                from.size()
                + 1
                + destinations.iter().map(|key| key.size()).sum::<usize>()
                + data.size()
            },
            Self::GasRefund { amount } => amount.size(),
        }
    }
}

pub(crate) fn format_blob_data(data: &PlaintextExtraData) -> String {
    let kind = match data.flag() {
        PlaintextFlag::Private => "private",
        PlaintextFlag::Public => "public",
        PlaintextFlag::Proprietary => "proprietary",
        PlaintextFlag::Failed => "failed",
    };

    let payload = data.data()
        .and_then(|element| serde_json::to_string(element).ok())
        .unwrap_or_else(|| "unavailable".to_owned());

    if matches!(data.flag(), PlaintextFlag::Failed) {
        format!("Blob {} ({} bytes, decode failed)", kind, data.size())
    } else {
        format!("Blob {} ({} bytes): {}", kind, data.size(), payload)
    }
}

#[derive(Debug, Clone)]
pub struct TransactionEntry {
    // Transaction hash
    hash: Hash,
    // Block topoheight
    topoheight: u64,
    // Block timestamp
    timestamp: TimestampMillis,
    // Entry data of the transaction
    entry: EntryData,
}

impl TransactionEntry {
    // Create a new transaction entry
    pub const fn new(hash: Hash, topoheight: u64, timestamp: TimestampMillis, entry: EntryData) -> Self {
        Self {
            hash,
            topoheight,
            timestamp,
            entry,
        }
    }

    // Get the hash of the transaction
    pub fn get_hash(&self) -> &Hash {
        &self.hash
    }

    // Get the topoheight at which the transaction was executed
    pub fn get_topoheight(&self) -> u64 {
        self.topoheight
    }

    // Get the timestamp of the block
    pub fn get_timestamp(&self) -> u64 {
        self.timestamp
    }

    // Get the entry data of the transaction
    pub fn get_entry(&self) -> &EntryData {
        &self.entry
    }

    // Get the mutable entry data of the transaction
    pub fn get_mut_entry(&mut self) -> &mut EntryData {
        &mut self.entry
    }

    // Is the transaction created by us
    pub fn is_outgoing(&self) -> bool {
        match &self.entry {
            EntryData::Burn { .. } => true,
            EntryData::Outgoing { .. } => true,
            EntryData::MultiSig { .. } => true,
            EntryData::DeployContract { .. } => true,
            EntryData::InvokeContract { .. } => true,
            EntryData::OutgoingBlob { .. } => true,
            _ => false,
        }
    }

    // Is the transaction a coinbase reward
    pub fn is_coinbase(&self) -> bool {
        matches!(&self.entry, EntryData::Coinbase { .. })
    }

    // Convert to RPC Transaction Entry
    // This is a necessary step to serialize correctly the public key into an address
    pub fn serializable(self, mainnet: bool) -> RPCTransactionEntry<'static> {
        RPCTransactionEntry {
            hash: Cow::Owned(self.hash),
            topoheight: self.topoheight,
            timestamp: self.timestamp,
            entry: self.entry.serializable(mainnet)
        }
    }

    pub async fn summary(&self, mainnet: bool, storage: &EncryptedStorage) -> Result<String> {
        let entry_str = match self.get_entry() {
            EntryData::GasRefund { amount, .. } => format!("Gas refund {} XELIS", format_xelis(*amount)),
            EntryData::Coinbase { reward } => format!("Coinbase {} XELIS", format_xelis(*reward)),
            EntryData::Burn { asset, amount, fee, nonce } => {
                let data = storage.get_asset(asset).await?;
                format!("Fee: {}, Nonce: {} Burn {} {} ({})", format_xelis(*fee), nonce, format_coin(*amount, data.get_decimals()), data.get_name(), asset)
            },
            EntryData::Incoming { from, transfers } => {
                let mut str = String::new();
                for transfer in transfers {
                    if *transfer.get_asset() == XELIS_ASSET {
                        str.push_str(&format!("Received {} XELIS from {}", format_xelis(transfer.get_amount()), from.as_address(mainnet)));
                    } else {
                        let data = storage.get_asset(transfer.get_asset()).await?;
                        str.push_str(&format!("Received {} {} ({}) from {}", format_coin(transfer.get_amount(), data.get_decimals()), data.get_name(), transfer.get_asset(), from.as_address(mainnet)));
                    }
                }
                str
            },
            EntryData::Outgoing { transfers, fee, nonce } => {
                let mut str = format!("Fee: {}, Nonce: {} ", format_xelis(*fee), nonce);
                for transfer in transfers {
                    if *transfer.get_asset() == XELIS_ASSET {
                        str.push_str(&format!("Sent {} XELIS to {}", format_xelis(transfer.get_amount()), transfer.get_destination().as_address(mainnet)));
                    } else {
                        let data = storage.get_asset(transfer.get_asset()).await?;
                        str.push_str(&format!("Sent {} {} ({}) to {}", format_coin(transfer.get_amount(), data.get_decimals()), data.get_name(), transfer.get_asset(), transfer.get_destination().as_address(mainnet)));
                    }
                }
                str
            },
            EntryData::MultiSig { participants, threshold, fee, nonce } => {
                let mut str = format!("Fee: {}, Nonce: {} ", format_xelis(*fee), nonce);
                str.push_str(&format!("MultiSig setup with threshold {} and {} participants", threshold, participants.len()));
                for participant in participants {
                    str.push_str(&format!("{}", participant.as_address(mainnet)));
                }
                str
            },
            EntryData::InvokeContract { contract, deposits, received, entry_id: chunk_id, fee, max_gas, nonce } => {
                let mut str = format!("Fee: {}, Nonce: {} ", format_xelis(*fee), nonce);
                str.push_str(&format!("Invoke contract {} with chunk id {} (max gas: {})", contract, chunk_id, format_xelis(*max_gas)));
                if !deposits.is_empty() {
                    str.push_str(" ");
                }

                for (asset, amount) in deposits {
                    let data = storage.get_asset(&asset).await?;
                    str.push_str(&format!("Deposit {} {} ({}) to contract", format_coin(*amount, data.get_decimals()), data.get_name(), asset));
                }

                let mut totals = IndexMap::<Hash, u64>::new();
                for assets in received.values() {
                    for (asset, amount) in assets {
                        *totals.entry(asset.clone()).or_insert(0) += amount;
                    }
                }

                if !totals.is_empty() {
                    str.push_str(" ");
                }

                for (asset, amount) in totals {
                    let data = storage.get_asset(&asset).await?;
                    str.push_str(&format!("Received {} {} ({}) from contract", format_coin(amount, data.get_decimals()), data.get_name(), asset));
                }

                str
            },
            EntryData::DeployContract { fee, nonce, invoke } => {
                let invoke = match invoke {
                    Some(invoke) => {
                        let mut deposits = String::new();
                        for (asset, amount) in &invoke.deposits {
                            let data = storage.get_asset(&asset).await?;
                            deposits.push_str(&format!(" {} {} ({}),", format_coin(*amount, data.get_decimals()), data.get_name(), asset));
                        }

                        if !deposits.is_empty() {
                            deposits.pop(); // Remove last comma
                        }

                        format!(" with invoke (max gas: {}, deposits: [{}])", format_xelis(invoke.max_gas), deposits)
                    },
                    None => String::new()
                };

                format!("Fee: {}, Nonce: {} Deploy contract{}", format_xelis(*fee), nonce, invoke)
            },
            EntryData::IncomingContract { transfers } => {
                let mut str = format!("Incoming from contract: ");
                let mut totals = IndexMap::<Hash, u64>::new();
                for assets in transfers.values() {
                    for (asset, amount) in assets {
                        *totals.entry(asset.clone()).or_insert(0) += amount;
                    }
                }

                for (asset, amount) in totals {
                    let data = storage.get_asset(&asset).await?;
                    str.push_str(&format!("Received {} {} ({}) ", format_coin(amount, data.get_decimals()), data.get_name(), asset));
                }
                str
            },
            EntryData::OutgoingBlob { destinations, fee, nonce, data } => {
                let mut details = vec![format!("Fee: {}, Nonce: {}", format_xelis(*fee), nonce)];
                if !destinations.is_empty() {
                    let recipients = destinations
                        .iter()
                        .map(|key| key.as_address(mainnet).to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    details.push(format!("To [{}]", recipients));
                }

                details.push(format_blob_data(data));
                format!("Outgoing {}", details.join(" "))
            },
            EntryData::IncomingBlob { from, destinations, data } => {
                let mut details = Vec::new();
                details.push(format!("From {}", from.as_address(mainnet)));

                if !destinations.is_empty() {
                    let recipients = destinations
                        .iter()
                        .map(|key| key.as_address(mainnet).to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    details.push(format!("To [{}]", recipients));
                }

                details.push(format_blob_data(data));
                format!("Incoming {}", details.join(" "))
            }
        };

        Ok(format!("Hash {} at TopoHeight {}: {}", self.hash, self.topoheight, entry_str))
    }
}

impl Serializer for TransactionEntry {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let hash = Hash::read(reader)?;
            let topoheight = u64::read(reader)?;
            let timestamp = u64::read(reader)?;
            let entry = EntryData::read(reader)?;
            Ok(Self { hash, topoheight, timestamp, entry })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.hash.write(writer)?;
            self.topoheight.write(writer)?;
            self.timestamp.write(writer)?;
            self.entry.write(writer)
        })
    }

    fn size(&self) -> usize {
        self.hash.size() + self.topoheight.size() + self.timestamp.size() + self.entry.size()
    }
}

#[derive(Debug)]
pub enum Transfer<'a> {
    In(&'a mut TransferIn),
    Out(&'a mut TransferOut)
}

impl<'a> Transfer<'a> {
    pub fn get_asset(&self) -> &Hash {
        match self {
            Transfer::In(t) => &t.asset,
            Transfer::Out(t) => &t.asset
        }
    }

    pub fn get_amount(&self) -> u64 {
        match self {
            Transfer::In(t) => t.amount,
            Transfer::Out(t) => t.amount
        }
    }

    pub fn get_extra_data(&self) -> &Option<PlaintextExtraData> {
        match self {
            Transfer::In(t) => &t.extra_data,
            Transfer::Out(t) => &t.extra_data
        }
    }
}
