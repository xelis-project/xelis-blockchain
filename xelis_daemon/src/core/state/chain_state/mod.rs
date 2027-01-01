mod apply;
pub mod provider;

pub use provider::{ChainStateProvider, MempoolProvider, TxVerificationProvider, ReferenceProvider, BalanceSelectorProvider};

use std::{
    borrow::Cow,
    collections::{hash_map::Entry, HashMap}
};
use async_trait::async_trait;
use indexmap::IndexSet;
use log::{debug, trace};
use xelis_common::{
    account::{
        CiphertextCache,
        Nonce,
        VersionedBalance,
        VersionedNonce
    },
    block::{BlockVersion, TopoHeight},
    config::XELIS_ASSET,
    crypto::{
        elgamal::Ciphertext,
        Hash,
        PublicKey
    },
    transaction::{
        verify::BlockchainVerificationState,
        MultiSigPayload,
        Reference,
        Transaction
    },
    contract::{ContractMetadata, ContractModule, ContractVersion},
    serializer::Serializer,
    utils::format_xelis,
    versioned::VersionedState,
};
use silex_environment::Environment;
use xelis_vm::Module;
use crate::core::{
    blockdag::VerificationOrder,
    error::BlockchainError,
    blockchain::ContractEnvironments,
};

pub use apply::*;

// Sender changes
// This contains its expected next balance for next outgoing transactions
// But also contains the ciphertext changes happening (so a sum of each spendings for transactions)
// This is necessary to easily build the final user balance
#[derive(Clone)]
pub struct Echange {
    // If we are allowed to use the output balance for verification
    allow_output_balance: bool,
    // if the versioned balance below is new for the current topoheight
    new_version: bool,
    // Version balance of the account used for the verification
    version: VersionedBalance,
    // Sum of all transactions output
    output_sum: Ciphertext,
    // If we used the output balance or not
    output_balance_used: bool,
}

impl Echange {
    fn new(allow_output_balance: bool, new_version: bool, version: VersionedBalance) -> Self {
        Self {
            allow_output_balance,
            new_version,
            version,
            output_sum: Ciphertext::zero(),
            output_balance_used: false,
        }
    }

    // Get the right balance to use for TX verification
    // TODO we may need to check previous balances and up to the last output balance made
    // So if in block A we spent TX A, and block B we got some funds, then we spent TX B in block C
    // We are still able to use it even if it was built at same time as TX A
    fn get_balance(&mut self) -> &mut CiphertextCache {
        let output = self.output_balance_used || self.allow_output_balance;
        let (ct, used) = self.version.select_balance(output);
        self.output_balance_used |= used;

        ct
    }

    // Add a change to the account
    fn add_output_to_sum(&mut self, output: Ciphertext) {
        self.output_sum += output;
    }
}

#[derive(Clone)]
pub struct Account<'b> {
    // Account nonce used to verify valid transaction
    nonce: VersionedNonce,
    // Assets ready as source for any transfer/transaction
    // TODO: they must store also the ciphertext change
    // It will be added by next change at each TX
    // This is necessary to easily build the final user balance
    assets: HashMap<&'b Hash, Echange>,
    // Multisig configured
    // This is used to verify the validity of the multisig setup
    multisig: Option<(VersionedState, Option<MultiSigPayload>)>
}

// This struct is used to verify the transactions executed at a snapshot of the blockchain
// It is read-only but write in memory the changes to the balances and nonces
// Once the verification is done, the changes are written to the storage
// 's is the storage lifetime, 'b is the block data lifetime
pub struct ChainState<'s, 'b, P: ChainStateProvider> {
    environments: &'s ContractEnvironments,
    // Provider that controls how initial account state (nonces, balances, multisig) is fetched.
    // A plain `&S` (blanket impl) reads directly from storage (block application).
    // `&MempoolProvider<S>` checks the mempool cache first (mempool TX validation).
    provider: &'s P,
    // Balances of the receiver accounts
    receiver_balances: HashMap<Cow<'b, PublicKey>, HashMap<Cow<'b, Hash>, VersionedBalance>>,
    // Sender accounts
    // This is used to verify ZK Proofs and store/update nonces
    accounts: HashMap<&'b PublicKey, Account<'b>>,
    // Current stable topoheight of the snapshot
    stable_topoheight: TopoHeight,
    // Current topoheight of the snapshot
    topoheight: TopoHeight,
    // Expected topoheight of the block being verified
    expected_topoheight: TopoHeight,
    // Block verification shares the same ancestry across all sender batches.
    // The mempool and state application use the current ordered snapshot.
    block_ancestors: Option<&'s IndexSet<Hash>>,
    tx_base_fee: u64,
    // All contracts updated
    contracts: HashMap<Cow<'b, Hash>, Option<(VersionedState, Option<Cow<'b, ContractModule>>)>>,
    // Block header version
    block_version: BlockVersion,
    // All gas fees tracked
    gas_fee: u64,
    base_height: u64,
}

impl<'s, 'b, P: ChainStateProvider> Clone for ChainState<'s, 'b, P> {
    // Manual clone implementation to avoid the S: Clone and P: Clone bounds
    fn clone(&self) -> Self {
        Self {
            environments: self.environments,
            provider: self.provider,
            receiver_balances: self.receiver_balances.clone(),
            accounts: self.accounts.clone(),
            stable_topoheight: self.stable_topoheight,
            topoheight: self.topoheight,
            expected_topoheight: self.expected_topoheight,
            block_ancestors: self.block_ancestors,
            tx_base_fee: self.tx_base_fee,
            contracts: self.contracts.clone(),
            block_version: self.block_version,
            gas_fee: self.gas_fee,
            base_height: self.base_height,
        }
    }
}

impl<'s, 'b, P: ChainStateProvider> ChainState<'s, 'b, P> {
    /// Verify a block or mining template against its own tips.
    pub fn new_for_block(
        provider: &'s P,
        environments: &'s ContractEnvironments,
        stable_topoheight: TopoHeight,
        order: &'s VerificationOrder,
        block_version: BlockVersion,
        tx_base_fee: u64,
        base_height: u64,
    ) -> Self {
        let mut state = Self::new(provider, environments, stable_topoheight, order.nearest_base_topoheight,
            order.expected_topoheight, block_version, tx_base_fee, base_height);
        state.block_ancestors = Some(&order.ancestors);
        state
    }

    /// Create a state for the current ordered snapshot.
    pub fn new(
        provider: &'s P,
        environments: &'s ContractEnvironments,
        stable_topoheight: TopoHeight,
        topoheight: TopoHeight,
        expected_topoheight: TopoHeight,
        block_version: BlockVersion,
        tx_base_fee: u64,
        base_height: u64,
    ) -> Self {
        Self {
            environments,
            provider,
            receiver_balances: HashMap::new(),
            accounts: HashMap::new(),
            stable_topoheight,
            topoheight,
            expected_topoheight,
            block_ancestors: None,
            tx_base_fee,
            contracts: HashMap::new(),
            block_version,
            gas_fee: 0,
            base_height,
        }
    }

    // Get all the gas fees
    #[inline(always)]
    pub fn get_gas_fee(&self) -> u64 {
        self.gas_fee
    }

    pub fn get_sender_balances<'c>(&'c self, key: &'c PublicKey) -> Option<HashMap<&'c Hash, &'c VersionedBalance>> {
        let account = self.accounts.get(key)?;
        Some(account.assets.iter().map(|(k, v)| (*k, &v.version)).collect())
    }

    /// Extract the sender's computed balances and multisig after TX verification.
    /// Only meaningful when operating in mempool mode (`new_for_mempool`).
    pub fn get_sender_cache(&mut self, key: &PublicKey) -> Option<(HashMap<Hash, Ciphertext>, Option<MultiSigPayload>)> {
        let account = self.accounts.remove(key)?;
        let balances = account.assets.into_iter()
            .filter_map(|(k, echange)| echange.version.take_balance_with(echange.output_balance_used).take_ciphertext().ok().map(|ct| (k.clone(), ct)))
            .collect();
        let multisig = account.multisig.and_then(|(_, m)| m);
        Some((balances, multisig))
    }

    // Retrieve the receiver balance of an account
    // This is mostly the final balance where everything is added (outputs and inputs)
    async fn internal_get_receiver_balance<'c>(&'c mut self, key: Cow<'b, PublicKey>, asset: Cow<'b, Hash>) -> Result<&'c mut Ciphertext, BlockchainError> {
        match self.receiver_balances.entry(key.clone()).or_insert_with(HashMap::new).entry(asset.clone()) {
            Entry::Occupied(o) => Ok(o.into_mut().get_mut_balance().computable()?),
            Entry::Vacant(e) => {
                let version = self.provider.get_new_versioned_balance_for_key(&key, &asset, self.topoheight).await?;
                Ok(e.insert(version).get_mut_balance().computable()?)
            }
        }
    }

    // Retrieve the sender balance of an account
    // This is used for TX outputs verification
    // This depends on the transaction and can be final balance or output balance
    async fn internal_get_sender_verification_balance<'c>(&'c mut self, key: &'b PublicKey, asset: &'b Hash, reference: &Reference) -> Result<&'c mut CiphertextCache, BlockchainError> {
        // Ask the provider for a cached balance (e.g. from the mempool) before we hit storage
        trace!("getting sender verification balance for {} at topoheight {}, reference: {}", key.as_address(self.provider.is_mainnet()), self.topoheight, reference.topoheight);
        match self.accounts.entry(key) {
            Entry::Occupied(o) => {
                let account = o.into_mut();
                match account.assets.entry(asset) {
                    Entry::Occupied(o) => Ok(o.into_mut().get_balance()),
                    Entry::Vacant(e) => {
                        let (use_output_balance, new_version, version) = self.provider.get_sender_balance(key, asset, self.topoheight, reference).await?;
                        Ok(e.insert(Echange::new(use_output_balance, new_version, version)).get_balance())
                    }
                }
            },
            Entry::Vacant(e) => {
                let (nonce, multisig) = self.provider.get_account_state(key, self.topoheight).await?;
                let (use_output_balance, new_version, version) = self.provider.get_sender_balance(key, asset, self.topoheight, reference).await?;
                Ok(e.insert(Account { nonce, assets: HashMap::new(), multisig }).assets.entry(asset).or_insert(Echange::new(use_output_balance, new_version, version)).get_balance())
            }
        }
    }

    // Update the output echanges of an account
    // Account must have been fetched before calling this function
    async fn internal_update_sender_echange(&mut self, key: &'b PublicKey, asset: &'b Hash, new_ct: Ciphertext) -> Result<(), BlockchainError> {
        trace!("update sender echange: {:?}", new_ct.compress());
        let change = self.accounts.get_mut(key)
            .and_then(|a| a.assets.get_mut(asset))
            .ok_or_else(|| BlockchainError::NoTxSender(key.as_address(self.provider.is_mainnet())))?;

        // Increase the total output
        change.add_output_to_sum(new_ct);

        Ok(())
    }

    // Get or create account for sender
    async fn get_internal_account(&mut self, key: &'b PublicKey) -> Result<&mut Account<'b>, BlockchainError> {
        let provider = self.provider;
        let topoheight = self.topoheight;
        match self.accounts.entry(key) {
            Entry::Occupied(o) => Ok(o.into_mut()),
            Entry::Vacant(e) => {
                let (nonce, multisig) = provider.get_account_state(key, topoheight).await?;
                Ok(e.insert(Account { nonce, assets: HashMap::new(), multisig }))
            }
        }
    }

    // Retrieve the account nonce
    // Only sender accounts should be used here
    async fn internal_get_account_nonce(&mut self, key: &'b PublicKey) -> Result<Nonce, BlockchainError> {
        self.get_internal_account(key).await.map(|a| a.nonce.get_nonce())
    }

    // Update the account nonce
    // Only sender accounts should be used here
    // For each TX, we must update the nonce by one
    async fn internal_update_account_nonce(&mut self, account: &'b PublicKey, new_nonce: Nonce) -> Result<(), BlockchainError> {
        trace!("Updating nonce for {} to {} at topoheight {}", account.as_address(self.provider.is_mainnet()), new_nonce, self.topoheight);
        let account = self.get_internal_account(account).await?;
        account.nonce.set_nonce(new_nonce);
        Ok(())
    }

    // Search for a contract versioned state
    // if not found, fetch it from the storage
    // if not found in storage, create a new one
    async fn internal_get_versioned_contract(&mut self, hash: Cow<'b, Hash>) -> Result<&mut Option<(VersionedState, Option<Cow<'b, ContractModule>>)>, BlockchainError> {
        Ok(match self.contracts.entry(hash.clone()) {
            Entry::Occupied(o) => o.into_mut(),
            Entry::Vacant(e) => {
                let contract = self.provider.get_contract_module(&hash, self.topoheight).await?
                    .map(|(topo, contract)| (VersionedState::FetchedAt(topo), contract.take()));

                e.insert(contract)
            }
        })
    }

    // Get the contract module from our cache
    async fn internal_get_contract_module(&self, hash: &Hash) -> Result<&ContractModule, BlockchainError> {
        trace!("Getting contract module {}", hash);
        self.contracts.get(hash)
            .and_then(|v| v.as_ref()
                .map(|(_, m)| m.as_ref().map(|v| v.as_ref()))
            )
            .flatten()
            .ok_or_else(|| BlockchainError::ContractNotFound(hash.clone()))
    }

    // Reward a miner for the block mined
    pub async fn reward_miner(&mut self, miner: &'b PublicKey, reward: u64) -> Result<(), BlockchainError> {
        debug!("Rewarding miner {} with {} XEL at topoheight {}", miner.as_address(self.provider.is_mainnet()), format_xelis(reward), self.topoheight);
        let miner_balance = self.internal_get_receiver_balance(Cow::Borrowed(miner), Cow::Borrowed(&XELIS_ASSET)).await?;
        *miner_balance += reward;

        Ok(())
    }
}

#[async_trait]
impl<'s, 'b, P: ChainStateProvider> BlockchainVerificationState<'b, BlockchainError> for ChainState<'s, 'b, P> {
    /// Left over fee to pay back
    async fn handle_tx_fee<'c>(&'c mut self, tx: &Transaction, _: &Hash) -> Result<u64, BlockchainError> {
        let (_, refund) = super::verify_fee(self.provider, tx, tx.size(), self.topoheight, self.tx_base_fee, self.block_version).await?;
        Ok(refund)
    }

    /// Verify the TX version and reference
    async fn pre_verify_tx<'c>(
        &'c mut self,
        tx: &Transaction,
    ) -> Result<(), BlockchainError> {
        super::pre_verify_tx(self.provider, tx, self.base_height, self.topoheight, self.expected_topoheight, self.block_version, self.block_ancestors).await
    }

    /// Get the balance ciphertext for a receiver account
    async fn get_receiver_balance<'c>(
        &'c mut self,
        account: Cow<'b, PublicKey>,
        asset: Cow<'b, Hash>,
    ) -> Result<&'c mut Ciphertext, BlockchainError> {
        let ct = self.internal_get_receiver_balance(account, asset).await?;
        Ok(ct)
    }

    /// Get the balance ciphertext for a sender account
    async fn get_sender_balance<'c>(
        &'c mut self,
        account: &'b PublicKey,
        asset: &'b Hash,
        reference: &Reference,
    ) -> Result<&'c mut Ciphertext, BlockchainError> {
        Ok(self.internal_get_sender_verification_balance(account, asset, reference).await?.computable()?)
    }

    /// Apply new output to a sender account
    async fn add_sender_output(
        &mut self,
        account: &'b PublicKey,
        asset: &'b Hash,
        output: Ciphertext,
    ) -> Result<(), BlockchainError> {
        self.internal_update_sender_echange(account, asset, output).await
    }

    /// Get the nonce of an account
    async fn get_account_nonce(
        &mut self,
        account: &'b PublicKey
    ) -> Result<Nonce, BlockchainError> {
        self.internal_get_account_nonce(account).await
    }

    /// Apply a new nonce to an account
    async fn update_account_nonce(
        &mut self,
        account: &'b PublicKey,
        new_nonce: Nonce
    ) -> Result<(), BlockchainError> {
        self.internal_update_account_nonce(account, new_nonce).await
    }

    /// Get the block version
    fn get_block_version(&self) -> BlockVersion {
        self.block_version
    }

    /// Set the multisig state for an account
    async fn set_multisig_state(
        &mut self,
        account: &'b PublicKey,
        payload: &MultiSigPayload
    ) -> Result<(), BlockchainError> {
        let account = self.get_internal_account(account).await?;
        if let Some((state, multisig)) = account.multisig.as_mut() {
            state.mark_updated();
            *multisig = if payload.is_delete() { None } else { Some(payload.clone()) };
        } else {
            let multisig = if payload.is_delete() { None } else { Some(payload.clone()) };
            account.multisig = Some((VersionedState::New, multisig));
        }

        Ok(())
    }

    /// Get the multisig state for an account
    /// If the account is not a multisig account, return None
    async fn get_multisig_state(
        &mut self,
        account: &'b PublicKey
    ) -> Result<Option<&MultiSigPayload>, BlockchainError> {
        let account = self.get_internal_account(account).await?;
        Ok(account.multisig.as_ref().and_then(|(_, multisig)| multisig.as_ref()))
    }

    /// Get the contract environments
    async fn get_environment(&mut self, version: ContractVersion) -> Result<&Environment<ContractMetadata>, BlockchainError> {
        self.environments.get(&version)
            .map(|env| (*env).as_ref())
            .ok_or(BlockchainError::ContractEnvironmentNotFound(version))
    }

    /// Set the contract module
    async fn set_contract_module(
        &mut self,
        hash: &'b Hash,
        module: &'b ContractModule
    ) -> Result<(), BlockchainError> {
        let tmp = self.internal_get_versioned_contract(Cow::Borrowed(hash)).await?;

        match tmp {
            Some((version, existing)) => {
                if !version.is_new() {
                    return Err(BlockchainError::ContractAlreadyExists);
                }

                version.mark_updated();
                *existing = Some(Cow::Borrowed(module));
            },
            None => {
                *tmp = Some((VersionedState::New, Some(Cow::Borrowed(module))));
            }
        }

        Ok(())
    }

    async fn load_contract_module(
        &mut self,
        hash: Cow<'b, Hash>
    ) -> Result<bool, BlockchainError> {
        self.internal_get_versioned_contract(hash).await
            .map(|v| v.as_ref().is_some_and(|(_, m)| m.is_some()))
    }

    async fn is_contract_module_new(
        &mut self,
        hash: Cow<'b, Hash>
    ) -> Result<bool, BlockchainError> {
        self.internal_get_versioned_contract(hash).await
            .map(|v| v.as_ref().is_some_and(|(state, m)| state.is_new() && m.is_some()))
    }

    /// Get the contract module with the environments
    async fn get_contract_module_with_environment(
        &self,
        hash: &'b Hash
    ) -> Result<(&Module, &Environment<ContractMetadata>), BlockchainError> {
        let module = self.internal_get_contract_module(hash).await?;

        let environment = self.environments.get(&module.version)
            .ok_or(BlockchainError::ContractEnvironmentNotFound(module.version))?;

        Ok((&module.module, environment))
    }
}
