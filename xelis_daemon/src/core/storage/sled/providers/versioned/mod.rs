mod balance;
mod contract;
mod multisig;
mod nonce;
mod registrations;
mod asset;
mod cache;
mod dag_order;
mod asset_supply;

use log::{debug, trace};
use sled::Tree;
use xelis_common::{
    block::TopoHeight,
    serializer::{RawBytes, Serializer},
    versioned::Versioned
};
use crate::core::{
    error::{BlockchainError, DiskContext},
    storage::{
        SledStorage,
        VersionedProvider,
        sled::Snapshot,
        types::VersionedKey
    }
};

impl VersionedProvider for SledStorage {}

impl SledStorage {
    fn delete_versioned_tree_at_topoheight(
        snapshot: &mut Option<Snapshot>,
        tree_pointer: &Tree,
        tree_versioned: &Tree,
        topoheight: u64,
    ) -> Result<(), BlockchainError> {
        trace!("delete versioned data at topoheight {}", topoheight);
        let cloned = snapshot.clone();
        for el in Self::scan_prefix_raw(cloned.as_ref(), tree_versioned, &topoheight.to_be_bytes()) {
            let (prefixed_key, _) = el?;

            // Delete this version from DB
            // We read the previous topoheight to check if we need to delete the balance
            let prev_topo = Self::remove_from_disk::<Option<TopoHeight>, _>(snapshot.as_mut(), tree_versioned, &prefixed_key)?
                .ok_or(BlockchainError::CorruptedData)?;

            // Key without the topoheight
            let key = &prefixed_key[8..];
            if let Some(topo_pointer) = Self::load_optional_from_disk_internal::<TopoHeight, _>(snapshot.as_ref(), tree_pointer, key)? {
                if topo_pointer >= topoheight {
                    if let Some(prev_topo) = prev_topo {
                        Self::insert_into_disk(snapshot.as_mut(), tree_pointer, key, &prev_topo.to_be_bytes())?;
                    } else {
                        // No previous topoheight, we can delete the balance
                        Self::remove_from_disk_without_reading(snapshot.as_mut(), tree_pointer, key)?;
                    }
                }
            }
        }

        Ok(())
    }

    fn delete_versioned_tree_above_topoheight(
        snapshot: &mut Option<Snapshot>,
        tree_pointer: &Tree,
        tree_versioned: &Tree,
        topoheight: u64,
        context: DiskContext,
    ) -> Result<(), BlockchainError> {
        trace!("delete versioned data above topoheight {}", topoheight);

        let cloned = snapshot.clone();
        for el in Self::iter_raw(cloned.as_ref(), tree_pointer) {
            let (key, value) = el?;
            let topo = TopoHeight::from_bytes_non_strict(&value)?;

            if topo > topoheight {
                debug!("found pointer at {} above the requested topoheight {} with context {}", topo, topoheight, context);

                // We fetch the last version to take its previous topoheight
                // And we loop on it to delete them all until the end of the chained data
                let mut prev_version = Self::remove_from_disk::<Option<u64>, _>(snapshot.as_mut(), tree_versioned, &Self::get_versioned_key(&key, topo))?
                    .ok_or(BlockchainError::NotFoundOnDisk(context))?;

                // While we are above the threshold, we must delete versions to rewrite the correct topoheight
                let mut new_topo_pointer = None;
                while let Some(prev_topo) = prev_version {
                    if prev_topo <= topoheight {
                        new_topo_pointer = Some(prev_topo);
                        break;
                    }

                    trace!("deleting versioned data at topoheight {}", prev_topo);
                    let key = Self::get_versioned_key(&key, prev_topo);
                    prev_version = Self::remove_from_disk::<Option<u64>, _>(snapshot.as_mut(), tree_versioned, &key)?
                        .ok_or(BlockchainError::NotFoundOnDisk(context))?;
                }

                // If we don't have any previous versioned data, delete the pointer
                match new_topo_pointer {
                    Some(topo) => {
                        trace!("overwriting the topo pointer");
                        Self::insert_into_disk(snapshot.as_mut(), tree_pointer, key, topo.to_bytes()?)?;
                    },
                    None => {
                        trace!("no new topo pointer to set, deleting the pointer from tree");
                        Self::remove_from_disk_without_reading(snapshot.as_mut(), tree_pointer, &key)?;
                    }
                };
            }
        }

        Ok(())
    }

    fn delete_versioned_tree_below_topoheight(
        snapshot: &mut Option<Snapshot>,
        tree_pointer: &Tree,
        tree_versioned: &Tree,
        topoheight: u64,
        keep_last: bool,
        context: DiskContext,
    ) -> Result<(), BlockchainError> {
        trace!("delete versioned data below topoheight {}", topoheight);
        let cloned = snapshot.clone();
        if keep_last {
            for el in Self::iter_raw(cloned.as_ref(), tree_pointer) {
                let (key, value) = el?;

                let topo = TopoHeight::from_bytes_non_strict(&value)?;
                // We fetch the current last version
                // So if N-1 is below the threshold, we can patch it to None
                let mut prev_version = Some(topo);
                // If we are already below the threshold, we can directly erase without patching
                let mut patched = false;
                while let Some(prev_topo) = prev_version.take() {
                    let versioned_key = Self::get_versioned_key(&key, prev_topo);

                    if patched {
                        let data: Versioned<RawBytes> = Self::load_from_disk_internal(snapshot.as_ref(), tree_versioned, &versioned_key, context)?;
                        prev_version = data.get_previous_topoheight();
                        Self::remove_from_disk_without_reading(snapshot.as_mut(), tree_versioned, versioned_key.as_ref())?;
                    } else {
                        let mut data: Versioned<RawBytes> = Self::load_from_disk_internal(snapshot.as_ref(), tree_versioned, &versioned_key, context)?;
                        prev_version = data.get_previous_topoheight();

                        // if we are below it, patch it
                        if prev_topo <= topoheight {
                            trace!("Patching versioned data at topoheight {}", topoheight);
                            patched = true;
                            data.set_previous_topoheight(None);

                            Self::insert_into_disk(snapshot.as_mut(), tree_versioned, &versioned_key, data.to_bytes()?)?;
                        }
                    }
                }
            }
        } else {
            for el in Self::iter_raw(cloned.as_ref(), tree_versioned) {
                let (key, _) = el?;
                // Only the prefix is the topoheight. Deletion needs the entire key.
                if TopoHeight::from_bytes_non_strict(&key)? < topoheight {
                    Self::remove_from_disk_without_reading(snapshot.as_mut(), tree_versioned, &key)?;
                }
            }
        }
        Ok(())
    }

    // Versioned key is a key that starts with the topoheight
    pub fn get_versioned_key<T: AsRef<[u8]>>(data: T, topoheight: TopoHeight) -> VersionedKey {
        let mut buf = VersionedKey::new(topoheight);
        buf.extend_with(data);
        buf
    }
}