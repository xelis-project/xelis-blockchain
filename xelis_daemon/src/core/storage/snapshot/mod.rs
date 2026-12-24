mod changes;
mod iterator_mode;
mod bytes_view;
mod wrapper;

use std::{
    collections::HashMap,
    error::Error as StdError,
    hash::Hash,
    iter,
    ops::Bound
};

use anyhow::Context;
use bytes::Bytes;
use itertools::{Either, Itertools};
use xelis_common::serializer::Serializer;
use crate::core::{
    error::BlockchainError,
    storage::{cache::StorageCache, snapshot::changes::Changes}
};

pub use iterator_mode::*;
pub use bytes_view::*;
pub use wrapper::*;

pub enum EntryState<T> {
    // Has been added/modified in our snapshot
    Stored(T),
    // Has been deleted in our snapshot
    Deleted,
    // Not present in our snapshot
    // Must fallback on disk
    Absent
}

// Snapshot is made to be clonable and mutable
// It holds a set of changes per column/tree.
// To clone it, it require to be mutable to clone the cache too.
// Changes are stored as Bytes to avoid serialization/deserialization
// until we need to read them and to also have cheap copies.
#[derive(Debug)]
pub struct Snapshot<C: Hash + Eq> {
    pub trees: HashMap<C, Changes>,
    pub cache: StorageCache,
}

impl<C: Hash + Eq + Clone> Snapshot<C> {
    pub fn clone_mut(&mut self) -> Self {
        Self {
            trees: self.trees.clone(),
            cache: self.cache.clone_mut(),
        }
    }
}

impl<C: Hash + Eq + Clone> Clone for Snapshot<C> {
    fn clone(&self) -> Self {
        Self {
            trees: self.trees.clone(),
            // Don't clone the cache, just create a new empty one
            cache: StorageCache::default(),
        }
    }
}

impl<C: Hash + Eq> Snapshot<C> {
    pub fn new(cache: StorageCache) -> Self {
        Self {
            trees: HashMap::new(),
            cache,
        }
    }

    /// Remove a key from our snapshot
    pub fn delete<K: Into<Bytes>>(&mut self, column: C, key: K) -> EntryState<Bytes> {
        self.trees.entry(column)
            .or_insert_with(Changes::default)
            .remove(key)
    }

    /// Count entries based on our snapshot state and the provided iterator for remaining entries on disk
    pub fn count_entries<I: AsRef<[u8]>, E: StdError + Send + Sync + 'static>(&self, column: C, mut iterator: impl Iterator<Item = Result<(I, I), E>>) -> Result<usize, E> {
        let changes = self.trees.get(&column);
        let pending = changes.map_or(0, |changes| changes.writes.values()
            .filter(|v| v.is_some())
            .count()
        );
        iterator.try_fold(pending, |count, res| {
            let (k, _) = res?;

            let is_overridden = changes.map_or(false, |changes| changes.writes.contains_key(k.as_ref())
            );

            Ok(count + usize::from(!is_overridden))
        })
    }

    /// Check if snapshot is empty based on our snapshot state and the provided iterator for remaining entries on disk
    pub fn is_empty<I: AsRef<[u8]>, E: StdError + Send + Sync + 'static>(&self, column: C, iterator: impl Iterator<Item = Result<(I, I), E>>) -> Result<bool, E> {
        let changes = self.trees.get(&column);

        if let Some(batch) = changes.as_ref() {
            let any = batch.writes.iter()
                .find(|(_, v)| v.is_some());
    
            if any.is_some() {
                return Ok(false)
            }
        }

        for res in iterator {
            let (k, _) = res?;

            let is_deleted = changes.map_or(false, |changes| changes.writes.get(k.as_ref())
                .map_or(false, |v| v.is_none())
            );

            if !is_deleted {
                return Ok(false)
            }
        }

        Ok(true)
    }

    /// Returns the previous value if any
    pub fn put<K: Into<Bytes>, V: Into<Bytes>>(&mut self, column: C, key: K, value: V) -> EntryState<Bytes> {
        self.trees.entry(column)
            .or_insert_with(Changes::default)
            .insert(key, value)
    }

    /// Get a value from our snapshot
    pub fn get<'a, K: AsRef<[u8]>>(&'a self, column: C, key: K) -> EntryState<&'a Bytes> {
        match self.trees.get(&column) {
            Some(batch) => match batch.writes.get(key.as_ref()) {
                Some(Some(v)) => EntryState::Stored(v),
                Some(None) => EntryState::Deleted,
                None => EntryState::Absent,
            },
            None => EntryState::Absent,
        }
    }

    /// Get the size of a value from our snapshot
    pub fn get_size<'a, K: AsRef<[u8]>>(&'a self, column: C, key: K) -> EntryState<usize> {
        match self.trees.get(&column) {
            Some(batch) => match batch.writes.get(key.as_ref()) {
                Some(Some(v)) => EntryState::Stored(v.len()),
                Some(None) => EntryState::Deleted,
                None => EntryState::Absent,
            },
            None => EntryState::Absent,
        }
    }

    /// Check if a key is present in our snapshot
    pub fn contains<K: AsRef<[u8]>>(&self, column: C, key: K) -> Option<bool> {
        let batch = self.trees.get(&column)?;
        batch.contains(key)
    }

    /// Check if a key is present in our snapshot, defaulting to false
    pub fn contains_key<K: AsRef<[u8]>>(&self, column: C, key: K) -> bool {
        self.contains(column, key).unwrap_or(false)
    }

    // Lazy interator over raw keys and values as BytesView
    /// Note that this iterator is not allocating or copying any data from it!
    /// The disk iterator must already respect the mode; the mode only filters snapshot writes.
    /// Both are merged to keep the keys sorted in the direction of the mode.
    pub fn lazy_iter_raw<'a, I: AsRef<[u8]> + Into<BytesView<'a>> + 'a, E: StdError + Send + Sync + 'static>(
        &'a self,
        column: C,
        mode: IteratorMode,
        iterator: impl Iterator<Item = Result<(I, I), E>> + 'a,
    ) -> impl Iterator<Item = Result<(BytesView<'a>, BytesView<'a>), BlockchainError>> + 'a {
        match self.trees.get(&column) {
            Some(tree) => {
                let is_reverse = match mode {
                    IteratorMode::Start => false,
                    IteratorMode::End => true,
                    IteratorMode::From(_, direction)
                    | IteratorMode::WithPrefix(_, direction)
                    | IteratorMode::Range { direction, .. } => matches!(direction, Direction::Reverse),
                };

                let disk_iter = iterator
                    .map(|res| {
                        let (key, value) = res.context("Internal error in snapshot iterator")?;

                        // Snapshot doesn't contains the key,
                        // We can use the one from disk
                        let k = key.as_ref();
                        if !tree.writes.contains_key(k) {
                            let k = key.into();
                            let v = value.into();
                            Ok(Some((k, v)))
                        } else {
                            Ok(None)
                        }
                    }).filter_map(Result::transpose);

                let mem_iter: Box<dyn Iterator<Item = (BytesView<'a>, BytesView<'a>)> + Send + Sync> = match mode {
                    IteratorMode::Start => {
                        Box::new(tree.writes.iter()
                            .filter_map(|(k, v)| v.as_ref().map(|v| (k.into(), v.into())))
                        )
                    },
                    IteratorMode::End => {
                        Box::new(tree.writes.iter()
                            .rev()
                            .filter_map(|(k, v)| v.as_ref().map(|v| (k.into(), v.into())))
                        )
                    },
                    IteratorMode::WithPrefix(prefix, direction) => {
                        let prefix = prefix.to_vec();
                        let iter = match direction {
                            Direction::Forward => Either::Left(tree.writes.iter()),
                            Direction::Reverse => Either::Right(tree.writes.iter().rev()),
                        };
                        Box::new(iter
                            .filter_map(move |(k, v)| {
                                if let Some(v) = v {
                                    if k.starts_with(&prefix) {
                                        return Some((k.into(), v.into()));
                                    }
                                }
                                None
                            })
                        )
                    },
                    IteratorMode::From(start, direction) => {
                        let start = Bytes::from(start.to_vec());
                        let iter = match direction {
                            Direction::Forward => Either::Left(tree.writes.range(start..)),
                            Direction::Reverse => Either::Right(tree.writes.range(..=start).rev()),
                        };
                        Box::new(iter
                            .filter_map(|(k, v)| v.as_ref().map(|v| (k.into(), v.into())))
                        )
                    },
                    // Not a valid range for the BTreeMap, while its an empty one on disk
                    IteratorMode::Range { lower_bound: Some(lower), upper_bound: Some(upper), .. } if lower >= upper => {
                        Box::new(iter::empty())
                    },
                    IteratorMode::Range { lower_bound, upper_bound, direction } => {
                        let lower = lower_bound.map(|b| Bytes::from(b.to_vec()));
                        let upper = upper_bound.map(|b| Bytes::from(b.to_vec()));
                        let bound = match (lower, upper) {
                            (Some(lower), Some(upper)) => (Bound::Included(lower), Bound::Excluded(upper)),
                            (Some(lower), None) => (Bound::Included(lower), Bound::Unbounded),
                            (None, Some(upper)) => (Bound::Unbounded, Bound::Excluded(upper)),
                            (None, None) => (Bound::Unbounded, Bound::Unbounded),
                        };

                        let range = tree.writes.range(bound);
                        let iter = match direction {
                            Direction::Forward => Either::Left(range),
                            Direction::Reverse => Either::Right(range.rev()),
                        };
                        Box::new(iter
                            .filter_map(|(k, v)| v.as_ref().map(|v| (k.into(), v.into())))
                        )
                    },
                };

                let mem_iter = mem_iter.into_iter()
                    .map(|(k, v)| Ok((k.into(), v.into())));

                // A key can't be in both: those overwritten in our snapshot are skipped from the disk
                Either::Left(disk_iter.merge_by(mem_iter, move |disk, mem| match (disk, mem) {
                    (Ok((disk, _)), Ok((mem, _))) => (disk.as_ref() < mem.as_ref()) != is_reverse,
                    // Report the errors as soon as possible
                    (disk, _) => disk.is_err(),
                }))
            },
            None => {
                let disk_iter = iterator
                    .map(|res| {
                        let (key, value) = res.context("Internal error in snapshot iterator")?;
                        let k = key.into();
                        let v = value.into();
                        Ok((k, v))
                    });

                Either::Right(disk_iter)
            }
        }
    }

    // Lazy interator over keys and values
    // Both are parsed from bytes
    // It will fallback on the disk iterator
    // if the key is not present in the batch
    // Note that this iterator is lazy and is
    // not allocating or copying any data from it!
    #[inline]
    pub fn lazy_iter<'a, K, V, I: AsRef<[u8]> + Into<BytesView<'a>> + 'a, E: StdError + Send + Sync + 'static>(
        &'a self,
        column: C,
        mode: IteratorMode,
        iterator: impl Iterator<Item = Result<(I, I), E>> + 'a,
    ) -> impl Iterator<Item = Result<(K, V), BlockchainError>> + 'a
    where
        K: Serializer + 'a,
        V: Serializer + 'a,
    {
        self.lazy_iter_raw::<I, E>(column, mode, iterator)
            .map(|res| {
                let (k_bytes, v_bytes) = res?;

                let k = K::from_bytes_non_strict(k_bytes.as_ref())
                    .context("Failed to deserialize key in snapshot iterator")?;
                let v = V::from_bytes_non_strict(v_bytes.as_ref())
                    .context("Failed to deserialize value in snapshot iterator")?;

                Ok((k, v))
            })
    }

    // Similar to `iter` but only for keys
    // Note that this iterator is lazy and is
    // not allocating or copying any data from it!
    #[inline]
    pub fn lazy_iter_keys<'a, K, I: AsRef<[u8]> + Into<BytesView<'a>> + 'a, E: StdError + Send + Sync + 'static>(
        &'a self,
        column: C,
        mode: IteratorMode,
        iterator: impl Iterator<Item = Result<(I, I), E>> + 'a,
    ) -> impl Iterator<Item = Result<K, BlockchainError>> + 'a
    where
        K: Serializer + 'a
    {
        self.lazy_iter::<K, (), I, E>(column, mode, iterator)
            .map(|res| res.map(|(k, _)| k))
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, convert::Infallible};
    use super::*;

    fn disk_entries(keys: &[u8]) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>), Infallible>> + '_ {
        keys.iter().map(|key| Ok((vec![*key], vec![0])))
    }

    fn assert_entries(snapshot: &Snapshot<u8>, column: u8, disk: &[u8], expected: usize) {
        assert_eq!(snapshot.count_entries(column, disk_entries(disk)).unwrap(), expected);
        assert_eq!(snapshot.is_empty(column, disk_entries(disk)).unwrap(), expected == 0);
    }

    #[test]
    fn snapshot_entries_include_inserts_and_overwrites() {
        let mut snapshot = Snapshot::new(StorageCache::default());
        assert_entries(&snapshot, 0, &[], 0);
        assert_entries(&snapshot, 0, &[1, 2], 2);

        snapshot.put(0, vec![3], vec![30]);
        assert_entries(&snapshot, 0, &[], 1);
        assert_entries(&snapshot, 0, &[1, 2], 3);

        snapshot.put(0, vec![1], vec![10]);
        snapshot.put(0, vec![1], vec![11]);
        assert_entries(&snapshot, 0, &[1, 2], 3);
        assert_entries(&snapshot, 1, &[1, 2], 2);
        assert_entries(&snapshot, 1, &[], 0);
    }

    #[test]
    fn snapshot_entries_apply_deletions_and_reinsertions() {
        let mut snapshot = Snapshot::new(StorageCache::default());
        snapshot.delete(0, vec![9]);
        assert_entries(&snapshot, 0, &[], 0);
        assert_entries(&snapshot, 0, &[1, 2], 2);

        snapshot.delete(0, vec![1]);
        assert_entries(&snapshot, 0, &[1, 2], 1);
        snapshot.delete(0, vec![2]);
        assert_entries(&snapshot, 0, &[1, 2], 0);

        snapshot.put(0, vec![3], vec![30]);
        snapshot.delete(0, vec![3]);
        assert_entries(&snapshot, 0, &[1, 2], 0);

        snapshot.put(0, vec![1], vec![10]);
        assert_entries(&snapshot, 0, &[1, 2], 1);
        snapshot.delete(0, vec![1]);
        assert_entries(&snapshot, 0, &[1, 2], 0);
    }

    #[test]
    fn snapshot_entries_propagate_iterator_errors() {
        use std::io::{Error, ErrorKind};

        fn failing_entries() -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>), Error>> {
            [Ok((vec![1], vec![0])), Err(Error::new(ErrorKind::Other, "iterator failure"))].into_iter()
        }

        let mut snapshot = Snapshot::new(StorageCache::default());
        let error = snapshot.count_entries(0, failing_entries()).unwrap_err();
        assert_eq!(error.to_string(), "iterator failure");

        let error_only = failing_entries().skip(1);
        let error = snapshot.is_empty(0, error_only).unwrap_err();
        assert_eq!(error.to_string(), "iterator failure");

        snapshot.delete(0, vec![1]);
        let error = snapshot.is_empty(0, failing_entries()).unwrap_err();
        assert_eq!(error.to_string(), "iterator failure");

        snapshot.put(0, vec![2], vec![20]);
        let error = snapshot.count_entries(0, failing_entries()).unwrap_err();
        assert_eq!(error.to_string(), "iterator failure");
        assert!(!snapshot.is_empty(0, failing_entries()).unwrap());
    }

    type Entries = BTreeMap<Vec<u8>, Vec<u8>>;

    // Iterate over the entries like the disk would do
    fn select_entries(entries: &Entries, mode: IteratorMode) -> Vec<(Vec<u8>, Vec<u8>)> {
        let (reverse, filter): (bool, Box<dyn Fn(&[u8]) -> bool>) = match mode {
            IteratorMode::Start => (false, Box::new(|_| true)),
            IteratorMode::End => (true, Box::new(|_| true)),
            IteratorMode::From(start, Direction::Forward) => (false, Box::new(move |k| k >= start)),
            IteratorMode::From(start, Direction::Reverse) => (true, Box::new(move |k| k <= start)),
            IteratorMode::WithPrefix(prefix, direction) => (matches!(direction, Direction::Reverse), Box::new(move |k| k.starts_with(prefix))),
            IteratorMode::Range { lower_bound, upper_bound, direction } => (
                matches!(direction, Direction::Reverse),
                Box::new(move |k| lower_bound.is_none_or(|b| k >= b) && upper_bound.is_none_or(|b| k < b))
            ),
        };

        let mut selected: Vec<_> = entries.iter()
            .filter(|(k, _)| filter(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if reverse {
            selected.reverse();
        }

        selected
    }

    #[test]
    fn snapshot_iterator_is_the_same_as_once_written_on_disk() {
        const KEYS: [[u8; 2]; 4] = [[1, 0], [1, 1], [2, 0], [2, 1]];

        let mut modes = vec![IteratorMode::Start, IteratorMode::End];
        for direction in [Direction::Forward, Direction::Reverse] {
            modes.extend([
                IteratorMode::From(&[1, 1], direction),
                IteratorMode::From(&[1, 9], direction),
                IteratorMode::WithPrefix(&[2], direction),
            ]);
            // The last one is an invalid range
            for (lower_bound, upper_bound) in [(None, None), (Some(&[1, 1][..]), None), (None, Some(&[2, 1][..])), (Some(&[1, 1][..]), Some(&[2, 1][..])), (Some(&[2, 0][..]), Some(&[1, 0][..]))] {
                modes.push(IteratorMode::Range { lower_bound, upper_bound, direction });
            }
        }

        // Each key can be on disk or not, and is either untouched, written or deleted by the snapshot
        for state in 0..6usize.pow(KEYS.len() as u32) {
            let mut disk = Entries::new();
            let mut expected = Entries::new();
            let mut snapshot = Snapshot::new(StorageCache::default());
            for (i, key) in KEYS.iter().enumerate() {
                let state = state / 6usize.pow(i as u32) % 6;
                if state >= 3 {
                    disk.insert(key.to_vec(), vec![0]);
                    expected.insert(key.to_vec(), vec![0]);
                }

                match state % 3 {
                    1 => {
                        snapshot.put(0u8, key.to_vec(), vec![1]);
                        expected.insert(key.to_vec(), vec![1]);
                    },
                    2 => {
                        snapshot.delete(0u8, key.to_vec());
                        expected.remove(&key[..]);
                    },
                    _ => {}
                }
            }

            for mode in &modes {
                let iterator = select_entries(&disk, *mode).into_iter().map(Ok::<_, Infallible>);
                let entries = snapshot.lazy_iter_raw(0, *mode, iterator)
                    .map(|res| res.map(|(k, v)| (k.to_vec(), v.to_vec())))
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                assert_eq!(entries, select_entries(&expected, *mode), "mode: {:?}, disk: {:?}", mode, disk);
            }

            let iterator = || select_entries(&disk, IteratorMode::Start).into_iter().map(Ok::<_, Infallible>);
            assert_eq!(snapshot.count_entries(0, iterator()).unwrap(), expected.len());
            assert_eq!(snapshot.is_empty(0, iterator()).unwrap(), expected.is_empty());
        }
    }
}
