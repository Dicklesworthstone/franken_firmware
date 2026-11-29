//! Bounded in-memory credential custody available in the default build.
//!
//! Identity slots are preallocated and never recycled for a different handle. A removal wipes the
//! value through `SecretValue::drop`, releases its value-byte charge, and leaves a generation
//! tombstone in the same slot. Reinsertion must advance that generation, so a stale compare-and-swap
//! cannot replace a newly admitted value after remove/reinsert. Lookup work is bounded by the slot
//! limit. Secrets and handle labels are never included in this store's `Debug` output.
//!
//! The byte budget counts each owned `Vec`'s capacity, not only its initialized length. Slot storage
//! and handle allocations are reported separately by [`SecretStoreUsage`]. These are retained
//! allocations, not total process or allocator overhead, nor the caller's transient replacement
//! buffer. This store performs no I/O and is not a durable or encrypted credential vault.
//! `FleetControlOwner::boot_bounded` composes it with the existing single journal and peer custody;
//! the journal's durable peer admission versions remain separate from these in-process generations.

use std::fmt;

use super::secret_store::{
    Generation, MAX_SECRET_LEN, SecretError, SecretHandle, SecretMeta, SecretStore, SecretValue,
};

/// Hard ceiling, including the explicit fleet profile's 32 remote identities and one local panel.
pub const MAX_BOUNDED_SECRET_HANDLES: usize = 33;
pub const MAX_BOUNDED_SECRET_BYTES: usize = MAX_BOUNDED_SECRET_HANDLES * MAX_SECRET_LEN;

/// Explicit retained-resource limits. A zero limit is a valid deny-all configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretStoreLimits {
    max_handles: usize,
    max_secret_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecretStoreConfigError {
    #[error("requested {requested} secret handles, above the {max}-handle ceiling")]
    HandleLimit { requested: usize, max: usize },
    #[error("requested a {requested}-byte secret budget, above the {max}-byte ceiling")]
    ByteLimit { requested: usize, max: usize },
}

impl SecretStoreLimits {
    /// Validate before allocating the fixed slot array. No oversized request is silently clamped.
    pub const fn new(
        max_handles: usize,
        max_secret_bytes: usize,
    ) -> Result<Self, SecretStoreConfigError> {
        if max_handles > MAX_BOUNDED_SECRET_HANDLES {
            return Err(SecretStoreConfigError::HandleLimit {
                requested: max_handles,
                max: MAX_BOUNDED_SECRET_HANDLES,
            });
        }
        if max_secret_bytes > MAX_BOUNDED_SECRET_BYTES {
            return Err(SecretStoreConfigError::ByteLimit {
                requested: max_secret_bytes,
                max: MAX_BOUNDED_SECRET_BYTES,
            });
        }
        Ok(Self {
            max_handles,
            max_secret_bytes,
        })
    }

    #[must_use]
    pub const fn max_handles(self) -> usize {
        self.max_handles
    }

    #[must_use]
    pub const fn max_secret_bytes(self) -> usize {
        self.max_secret_bytes
    }
}

/// Retained store allocations and identity use. No secret or label is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretStoreUsage {
    pub live_entries: usize,
    pub tombstones: usize,
    /// Live plus revoked identities; removing a value never releases this slot.
    pub occupied_handles: usize,
    pub retained_secret_bytes: usize,
    /// Heap capacities of the bounded validated labels, including those of tombstones.
    pub retained_handle_bytes: usize,
    /// Complete fixed slot array, including unused slots; excludes allocator bookkeeping.
    pub slot_bytes: usize,
}

struct Entry {
    handle: SecretHandle,
    generation: Generation,
    value: Option<SecretValue>,
}

/// A fixed-capacity store for application credentials. No fixture key or default credential exists.
pub struct BoundedSecretStore {
    limits: SecretStoreLimits,
    slots: Box<[Option<Entry>]>,
    secret_bytes: usize,
}

impl BoundedSecretStore {
    #[must_use]
    pub fn new(limits: SecretStoreLimits) -> Self {
        let slots = std::iter::repeat_with(|| None)
            .take(limits.max_handles)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            limits,
            slots,
            secret_bytes: 0,
        }
    }

    #[must_use]
    pub const fn limits(&self) -> SecretStoreLimits {
        self.limits
    }

    #[must_use]
    pub fn usage(&self) -> SecretStoreUsage {
        let mut usage = SecretStoreUsage {
            live_entries: 0,
            tombstones: 0,
            occupied_handles: 0,
            retained_secret_bytes: self.secret_bytes,
            retained_handle_bytes: 0,
            slot_bytes: std::mem::size_of_val(self.slots.as_ref()),
        };
        for entry in self.slots.iter().flatten() {
            usage.occupied_handles += 1;
            usage.retained_handle_bytes += entry.handle.owned_heap_bytes();
            if entry.value.is_some() {
                usage.live_entries += 1;
            } else {
                usage.tombstones += 1;
            }
        }
        usage
    }

    fn index(&self, handle: &SecretHandle) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|entry| entry.handle == *handle))
    }

    fn live(&self, handle: &SecretHandle) -> Result<(&Entry, &SecretValue), SecretError> {
        self.index(handle)
            .and_then(|index| self.slots[index].as_ref())
            .and_then(|entry| entry.value.as_ref().map(|value| (entry, value)))
            .ok_or_else(|| SecretError::NotFound {
                handle: handle.clone(),
            })
    }

    fn capacity_after(&self, removed: usize, added: usize) -> Result<usize, SecretError> {
        let required = self
            .secret_bytes
            .checked_sub(removed)
            .and_then(|current| current.checked_add(added));
        match required {
            Some(bytes) if bytes <= self.limits.max_secret_bytes => Ok(bytes),
            _ => Err(SecretError::ByteBudgetExceeded {
                required: required.unwrap_or(usize::MAX),
                max: self.limits.max_secret_bytes,
            }),
        }
    }
}

impl fmt::Debug for BoundedSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedSecretStore")
            .field("limits", &self.limits)
            .field("usage", &self.usage())
            .finish()
    }
}

impl SecretStore for BoundedSecretStore {
    fn insert(
        &mut self,
        handle: &SecretHandle,
        value: SecretValue,
    ) -> Result<Generation, SecretError> {
        let (index, generation) =
            if let Some(index) = self.index(handle) {
                let entry = self.slots[index]
                    .as_ref()
                    .ok_or_else(|| SecretError::NotFound {
                        handle: handle.clone(),
                    })?;
                if entry.value.is_some() {
                    return Err(SecretError::AlreadyExists {
                        handle: handle.clone(),
                    });
                }
                let next = entry.generation.successor().ok_or_else(|| {
                    SecretError::GenerationExhausted {
                        handle: handle.clone(),
                    }
                })?;
                (index, next)
            } else {
                let index =
                    self.slots
                        .iter()
                        .position(Option::is_none)
                        .ok_or(SecretError::StoreFull {
                            max: self.limits.max_handles,
                        })?;
                (index, Generation::FIRST)
            };
        let required = self.capacity_after(0, value.retained_heap_bytes())?;
        if let Some(entry) = self.slots[index].as_mut() {
            entry.generation = generation;
            entry.value = Some(value);
        } else {
            self.slots[index] = Some(Entry {
                handle: handle.clone(),
                generation,
                value: Some(value),
            });
        }
        self.secret_bytes = required;
        Ok(generation)
    }

    fn replace(
        &mut self,
        handle: &SecretHandle,
        value: SecretValue,
        expected: Generation,
    ) -> Result<Generation, SecretError> {
        let (entry, current) = self.live(handle)?;
        if entry.generation != expected {
            return Err(SecretError::StaleGeneration {
                handle: handle.clone(),
                expected: expected.get(),
                actual: entry.generation.get(),
            });
        }
        let next =
            entry
                .generation
                .successor()
                .ok_or_else(|| SecretError::GenerationExhausted {
                    handle: handle.clone(),
                })?;
        let required =
            self.capacity_after(current.retained_heap_bytes(), value.retained_heap_bytes())?;
        let entry = self
            .slots
            .iter_mut()
            .flatten()
            .find(|entry| entry.handle == *handle)
            .ok_or_else(|| SecretError::NotFound {
                handle: handle.clone(),
            })?;
        entry.value = Some(value);
        entry.generation = next;
        self.secret_bytes = required;
        Ok(next)
    }

    fn remove(&mut self, handle: &SecretHandle) -> Result<(), SecretError> {
        let entry = self
            .slots
            .iter_mut()
            .flatten()
            .find(|entry| entry.handle == *handle)
            .ok_or_else(|| SecretError::NotFound {
                handle: handle.clone(),
            })?;
        let value = entry.value.take().ok_or_else(|| SecretError::NotFound {
            handle: handle.clone(),
        })?;
        self.secret_bytes -= value.retained_heap_bytes();
        // The value is wiped by its existing Drop. The slot and generation are deliberately retained.
        drop(value);
        Ok(())
    }

    fn generation(&self, handle: &SecretHandle) -> Result<Generation, SecretError> {
        self.live(handle).map(|(entry, _)| entry.generation)
    }

    fn with_secret<R>(
        &self,
        handle: &SecretHandle,
        f: impl FnOnce(Generation, &[u8]) -> R,
    ) -> Result<R, SecretError> {
        let (entry, value) = self.live(handle)?;
        Ok(f(entry.generation, value.expose()))
    }

    fn list(&self) -> Vec<SecretMeta> {
        let mut live: Vec<_> = self
            .slots
            .iter()
            .flatten()
            .filter_map(|entry| {
                entry.value.as_ref().map(|value| SecretMeta {
                    handle: entry.handle.clone(),
                    generation: entry.generation,
                    byte_len: value.byte_len(),
                })
            })
            .collect();
        live.sort_by(|left, right| left.handle.cmp(&right.handle));
        live
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::secret_store::SecretKind;

    #[test]
    fn exhausted_generations_never_wrap_after_replace_or_revoke() {
        assert!(Generation::from_persisted(0).is_none());
        let last = Generation::from_persisted(u64::MAX).unwrap();
        let handle = SecretHandle::new(SecretKind::ControlPeerKey, "exhausted").unwrap();
        let mut store = BoundedSecretStore::new(SecretStoreLimits::new(1, 16).unwrap());
        store
            .insert(&handle, SecretValue::new(b"original".to_vec()).unwrap())
            .unwrap();
        store.slots[0].as_mut().unwrap().generation = last;
        let before = store.usage();
        assert!(matches!(
            store.replace(&handle, SecretValue::new(b"new".to_vec()).unwrap(), last),
            Err(SecretError::GenerationExhausted { .. })
        ));
        assert_eq!(store.usage(), before);
        assert!(
            store
                .with_secret(&handle, |generation, value| generation == last
                    && value == b"original")
                .unwrap()
        );
        store.remove(&handle).unwrap();
        let tombstone = store.usage();
        assert!(matches!(
            store.insert(&handle, SecretValue::new(b"new".to_vec()).unwrap()),
            Err(SecretError::GenerationExhausted { .. })
        ));
        assert_eq!(store.usage(), tombstone);
        assert!(store.list().is_empty());
    }
}
