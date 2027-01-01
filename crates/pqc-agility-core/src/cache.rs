//! A small time-bounded cache shared by the resolver and the engine.
//!
//! Entries live for the configured key-cache lifetime (`key_cache_ttl_seconds`); a lifetime of 0
//! disables caching. Only values that exist in the stores are cached, so the size is bounded by
//! the registered data; expired entries are swept once the map grows past [`SWEEP_AT`].

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Map size above which an insert first removes expired entries.
const SWEEP_AT: usize = 1024;

pub(crate) struct TtlCache<K, V> {
    map: Mutex<HashMap<K, (V, u64)>>,
    ttl_us: u64,
}

impl<K: Eq + Hash, V: Clone> TtlCache<K, V> {
    pub(crate) fn new(ttl_us: u64) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            ttl_us,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<K, (V, u64)>> {
        // A poisoned lock only means another thread panicked while holding it; the map is still usable.
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get(&self, key: &K, now_us: u64) -> Option<V> {
        self.lock()
            .get(key)
            .filter(|(_, expires)| now_us < *expires)
            .map(|(v, _)| v.clone())
    }

    /// Inserts only if `still_valid` holds, checked while the map is locked: an invalidation that
    /// marks itself before taking the lock either makes it false or removes the entry after.
    pub(crate) fn insert_if(
        &self,
        key: K,
        value: V,
        now_us: u64,
        still_valid: impl FnOnce() -> bool,
    ) {
        self.insert_for_if(key, value, now_us, self.ttl_us, still_valid);
    }

    /// [`Self::insert_for`] and [`Self::insert_if`] together.
    pub(crate) fn insert_for_if(
        &self,
        key: K,
        value: V,
        now_us: u64,
        ttl_us: u64,
        still_valid: impl FnOnce() -> bool,
    ) {
        if ttl_us == 0 {
            return;
        }
        let mut map = self.lock();
        if !still_valid() {
            return;
        }
        if map.len() >= SWEEP_AT {
            map.retain(|_, (_, expires)| now_us < *expires);
        }
        map.insert(key, (value, now_us.saturating_add(ttl_us)));
    }

    pub(crate) fn retain(&self, mut keep: impl FnMut(&K, &V) -> bool) {
        self.lock().retain(|k, (v, _)| keep(k, v));
    }

    pub(crate) fn remove(&self, key: &K) {
        self.lock().remove(key);
    }

    pub(crate) fn clear(&self) {
        self.lock().clear();
    }
}
