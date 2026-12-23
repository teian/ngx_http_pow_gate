//! Bounded DNS-verdict cache.
//!
//! Anyone can cause a *negative* verdict: it takes a crawler's User-Agent and an
//! address. Only a real crawler can cause a *positive* one. The two live in
//! separate pools, so negatives never crowd out a confirmed crawler, and a full
//! negative pool drops an old negative instead of refusing new lookups.
//!
//! Lookups in flight are bounded in total and per client network (`group`), so
//! one network with slow reverse DNS cannot occupy the resolver. A positive
//! verdict asks for its renewal while it is still valid; the caller runs renewals
//! apart from first-time lookups, where unknown clients cannot delay them.
//!
//! Generation IDs prevent late DNS replies changing newer entries.

use std::{
    collections::HashMap,
    hash::Hash,
    time::{Duration, Instant},
};

/// Lookups in flight for one cache; more answers `Full`. Counted separately for
/// first-time lookups and renewals, so the former cannot use up the latter.
pub const MAX_PENDING: usize = 128;
/// Of those, how many may belong to one client network.
pub const MAX_PENDING_PER_GROUP: usize = 4;
/// Longest time a negative verdict is kept.
const NEGATIVE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    Cached(bool),
    /// Confirmed and still valid, but due for renewal: look it up again.
    Renew(u64),
    /// Unknown: look it up. Unconfirmed until the result arrives.
    Start(u64),
    /// Unknown, and no lookup may start now.
    Full,
}

struct Pending<K> {
    key: K,
    group: K,
    generation: u64,
    renewal: bool,
}

pub struct VerdictCache<K> {
    confirmed: HashMap<K, Instant>,
    refused: HashMap<K, Instant>,
    pending: Vec<Pending<K>>,
    capacity: usize,
    ttl: Duration,
    negative_ttl: Duration,
    generation: u64,
}

impl<K: Eq + Hash + Clone> VerdictCache<K> {
    /// `capacity` bounds each of the two verdict pools.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            confirmed: HashMap::new(),
            refused: HashMap::new(),
            pending: Vec::new(),
            capacity,
            ttl,
            negative_ttl: ttl.min(NEGATIVE_TTL),
            generation: 0,
        }
    }

    pub fn begin(&mut self, key: K, group: K, now: Instant) -> Lookup {
        if let Some(at) = self.confirmed.get(&key) {
            let age = now.saturating_duration_since(*at);
            if age < self.ttl {
                // Due in the last quarter of its life; at most one in flight.
                if age < self.ttl / 4 * 3 || self.is_pending(&key) {
                    return Lookup::Cached(true);
                }
                return match self.start(key, group, true) {
                    Some(generation) => Lookup::Renew(generation),
                    None => Lookup::Cached(true),
                };
            }
            self.confirmed.remove(&key);
        }
        if let Some(at) = self.refused.get(&key) {
            if now.saturating_duration_since(*at) < self.negative_ttl {
                return Lookup::Cached(false);
            }
            self.refused.remove(&key);
        }
        if self.is_pending(&key) {
            return Lookup::Cached(false);
        }
        match self.start(key, group, false) {
            Some(generation) => Lookup::Start(generation),
            None => Lookup::Full,
        }
    }

    pub fn complete(&mut self, key: &K, generation: u64, verdict: bool, now: Instant) {
        if !self.take(key, generation) {
            return;
        }
        let (ttl, capacity) = (self.ttl, self.capacity);
        if verdict {
            self.refused.remove(key);
            insert(&mut self.confirmed, key.clone(), now, ttl, capacity);
        } else {
            self.confirmed.remove(key);
            let ttl = self.negative_ttl;
            insert(&mut self.refused, key.clone(), now, ttl, capacity);
        }
    }

    /// The lookup never ran. A confirmed verdict stays until its TTL.
    pub fn cancel(&mut self, key: &K, generation: u64) {
        self.take(key, generation);
    }

    pub fn len(&self) -> usize {
        self.confirmed.len() + self.refused.len() + self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn is_pending(&self, key: &K) -> bool {
        self.pending.iter().any(|lookup| lookup.key == *key)
    }

    fn start(&mut self, key: K, group: K, renewal: bool) -> Option<u64> {
        let (mut total, mut of_group) = (0, 0);
        for lookup in self.pending.iter().filter(|p| p.renewal == renewal) {
            total += 1;
            of_group += usize::from(lookup.group == group);
        }
        if total >= MAX_PENDING || of_group >= MAX_PENDING_PER_GROUP {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        self.pending.push(Pending {
            key,
            group,
            generation: self.generation,
            renewal,
        });
        Some(self.generation)
    }

    fn take(&mut self, key: &K, generation: u64) -> bool {
        let found = self
            .pending
            .iter()
            .position(|lookup| lookup.generation == generation && lookup.key == *key);
        if let Some(index) = found {
            self.pending.swap_remove(index);
        }
        found.is_some()
    }
}

/// Insert into a bounded pool. A full one first drops what has expired, then one
/// arbitrary entry. Runs once per finished lookup, not per request.
fn insert<K: Eq + Hash + Clone>(
    pool: &mut HashMap<K, Instant>,
    key: K,
    now: Instant,
    ttl: Duration,
    capacity: usize,
) {
    if capacity == 0 {
        return;
    }
    if pool.len() >= capacity && !pool.contains_key(&key) {
        pool.retain(|_, at| now.saturating_duration_since(*at) < ttl);
        if pool.len() >= capacity {
            if let Some(victim) = pool.keys().next().cloned() {
                pool.remove(&victim);
            }
        }
    }
    pool.insert(key, now);
}
