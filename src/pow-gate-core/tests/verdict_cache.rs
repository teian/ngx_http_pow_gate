use pow_gate_core::verdict_cache::{Lookup, VerdictCache, MAX_PENDING, MAX_PENDING_PER_GROUP};
use std::time::{Duration, Instant};

const HOUR: Duration = Duration::from_secs(3600);

fn generation(value: Lookup) -> u64 {
    match value {
        Lookup::Start(n) => n,
        other => panic!("expected new lookup, got {other:?}"),
    }
}

/// Look `key` up in its own network and store the verdict.
fn resolve(cache: &mut VerdictCache<u32>, key: u32, verdict: bool, now: Instant) {
    let id = generation(cache.begin(key, key, now));
    cache.complete(&key, id, verdict, now);
}

#[test]
fn refused_addresses_never_crowd_out_a_confirmed_crawler() {
    let now = Instant::now();
    let mut cache = VerdictCache::new(16, HOUR);
    resolve(&mut cache, 1, true, now);
    for key in 1000..10_000 {
        resolve(&mut cache, key, false, now);
    }
    assert_eq!(cache.len(), 17, "one confirmed plus a full refused pool");
    assert_eq!(cache.begin(1, 1, now), Lookup::Cached(true));
    // A crawler seen for the first time is still looked up and confirmed.
    resolve(&mut cache, 2, true, now);
    assert_eq!(cache.begin(2, 2, now), Lookup::Cached(true));
}

#[test]
fn one_network_cannot_occupy_the_resolver() {
    let now = Instant::now();
    let mut cache = VerdictCache::new(16, HOUR);
    let (attacker, crawler) = (7, 8);
    for key in 0..MAX_PENDING_PER_GROUP as u32 {
        generation(cache.begin(100 + key, attacker, now));
    }
    for key in 0..1000 {
        assert_eq!(cache.begin(200 + key, attacker, now), Lookup::Full);
    }
    generation(cache.begin(1, crawler, now));
    assert_eq!(cache.len(), MAX_PENDING_PER_GROUP + 1);
}

#[test]
fn lookups_in_flight_are_bounded_and_leave_room_for_renewals() {
    let now = Instant::now();
    let mut cache = VerdictCache::new(1024, HOUR);
    resolve(&mut cache, 1, true, now);
    let later = now + HOUR / 10 * 8;
    for key in 0..MAX_PENDING as u32 {
        generation(cache.begin(1000 + key, 1000 + key, later));
    }
    assert_eq!(cache.begin(9999, 9999, later), Lookup::Full);
    assert!(matches!(cache.begin(1, 1, later), Lookup::Renew(_)));
}

#[test]
fn a_confirmed_verdict_renews_before_it_expires() {
    let now = Instant::now();
    let mut cache = VerdictCache::new(16, HOUR);
    resolve(&mut cache, 1, true, now);
    assert_eq!(cache.begin(1, 1, now + HOUR / 2), Lookup::Cached(true));
    let due = now + HOUR / 10 * 8;
    let Lookup::Renew(id) = cache.begin(1, 1, due) else {
        panic!("expected a renewal");
    };
    // Still admitted meanwhile, and only one renewal in flight.
    assert_eq!(cache.begin(1, 1, due), Lookup::Cached(true));
    cache.complete(&1, id, true, due);
    assert_eq!(
        cache.begin(1, 1, now + HOUR + HOUR / 4),
        Lookup::Cached(true)
    );
    // Never used past its lifetime when no renewal arrives.
    generation(cache.begin(1, 1, due + HOUR));
}

#[test]
fn a_failed_renewal_withdraws_the_verdict() {
    let now = Instant::now();
    let mut cache = VerdictCache::new(16, HOUR);
    resolve(&mut cache, 1, true, now);
    let due = now + HOUR / 10 * 8;
    let Lookup::Renew(id) = cache.begin(1, 1, due) else {
        panic!("expected a renewal");
    };
    cache.complete(&1, id, false, due);
    assert_eq!(cache.begin(1, 1, due), Lookup::Cached(false));
    // Refusals are short-lived, so a passing DNS fault heals by itself.
    generation(cache.begin(1, 1, due + Duration::from_secs(301)));
}

#[test]
fn pending_lookup_is_deduplicated_and_completed_verdict_is_cached() {
    let now = Instant::now();
    let mut cache = VerdictCache::new(2, Duration::from_secs(30));
    let id = generation(cache.begin(1, 1, now));
    assert_eq!(cache.begin(1, 1, now), Lookup::Cached(false));
    cache.complete(&1, id, true, now);
    assert_eq!(cache.begin(1, 1, now), Lookup::Cached(true));
}

#[test]
fn cancelled_or_stale_lookup_cannot_overwrite_newer_verdict() {
    let now = Instant::now();
    let mut cache = VerdictCache::new(1, Duration::from_secs(1));
    let old = generation(cache.begin(1, 1, now));
    cache.cancel(&1, old);
    let current = generation(cache.begin(1, 1, now));
    cache.complete(&1, old, true, now);
    cache.cancel(&1, old);
    assert_eq!(cache.begin(1, 1, now), Lookup::Cached(false));
    cache.cancel(&1, current);
    assert!(cache.is_empty());
    cache.complete(&1, current, true, now);
    assert!(cache.is_empty(), "late responses must not grow the cache");
}
