use pow_gate_core::redemption::{
    client_tag, consume, consume_for, id, Client, Entry, Outcome, Quota,
};
#[test]
fn one_use_and_expired_slots_are_reclaimed() {
    let mut entries = vec![Entry::default(); 4];
    assert_eq!(
        consume(&mut entries, id("challenge"), 120, 100),
        Outcome::Accepted
    );
    assert_eq!(
        consume(&mut entries, id("challenge"), 120, 119),
        Outcome::Reused
    );
    assert_eq!(
        consume(&mut entries, id("challenge"), 120, 120),
        Outcome::Expired
    );
    assert_eq!(
        consume(&mut entries, id("new"), 200, 120),
        Outcome::Accepted
    );
}
#[test]
fn capacity_exhaustion_never_evicts_live_entries() {
    let mut entries = vec![Entry::default(); 2];
    assert_eq!(consume(&mut entries, id("a"), 120, 100), Outcome::Accepted);
    assert_eq!(consume(&mut entries, id("b"), 120, 100), Outcome::Accepted);
    assert_eq!(consume(&mut entries, id("c"), 120, 100), Outcome::Full);
    assert_eq!(consume(&mut entries, id("a"), 120, 100), Outcome::Reused);
    assert_eq!(consume(&mut entries, id("c"), 240, 120), Outcome::Accepted);
    assert_eq!(consume(&mut [], id("c"), 240, 120), Outcome::Full);
}
#[test]
fn expired_holes_do_not_hide_live_duplicate_entries() {
    let mut entries = vec![Entry::default(); 4];
    let first = [0u8; 32];
    let mut second = first;
    second[31] = 1;
    assert_eq!(consume(&mut entries, first, 110, 100), Outcome::Accepted);
    assert_eq!(consume(&mut entries, second, 200, 100), Outcome::Accepted);
    assert_eq!(consume(&mut entries, second, 200, 110), Outcome::Reused);
}
#[test]
fn concurrent_redemption_has_exactly_one_winner_under_shared_lock() {
    use std::sync::{Arc, Barrier, Mutex};
    let entries = Arc::new(Mutex::new(vec![Entry::default(); 32]));
    let barrier = Arc::new(Barrier::new(32));
    let threads: Vec<_> = (0..32)
        .map(|_| {
            let entries = entries.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                consume(&mut entries.lock().unwrap(), id("same-token"), 200, 100)
            })
        })
        .collect();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| **r == Outcome::Accepted).count(),
        1
    );
    assert_eq!(
        results.iter().filter(|r| **r == Outcome::Reused).count(),
        31
    );
}
#[test]
fn table_fits_fixed_two_mib_zone() {
    // Both ledgers plus the quota table, with room for nginx's slab metadata.
    let tables =
        std::mem::size_of::<Entry>() * (32_768 + 16_384) + std::mem::size_of::<Quota>() * 32_768;
    assert!(tables + 48 < 1_900_000, "{tables}");
}

#[test]
fn saturated_probe_window_fails_closed_even_with_free_slots_elsewhere() {
    let mut entries = vec![Entry::default(); 128];
    for value in 0..64u8 {
        let mut id = [0u8; 32];
        id[31] = value;
        assert_eq!(consume(&mut entries, id, 200, 100), Outcome::Accepted);
    }
    let mut overflow = [0u8; 32];
    overflow[31] = 64;
    assert_eq!(consume(&mut entries, overflow, 200, 100), Outcome::Full);
    assert_eq!(consume(&mut entries, [0u8; 32], 200, 100), Outcome::Reused);
}

fn client(tag: u64) -> Client {
    Client {
        tag,
        limit: 3,
        window: 120,
    }
}

#[test]
fn one_client_cannot_take_more_than_its_share() {
    let mut entries = vec![Entry::default(); 256];
    let mut quotas = vec![Quota::default(); 256];
    let mut redeem = |tag, token: &str, now| {
        consume_for(
            &mut entries,
            &mut quotas,
            client(tag),
            id(token),
            now + 120,
            now,
        )
    };
    for token in ["a", "b", "c"] {
        assert_eq!(redeem(1, token, 100), Outcome::Accepted);
    }
    assert_eq!(redeem(1, "d", 100), Outcome::Limited);
    // A replay is still called a replay, and does not depend on the quota.
    assert_eq!(redeem(1, "a", 100), Outcome::Reused);
    // Others are unaffected; a refused token is not spent.
    assert_eq!(redeem(2, "d", 100), Outcome::Accepted);
    // A new window grants a fresh share even without a pause.
    assert_eq!(redeem(1, "e", 219), Outcome::Limited);
    assert_eq!(redeem(1, "e", 220), Outcome::Accepted);
}

#[test]
fn rejected_redemptions_are_not_charged() {
    let mut entries = vec![Entry::default(); 256];
    let mut quotas = vec![Quota::default(); 256];
    let mut redeem = |token: &str, expires| {
        consume_for(
            &mut entries,
            &mut quotas,
            client(1),
            id(token),
            expires,
            100,
        )
    };
    assert_eq!(redeem("a", 220), Outcome::Accepted);
    for _ in 0..10 {
        assert_eq!(redeem("a", 220), Outcome::Reused);
        assert_eq!(redeem("late", 100), Outcome::Expired);
    }
    assert_eq!(redeem("b", 220), Outcome::Accepted);
    assert_eq!(redeem("c", 220), Outcome::Accepted);
    assert_eq!(redeem("d", 220), Outcome::Limited);
}

#[test]
fn a_limit_of_zero_and_a_full_quota_table_do_not_block_redemption() {
    let mut entries = vec![Entry::default(); 256];
    let mut quotas = vec![Quota::default(); 1];
    let unlimited = Client {
        limit: 0,
        ..client(1)
    };
    for token in 0..10 {
        let id = id(&format!("u{token}"));
        assert_eq!(
            consume_for(&mut entries, &mut quotas, unlimited, id, 220, 100),
            Outcome::Accepted
        );
    }
    for tag in 0..10 {
        let id = id(&format!("t{tag}"));
        assert_eq!(
            consume_for(&mut entries, &mut quotas, client(tag), id, 220, 100),
            Outcome::Accepted
        );
    }
}

#[test]
fn a_client_is_one_ipv4_address_or_one_ipv6_64() {
    let tag = |ip: &str| client_tag(&[7; 32], ip.parse().unwrap());
    assert_eq!(tag("2001:db8:1:2::1"), tag("2001:db8:1:2:ffff:1:2:3"));
    assert_ne!(tag("2001:db8:1:2::1"), tag("2001:db8:1:3::1"));
    assert_ne!(tag("192.0.2.1"), tag("192.0.2.2"));
    assert_eq!(tag("192.0.2.1"), tag("::ffff:192.0.2.1"));
    assert_ne!(
        tag("192.0.2.1"),
        client_tag(&[8; 32], "192.0.2.1".parse().unwrap()),
        "tags are salted per store"
    );
}
