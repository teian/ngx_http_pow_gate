//! Bounded one-use ledger. The caller MUST hold a process-shared lock throughout
//! `consume`; nginx supplies its shared-memory slab mutex and samples a
//! nondecreasing shared clock inside that lock. Expired slots can be
//! reused, but live entries are never evicted, including when capacity runs out.
//!
//! Because a live entry is never evicted, whoever fills the table locks everyone
//! else out until entries expire. [`consume_for`] therefore charges each entry to
//! the client network that redeemed it and stops a network at a fixed share.

use std::net::IpAddr;

use sha2::{Digest, Sha256};

use crate::context::AddressPolicy;

/// Longest run of slots one operation examines in either table: a bounded
/// critical section prevents overload from monopolising workers.
const PROBES: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Entry {
    /// Half of the token's SHA-256; the other half selects the slot. 128 bits
    /// keep an accidental match (a fresh token refused as reused) negligible,
    /// and a truncated identifier can never let a spent token through.
    id: [u8; 16],
    expires: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Reused,
    Full,
    Expired,
    /// This client network already holds its share of the ledger.
    Limited,
}

pub fn id(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// The part of [`id`] an entry stores.
fn stored(id: &[u8; 32]) -> [u8; 16] {
    id[16..].try_into().unwrap()
}

fn start(id: &[u8; 32], slots: usize) -> usize {
    u64::from_be_bytes(id[..8].try_into().unwrap()) as usize % slots
}

fn is_spent(entries: &[Entry], id: &[u8; 32], now: i64) -> bool {
    if entries.is_empty() {
        return false;
    }
    let (start, stored) = (start(id, entries.len()), stored(id));
    (0..entries.len().min(PROBES)).any(|probe| {
        let entry = &entries[(start + probe) % entries.len()];
        entry.expires > now && entry.id == stored
    })
}

/// Key on the authenticated challenge token, NOT its solution nonce: two
/// different valid nonces for a challenge still redeem the same ledger entry.
pub fn consume(entries: &mut [Entry], id: [u8; 32], expires: i64, now: i64) -> Outcome {
    if expires <= now {
        return Outcome::Expired;
    }
    if entries.is_empty() {
        return Outcome::Full;
    }
    let (start, stored) = (start(&id, entries.len()), stored(&id));
    let mut free = None;
    for probe in 0..entries.len().min(PROBES) {
        let index = (start + probe) % entries.len();
        let entry = &entries[index];
        if entry.expires > now && entry.id == stored {
            return Outcome::Reused;
        }
        if entry.expires <= now && free.is_none() {
            free = Some(index);
        }
    }
    match free {
        Some(index) => {
            entries[index] = Entry {
                id: stored,
                expires,
            };
            Outcome::Accepted
        }
        None => Outcome::Full,
    }
}

/// Redemptions of one client network in the current window.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Quota {
    client: u64,
    /// End of the window, Unix seconds (32 bits last until 2106).
    until: u32,
    count: u32,
}

/// Who is redeeming, and how much of the ledger they may hold.
#[derive(Clone, Copy)]
pub struct Client {
    /// See [`client_tag`].
    pub tag: u64,
    /// Accepted redemptions per window; 0 means no limit.
    pub limit: u32,
    /// Window length in seconds: the lifetime of a ledger entry.
    pub window: i64,
}

/// Opaque tag of the network a client redeems from: one IPv4 address, or one
/// IPv6 /64, inside which a single host picks addresses freely. Salted with the
/// store's random issuer, so nobody can aim for another network's tag.
pub fn client_tag(issuer: &[u8; 32], ip: IpAddr) -> u64 {
    let network = AddressPolicy {
        ipv4_prefix: 32,
        ipv6_prefix: 64,
    }
    .network(ip)
    .unwrap_or(ip);
    let mut hash = Sha256::new();
    hash.update(b"pow-gate-quota|");
    hash.update(issuer);
    match network {
        IpAddr::V4(v4) => hash.update(v4.octets()),
        IpAddr::V6(v6) => hash.update(v6.octets()),
    }
    u64::from_be_bytes(hash.finalize()[..8].try_into().unwrap())
}

/// [`consume`], charged to `client`. The window is fixed, not sliding: a busy
/// shared address gets a fresh share every window instead of being shut out for
/// as long as its users keep coming, and a network never holds more than two
/// shares at once.
///
/// When no quota slot is free the redemption is not charged: that takes as many
/// distinct networks as the table has slots, and one-use is enforced regardless.
pub fn consume_for(
    entries: &mut [Entry],
    quotas: &mut [Quota],
    client: Client,
    id: [u8; 32],
    expires: i64,
    now: i64,
) -> Outcome {
    if client.limit == 0 || quotas.is_empty() {
        return consume(entries, id, expires, now);
    }
    let start = client.tag as usize % quotas.len();
    let (mut own, mut free) = (None, None);
    for probe in 0..quotas.len().min(PROBES) {
        let index = (start + probe) % quotas.len();
        if i64::from(quotas[index].until) <= now {
            free = free.or(Some(index));
        } else if quotas[index].client == client.tag {
            own = Some(index);
            break;
        }
    }
    if own.is_some_and(|index| quotas[index].count >= client.limit) {
        return if expires <= now {
            Outcome::Expired
        } else if is_spent(entries, &id, now) {
            Outcome::Reused
        } else {
            Outcome::Limited
        };
    }
    let outcome = consume(entries, id, expires, now);
    if outcome == Outcome::Accepted {
        if let Some(index) = own {
            quotas[index].count += 1;
        } else if let Some(index) = free {
            quotas[index] = Quota {
                client: client.tag,
                until: u32::try_from(now.saturating_add(client.window)).unwrap_or(u32::MAX),
                count: 1,
            };
        }
    }
    outcome
}

/// Random store identity, generated only when nginx creates a fresh zone.
pub fn issuer() -> Option<[u8; 32]> {
    let mut id = [0u8; 32];
    getrandom::fill(&mut id).ok()?;
    Some(id)
}
