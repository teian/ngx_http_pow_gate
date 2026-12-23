//! Cookie-name digests: how the module notices cookies a browser withheld.

use pow_gate_core::cookie::{name_digests, withheld};

fn digests(headers: &[&str]) -> Vec<String> {
    name_digests(headers.iter().map(|h| h.as_bytes()), "clearance")
}

#[test]
fn names_are_compared_whatever_their_order_values_and_headers() {
    let one = digests(&["a=1; b=2; clearance=x"]);
    assert_eq!(one.len(), 2);
    assert!(one.iter().all(|d| d.len() == 8));
    assert_eq!(one, digests(&["b=other", "a=; a=again"]));
    assert!(digests(&["clearance=x", " ; ", ""]).is_empty());
    // Not text, not a pair: must not panic, and still counts as a name.
    assert_eq!(name_digests([&b"\xff\xfe"[..]].into_iter(), "").len(), 1);
}

#[test]
fn only_a_cookie_that_did_not_arrive_before_counts_as_withheld() {
    let seen = digests(&["lax=1; both=2"]).join(",");
    assert!(!withheld(&seen, &digests(&["both=2; lax=1"])));
    assert!(!withheld(&seen, &digests(&["both=2; clearance=new"])));
    assert!(withheld(&seen, &digests(&["both=2; lax=1; strict=3"])));
    assert!(!withheld("", &digests(&[])));
    assert!(withheld("", &digests(&["strict=3"])));
    assert!(withheld("garbage", &digests(&["strict=3"])));
}

#[test]
fn the_digest_list_is_bounded() {
    let many: String = (0..500).map(|i| format!("c{i}=1; ")).collect();
    assert_eq!(digests(&[&many]).len(), 64);
}
