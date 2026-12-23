//! Captured-request (POST replay) tests. Own test crate; public API only.

use pow_gate_core::replay::{
    cross_site_tag, from_same_origin, inject, insertion_point, method_replayable, Captured,
    CROSS_SITE_ID, SCRIPT_ID,
};

fn payload_of(method: &str, url: &str, ct: &str, body: &[u8]) -> String {
    Captured::new(method, url, ct, body)
        .unwrap_or_else(|| panic!("{method} {url} should be capturable"))
        .payload()
}

#[test]
fn payload_carries_method_url_type_and_body() {
    let p = payload_of(
        "POST",
        "/order?ref=mail",
        "application/x-www-form-urlencoded",
        b"qty=2&note=hi",
    );
    let v: serde_json::Value = serde_json::from_str(&p).expect("valid json");
    assert_eq!(v["method"], "POST");
    assert_eq!(v["url"], "/order?ref=mail");
    assert_eq!(v["type"], "application/x-www-form-urlencoded");
    // base64url of the body, no padding
    assert_eq!(v["body"], "cXR5PTImbm90ZT1oaQ");
    let decoded = pow_gate_core::codec::unb64url(v["body"].as_str().unwrap()).unwrap();
    assert_eq!(decoded, b"qty=2&note=hi");
}

#[test]
fn every_method_that_can_carry_data_is_replayed() {
    // Deny-list, not allow-list: the declared body decides, not a verb table.
    for m in [
        "POST",
        "post",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",
        "REPORT",
        "SEARCH",
        "PROPFIND",
        "PROPPATCH",
        "LOCK",
        "MKCOL",
        "WHATEVER",
    ] {
        assert!(method_replayable(m), "{m} should be replayable");
        assert!(Captured::new(m, "/x", "", b"a").is_some());
    }
    // …except the ones with nothing to keep, plus junk tokens.
    for m in [
        "GET", "get", "HEAD", "TRACE", "CONNECT", "", "PO ST", "P\rST", "PUT2",
    ] {
        assert!(!method_replayable(m), "{m:?} must not be replayed");
        assert!(Captured::new(m, "/x", "", b"a").is_none());
    }
}

#[test]
fn the_method_is_echoed_verbatim() {
    // HTTP methods are case-sensitive — a replay must not "normalize" one.
    let p = payload_of("PropFind", "/x", "", b"a");
    let v: serde_json::Value = serde_json::from_str(&p).unwrap();
    assert_eq!(v["method"], "PropFind");
}

#[test]
fn only_same_site_paths_are_replayed() {
    // A cross-origin or otherwise unsafe target degrades to no replay at all —
    // the client just gets the plain challenge page.
    for bad in [
        "//evil.example/x",
        "http://evil.example/x",
        "relative",
        "/a b",
        "/a\"b",
        "/<script>",
        "/a\\b",
        "/a\r\nX: 1",
    ] {
        assert!(Captured::new("POST", bad, "", b"a").is_none(), "{bad:?}");
    }
}

#[test]
fn payload_can_never_close_its_script_block() {
    // Everything hostile arrives through the Content-Type here (the URL is held
    // to same_site_path, the body is base64) — it must come out escaped.
    let p = payload_of("POST", "/x", "text/plain</script><script>alert(1)", b"");
    assert!(!p.contains('<'), "payload must not contain a raw '<': {p}");
    assert!(!p.contains('>'));
    assert!(!p.contains('&'));
    // …and still be the value it was, once parsed as JSON
    let v: serde_json::Value = serde_json::from_str(&p).unwrap();
    assert_eq!(v["type"], "text/plain</script><script>alert(1)");
}

#[test]
fn control_bytes_are_stripped_from_the_content_type() {
    let p = payload_of("POST", "/x", "text/plain\r\nX-Injected: 1", b"");
    let v: serde_json::Value = serde_json::from_str(&p).unwrap();
    assert_eq!(v["type"], "text/plainX-Injected: 1");
}

#[test]
fn injected_before_the_closing_body_tag() {
    let page = b"<html><body><p>hi</p></BODY></html>\n";
    let tag = Captured::new("POST", "/x", "", b"a").unwrap().script_tag();
    let out = String::from_utf8(inject(page, &tag)).unwrap();
    assert!(out.contains(&format!("id=\"{SCRIPT_ID}\"")));
    let script_at = out.find("<script").unwrap();
    let body_at = out.to_lowercase().rfind("</body>").unwrap();
    assert!(script_at < body_at, "script must precede </body>: {out}");
    assert!(out.ends_with("</BODY></html>\n"));
}

#[test]
fn page_without_a_body_tag_still_gets_the_payload() {
    let tag = Captured::new("POST", "/x", "", b"a").unwrap().script_tag();
    let out = String::from_utf8(inject(b"just text", &tag)).unwrap();
    assert!(out.starts_with("just text"));
    assert!(out.contains(&format!("id=\"{SCRIPT_ID}\"")));
}

#[test]
fn fetch_metadata_decides_whether_a_request_is_the_sites_own() {
    let host = Some("site.example");
    let own = Some("https://site.example");
    let foreign = Some("https://evil.example");
    let from = |site, origin| from_same_origin(Some(site), origin, host, true);
    assert!(from("same-origin", own));
    // `Referrer-Policy: no-referrer` turns a same-origin form's Origin to null.
    assert!(from("same-origin", Some("null")));
    for origin in [own, foreign, None] {
        assert!(!from("cross-site", origin));
        assert!(!from("same-site", origin));
        assert!(!from("unknown-value", origin));
    }
    assert!(from("none", None));
    assert!(from("none", own));
    assert!(!from("none", foreign));
    assert!(!from("none", Some("null")));
}

#[test]
fn without_fetch_metadata_the_origin_has_to_match_the_host() {
    let own = |origin, host, tls| from_same_origin(None, Some(origin), Some(host), tls);
    assert!(own("https://site.example", "site.example", true));
    assert!(own("https://Site.Example", "site.example:443", true));
    assert!(own("https://site.example:8443", "site.example:8443", true));
    assert!(own("http://site.example", "site.example:80", false));
    // TLS may have ended at a proxy in front of nginx.
    assert!(own("https://site.example", "site.example", false));
    assert!(own(
        "http://[2001:db8::1]:8080",
        "[2001:db8::1]:8080",
        false
    ));

    assert!(!own("http://site.example", "site.example", true));
    assert!(!own("https://site.example:8443", "site.example", true));
    assert!(!own("https://evil.example", "site.example", true));
    assert!(!own(
        "https://site.example.evil.example",
        "site.example",
        true
    ));
    for junk in ["null", "", "site.example", "://site.example", "file://"] {
        assert!(!own(junk, "site.example", false), "{junk:?}");
    }
    assert!(!own("https://", "", false));
    assert!(!from_same_origin(None, None, Some("site.example"), true));
    assert!(!from_same_origin(
        None,
        Some("https://site.example"),
        None,
        true
    ));
}

#[test]
fn the_page_can_be_sent_around_the_tag() {
    for page in [&b"<html><body>x</body></html>"[..], b"no body element"] {
        let at = insertion_point(page);
        let around = [&page[..at], b"TAG", &page[at..]].concat();
        assert_eq!(around, inject(page, "TAG"));
    }
}

#[test]
fn a_foreign_request_is_marked_with_its_method_and_cookies() {
    let parse = |tag: &str| -> serde_json::Value {
        let start = tag.find('>').unwrap() + 1;
        assert!(tag.contains(&format!("id=\"{CROSS_SITE_ID}\"")));
        serde_json::from_str(&tag[start..tag.rfind("</script>").unwrap()]).unwrap()
    };
    let marked = parse(&cross_site_tag("GET", Some(&["aa".into(), "bb".into()])));
    assert_eq!(marked["method"], "GET");
    assert_eq!(marked["cookies"], "aa,bb");
    // Arrived without cookies: still to be compared, so not the same as absent.
    assert_eq!(parse(&cross_site_tag("GET", Some(&[])))["cookies"], "");
    assert!(parse(&cross_site_tag("POST", None))
        .get("cookies")
        .is_none());
}
