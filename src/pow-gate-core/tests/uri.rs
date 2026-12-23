//! URI predicate tests. Own test crate; public API only.

use pow_gate_core::uri::{escape_attribute, same_site_path};

#[test]
fn a_safe_path_cannot_become_another_url_inside_an_attribute() {
    // Allowed as a path, but an HTML parser would decode it to `//evil.example/`.
    let path = "/&sol;evil.example/?a=1&b=2";
    assert!(same_site_path(path));
    assert_eq!(
        escape_attribute(path),
        "/&amp;sol;evil.example/?a=1&amp;b=2"
    );
    assert_eq!(escape_attribute("/plain/path?x=1"), "/plain/path?x=1");
    assert_eq!(escape_attribute("\"'<>"), "&quot;&#39;&lt;&gt;");
}
