//! Stable cookie epochs isolate scopes without accepting legacy credentials.
use sha2::{Digest, Sha256};

/// Length-prefix every field so distinct scopes cannot hash the same encoding.
/// TTL and difficulty are deliberately omitted: assurance is checked on use.
pub fn scoped_name(base: &str, fields: &[&str]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"pow-gate-cookie-scope-v2");
    for field in std::iter::once(base).chain(fields.iter().copied()) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    let digest = hash.finalize();
    let suffix: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
    format!("{base}_{suffix}")
}

/// Most cookie names compared by [`name_digests`]; browsers rarely send more.
const MAX_NAMES: usize = 64;

/// Short digests of the cookie names in the given `Cookie` header values, sorted
/// and without duplicates, leaving out `except`.
///
/// They let the module notice that a browser withheld cookies: the challenge page
/// carries the digests of a cross-site request, the solver sends them back with a
/// same-origin one, and a name that is only in the latter was held back
/// (`SameSite`) or set since. Digests, because `HttpOnly` cookie names are none of
/// the page's business.
pub fn name_digests<'a>(headers: impl Iterator<Item = &'a [u8]>, except: &str) -> Vec<String> {
    let mut names: Vec<String> = headers
        .flat_map(|header| header.split(|b| *b == b';'))
        .map(|pair| {
            let end = pair.iter().position(|b| *b == b'=').unwrap_or(pair.len());
            pair[..end].trim_ascii()
        })
        .filter(|name| !name.is_empty() && *name != except.as_bytes())
        .map(|name| {
            Sha256::digest(name)[..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names.truncate(MAX_NAMES);
    names
}

/// Is a cookie in `now` missing from `seen`, a comma-separated digest list?
pub fn withheld(seen: &str, now: &[String]) -> bool {
    now.iter()
        .any(|name| !seen.split(',').any(|known| known == name))
}
