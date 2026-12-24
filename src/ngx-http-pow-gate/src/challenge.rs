//! Challenge-page rendering and the internal `/.pow/` endpoints.
//!
//! When the gate decides a client must prove work, it serves an HTML page (this
//! module) instead of proxying upstream. That page loads the solver, which talks
//! to three internal routes the module owns under `pow_gate_endpoint` (default
//! `/.pow/`):
//!
//!   GET  {endpoint}challenge  → fresh challenge params (difficulty, salt, exp)
//!   GET  {endpoint}solver.js  → the browser proof-of-work + signing client
//!   POST {endpoint}verify     → submit solution + pubkey; sets clearance cookie
//!
//! The crypto behind `/challenge` and `/verify` lives in `src/engine/`.
//!
//! ## Embedded assets
//!
//! Both browser-facing assets are compiled into the module with `include_bytes!`:
//!
//!   * the challenge page  ([`DEFAULT_PAGE`], `assets/challenge.html`) — the
//!     *look*, which the operator MAY override with `pow_gate_page`. If unset,
//!     the embedded page is served (zero extra files).
//!   * the solver script    ([`SOLVER_JS`], `assets/solver.js`) — the *protocol
//!     client*, which is **always served by the module** from the embedded copy.
//!     There is no override directive: the solver must stay in lockstep with the
//!     engine, so it ships with the module.

use ngx::core::Status;
use ngx::ffi::{ngx_conf_t, ngx_http_request_t, ngx_pnalloc, ngx_str_t, ngx_uint_t};
use ngx::http::{HTTPStatus, Request};

use crate::response::{as_bytes, as_str, Part};
use crate::runtime::{self, Cfg};

// Assets live at the repo root; this crate is two levels down (crates/<name>/),
// so embed them via CARGO_MANIFEST_DIR to stay correct regardless of build CWD.

/// Embedded fallback so the module works with zero config (no `pow_gate_page`).
pub const DEFAULT_PAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/challenge.html"
));

/// The solver, always served by the module at `{endpoint}solver.js`. Compiled in
/// because it is the client half of the proof-of-work protocol and must match the
/// engine; it is not operator-configurable.
pub const SOLVER_JS: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/solver.js"
));

/// An immutable cache key must change for every byte change, including local
/// builds that keep the package version. The content hash alone does that; the
/// version stays out, since every client sees this URL and each release is built
/// for two particular nginx versions. Protocol responses remain no-store.
fn solver_query() -> &'static str {
    use sha2::{Digest, Sha256};
    static QUERY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    QUERY.get_or_init(|| {
        format!(
            "v={}",
            pow_gate_core::codec::b64url(&Sha256::digest(SOLVER_JS))
        )
    })
}

/// Embedded no-JS (meta-refresh) challenge page, served on `challenge:nojs`
/// decisions. Overridable with `pow_gate_nojs_page`. Placeholders
/// (`{{pass_url}}`, `{{delay}}`) are substituted **per request** — the grant
/// token in the pass URL is one-shot — so only the raw template is cached.
pub const DEFAULT_NOJS_PAGE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/challenge-nojs.html"
));

/// Load + cache the challenge page bytes for a location.
///
/// If `path` is empty (no `pow_gate_page`) -> use [`DEFAULT_PAGE`]; otherwise read
/// the file. Either way, substitute the `{{difficulty}}` / `{{endpoint}}`
/// placeholders and copy the rendered bytes into the config pool, so they live
/// for the whole cycle and are not re-read or re-rendered per request.
///
/// Returns `None` when the file cannot be read or the pool allocation fails —
/// the caller turns that into a config error (fail closed at startup, like the
/// HMAC key check), because silently serving the default page would hide a
/// broken `pow_gate_page` from the operator.
pub fn load_page(
    cf: *mut ngx_conf_t,
    path: ngx_str_t,
    difficulty: ngx_uint_t,
    endpoint: ngx_str_t,
) -> Option<ngx_str_t> {
    let raw: Vec<u8> = if path.len == 0 {
        DEFAULT_PAGE.to_vec()
    } else {
        let p = unsafe { as_str(&path) };
        match std::fs::read(p) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("[pow_gate] pow_gate_page: cannot read {p:?}: {e}");
                return None;
            }
        }
    };

    // Protocol upgrades must not run a previously cached solver. This covers
    // the embedded page and existing custom templates using the documented src.
    let versioned = format!("{{{{endpoint}}}}solver.js?{}", solver_query());
    let raw = replace_all(
        &raw,
        b"{{endpoint}}solver.js\"",
        format!("{versioned}\"").as_bytes(),
    );
    let raw = replace_all(
        &raw,
        b"{{endpoint}}solver.js'",
        format!("{versioned}'").as_bytes(),
    );
    let rendered = replace_all(&raw, b"{{difficulty}}", difficulty.to_string().as_bytes());
    let rendered = replace_all(&rendered, b"{{endpoint}}", unsafe { as_bytes(&endpoint) });

    unsafe {
        let data = ngx_pnalloc((*cf).pool, rendered.len()) as *mut u8;
        if data.is_null() {
            return None;
        }
        std::ptr::copy_nonoverlapping(rendered.as_ptr(), data, rendered.len());
        Some(ngx_str_t {
            len: rendered.len(),
            data,
        })
    }
}

/// Load + cache the no-JS challenge template bytes for a location — RAW, no
/// substitution (both its placeholders are per-request). Empty path -> the
/// embedded [`DEFAULT_NOJS_PAGE`]; unreadable file -> `None` (config error,
/// fail closed at startup like `pow_gate_page`).
pub fn load_nojs_page(cf: *mut ngx_conf_t, path: ngx_str_t) -> Option<ngx_str_t> {
    let raw: Vec<u8> = if path.len == 0 {
        DEFAULT_NOJS_PAGE.to_vec()
    } else {
        let p = unsafe { as_str(&path) };
        match std::fs::read(p) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("[pow_gate] pow_gate_nojs_page: cannot read {p:?}: {e}");
                return None;
            }
        }
    };
    unsafe {
        let data = ngx_pnalloc((*cf).pool, raw.len()) as *mut u8;
        if data.is_null() {
            return None;
        }
        std::ptr::copy_nonoverlapping(raw.as_ptr(), data, raw.len());
        Some(ngx_str_t {
            len: raw.len(),
            data,
        })
    }
}

/// Render + serve the no-JS challenge page: substitute the one-shot pass URL
/// and the delay into the cached template. `Cache-Control: no-store` because
/// the embedded grant is time-bound and per-request.
pub fn serve_nojs_page(
    r: &mut Request,
    template: &ngx_str_t,
    pass_url: &str,
    delay: i64,
) -> Status {
    let raw = unsafe { as_bytes(template) };
    let body = replace_all(
        &replace_all(raw, b"{{pass_url}}", pass_url.as_bytes()),
        b"{{delay}}",
        delay.to_string().as_bytes(),
    );
    crate::response::send_and_finish_with_headers(
        r,
        HTTPStatus::OK,
        "text/html; charset=utf-8",
        &body,
        &[("Cache-Control", "no-store")],
    )
}

/// Replace every occurrence of `needle` in `haystack` (no overlap handling
/// needed — the placeholders cannot overlap themselves).
fn replace_all(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len() + 64);
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

/// Serve the challenge page: `200 OK`, `Content-Type: text/html`, body = `page`.
///
/// The page itself then fetches `{endpoint}challenge`, runs the solver from
/// `{endpoint}solver.js`, POSTs `{endpoint}verify`, and reloads on success — the
/// module owns those internal endpoints (routed in [`route_internal`]).
///
/// A page that answers another website's request says so. The solver's reload
/// comes from the protected origin and is therefore same-site, whatever led here.
/// The marker keeps it from repeating a foreign `POST`, and lets it ask first when
/// the reload would send cookies the browser withheld.
pub fn serve_challenge_page(r: &mut Request, cfg: &Cfg, page: &ngx_str_t) -> Status {
    let page = unsafe { as_bytes(page) };
    let method = runtime::method(r);
    let foreign = if matches!(method, "GET" | "HEAD") {
        cfg.confirm_cross_site && runtime::is_cross_site(r)
    } else {
        !runtime::is_same_origin(r)
    };
    let tag = foreign.then(|| {
        let cookies = cfg
            .confirm_cross_site
            .then(|| runtime::cookie_digests(r, &cfg.cookie.name));
        pow_gate_core::replay::cross_site_tag(method, cookies.as_deref())
    });
    let (head, tail) = match tag {
        Some(_) => page.split_at(pow_gate_core::replay::insertion_point(page)),
        None => (page, &[][..]),
    };
    // All callers supply the configuration-pool page_cache. Its nginx cycle
    // remains alive while any request (including buffered output) uses it.
    unsafe {
        crate::response::send_shared_and_finish(
            r,
            HTTPStatus::OK,
            "text/html; charset=utf-8",
            &[
                Part::Shared(head),
                Part::Copied(tag.as_deref().unwrap_or("").as_bytes()),
                Part::Shared(tail),
            ],
            &[],
        )
    }
}

/// Dispatch a request to `{endpoint}*` to the right engine handler.
///
/// `difficulty` is the effective PoW difficulty for THIS client (the
/// `challenge:<N>`/`challenge:js` decision override already applied), so
/// `/challenge` issues what the decision demands. `nojs_template` backs the
/// `pass` endpoint's too-early re-challenge.
///
/// `suffix` is client-chosen bytes. The whole prefix is the module's: these
/// routes are served before any decision or clearance check, so a suffix that is
/// not one of them must end here instead of reaching the upstream unchecked.
pub fn route_internal(
    r: &mut Request,
    cfg: &Cfg,
    suffix: &[u8],
    required: pow_gate_core::context::Assurance,
    scale: u64,
    nojs_template: &ngx_str_t,
) -> Status {
    let method = runtime::method(r);
    let method_ok = match suffix {
        b"challenge" | b"pass" | b"status" => method == "GET",
        b"solver.js" => method == "GET" || method == "HEAD",
        b"verify" => method == "POST",
        _ => true,
    };
    if suffix != b"solver.js" || !method_ok {
        crate::response::no_store(r);
    }
    if !method_ok {
        return HTTPStatus::NOT_ALLOWED.into();
    }
    match suffix {
        b"challenge" => crate::engine::pow::issue_challenge(r, cfg, required, scale),
        b"solver.js" => {
            crate::observability::record(r, "asset", "solver", 0);
            serve_solver(r)
        }
        b"verify" => crate::engine::pow::verify_solution(r, cfg, required),
        b"status" => status(r, cfg, required),
        b"pass" => crate::engine::nojs::pass(r, cfg, nojs_template, required),
        b"trap" => trap(r),
        _ => {
            crate::observability::record(r, "rejected", "unknown_endpoint", 0);
            not_found(r)
        }
    }
}

fn not_found(r: &mut Request) -> Status {
    crate::response::send_and_finish_with_headers(
        r,
        HTTPStatus::NOT_FOUND,
        "text/plain",
        b"not found\n",
        &[],
    )
}

/// `{endpoint}trap` — the honeypot. The embedded challenge page links here
/// from an element no browser shows and no person can reach, so a request is
/// a client that follows every `href` it parses. The gate only reports it: as
/// `$pow_gate_result = honeypot`, in the outcome counters, and as a WARN line
/// in the error log (which nginx completes with `client: <address>`) for
/// fail2ban or a similar tool to act on.
///
/// That line gets addresses banned, so a browser that was merely made to load
/// the URL must not cause it: any website, forum post or mail can embed it as an
/// image. Browsers say so in their fetch metadata. Only a navigation from the
/// site itself counts, or a client that sends no such metadata, as simple
/// crawlers do.
fn trap(r: &mut Request) -> Status {
    let is = |name, expected: &str| {
        runtime::header(r, name).is_none_or(|value| value.eq_ignore_ascii_case(expected))
    };
    if !is("sec-fetch-site", "same-origin") || !is("sec-fetch-dest", "document") {
        crate::observability::record(r, "rejected", "trap_not_followed", 0);
        return not_found(r);
    }
    crate::observability::record(r, "honeypot", "trap", 0);
    let raw = r as *mut Request as *mut ngx_http_request_t;
    unsafe {
        ngx::ngx_log_error!(
            ngx::ffi::NGX_LOG_WARN,
            (*(*raw).connection).log,
            "pow_gate honeypot hit"
        );
    }
    not_found(r)
}

/// `GET {endpoint}status`: is the presented clearance accepted? Always carries
/// the server time (`X-Pow-Now`) and is never cached, so a client can also use
/// it, with or without a proof, to resync its clock.
///
/// With `X-Pow-Seen`, the cookie digests from a cross-site page's marker, the
/// response says in `X-Pow-Withheld` whether this same-origin request carries
/// cookies the cross-site one did not.
fn status(r: &mut Request, cfg: &Cfg, required: pow_gate_core::context::Assurance) -> Status {
    use crate::engine::clearance::{check_clearance, Clearance};
    if let Some(seen) = runtime::header(r, "x-pow-seen") {
        let cookies = runtime::cookie_digests(r, &cfg.cookie.name);
        if pow_gate_core::cookie::withheld(&seen, &cookies) {
            let _ = r.add_header_out("X-Pow-Withheld", "1");
        }
    }
    let now = crate::runtime::now().to_string();
    let base = [("Cache-Control", "no-store"), ("X-Pow-Now", now.as_str())];
    match check_clearance(r, cfg, required) {
        Clearance::Valid => crate::response::send_and_finish_with_headers(
            r,
            HTTPStatus::NO_CONTENT,
            "text/plain",
            &[],
            &base,
        ),
        Clearance::ProofSkewed => {
            crate::observability::record(r, "rejected", "proof_skew", 0);
            let headers = [base[0], base[1], ("X-Pow-Reason", "proof_skew")];
            crate::response::send_and_finish_with_headers(
                r,
                HTTPStatus::CONFLICT,
                "text/plain",
                b"proof timestamp outside window\n",
                &headers,
            )
        }
        Clearance::Invalid => crate::response::send_and_finish_with_headers(
            r,
            HTTPStatus::CONFLICT,
            "text/plain",
            b"clearance missing or invalid\n",
            &base,
        ),
    }
}

/// Serve the solver: `200 OK`, `Content-Type: text/javascript`, body =
/// [`SOLVER_JS`] (always the module-provided embedded solver).
fn serve_solver(r: &mut Request) -> Status {
    let raw = r as *mut Request as *mut ngx_http_request_t;
    let cache = if unsafe { as_str(&(*raw).args) } == solver_query() {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    // The embedded asset is static and nginx's memory flag forbids writes.
    unsafe {
        crate::response::send_shared_and_finish(
            r,
            HTTPStatus::OK,
            "text/javascript; charset=utf-8",
            &[Part::Shared(SOLVER_JS)],
            &[("Cache-Control", cache)],
        )
    }
}
