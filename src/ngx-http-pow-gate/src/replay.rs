//! Capture a challenged non-GET request so it survives the challenge.
//!
//! Without this, a `POST` that runs into an expired clearance is simply lost:
//! the gate answers it with the challenge page, and the reload after the solve
//! is a `GET` (or a browser prompt to resubmit). Here the gate reads the body
//! first and hands the whole request back to the client inside the challenge
//! page, where `solver.js` re-issues it once the clearance cookie is set. See
//! [`pow_gate_core::replay`] for the payload format and why it needs no
//! signature.
//!
//! The nginx-specific part is the body read: it is asynchronous, so the ACCESS
//! handler kicks it off and the page is sent from the [`body_ready`] callback —
//! the same shape as `POST {endpoint}verify` in [`crate::engine::pow`].

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

use ngx::core::Status;
use ngx::ffi::{
    ngx_http_finalize_request, ngx_http_read_client_request_body, ngx_http_request_t,
    ngx_pool_cleanup_add, NGX_HTTP_SPECIAL_RESPONSE,
};
use ngx::http::{HTTPStatus, Request};
use pow_gate_core::replay::{insertion_point, method_replayable, Captured};

use crate::challenge::serve_challenge_page;
use crate::response::{
    as_bytes, as_str, send_and_finish_with_headers, send_shared_and_finish, Part,
};
use crate::runtime::{self, Cfg};

/// `Sec-Fetch-Dest` values that render an HTML document, i.e. the requests that
/// can actually run the solver and replay anything. A `fetch`/XHR call
/// (`empty`) or a subresource load gets the page as inert bytes.
const RENDERS_HTML: [&str; 3] = ["document", "iframe", "frame"];

/// Memory one worker may hold in unsent pages that carry a captured request. A
/// client decides how fast it reads, so without a total many slow ones could pin
/// `pow_gate_replay_max_body` each. When it is used up the client still gets its
/// challenge, without the request. One capture always fits, whatever its size.
const CAPTURE_BUDGET: usize = 16 * 1024 * 1024;

/// Bytes counted against [`CAPTURE_BUDGET`] (worker-local: one event loop).
static HELD: AtomicUsize = AtomicUsize::new(0);

/// Count `size` bytes against the budget until the request pool is destroyed.
unsafe fn reserve(r: *mut ngx_http_request_t, size: usize) -> bool {
    let held = HELD.load(Ordering::Relaxed);
    if held != 0 && size > CAPTURE_BUDGET.saturating_sub(held) {
        return false;
    }
    let cleanup = ngx_pool_cleanup_add((*r).pool, 0);
    if cleanup.is_null() {
        return false;
    }
    (*cleanup).data = size as *mut c_void;
    (*cleanup).handler = Some(release);
    HELD.fetch_add(size, Ordering::Relaxed);
    true
}

unsafe extern "C" fn release(size: *mut c_void) {
    HELD.fetch_sub(size as usize, Ordering::Relaxed);
}

/// Should this challenged request be captured instead of answered right away?
///
/// Yes only for a data-carrying method with a *known* length within
/// `pow_gate_replay_max_body` — a chunked body has no declared length, so it is
/// left alone rather than read blind. A request the browser marks as one that
/// will not render the page ([`RENDERS_HTML`]) is skipped too: it can never
/// replay, so reading its body would buy nothing and only hand un-cleared
/// clients a way to make the worker buffer bytes.
///
/// And only a request the protected origin sent itself: the solver re-issues it
/// from that origin, which would launder another website's form into a
/// same-origin submission (see [`pow_gate_core::replay`]).
pub fn should_capture(r: &Request, cfg: &Cfg) -> bool {
    if !cfg.replay {
        return false;
    }
    let raw = r as *const Request as *mut ngx_http_request_t;
    match unsafe { runtime::content_length(raw) } {
        Some(n) if n <= cfg.replay_max_body => {}
        _ => return false,
    }
    if let Some(dest) = runtime::header(r, "sec-fetch-dest") {
        if !RENDERS_HTML.iter().any(|d| dest.eq_ignore_ascii_case(d)) {
            return false;
        }
    }
    method_replayable(runtime::method(r)) && runtime::is_same_origin(r)
}

/// Read the body, then serve the challenge page carrying it. Returns `NGX_DONE`
/// so the ACCESS phase waits for [`body_ready`].
///
/// A body nginx cannot read (it could not write its temp file, or allocate) ends
/// the request with the status nginx gave. Answering with the challenge page
/// instead would keep the connection alive with the unread rest still in it, to
/// be parsed as the next request.
///
/// Note this is *not* the `client_max_body_size` path — nginx rejects an
/// over-limit declared body with `413` in FIND_CONFIG, before ACCESS runs, so
/// those requests never reach the gate at all.
pub fn capture_then_challenge(r: &mut Request) -> Status {
    let raw: *mut ngx_http_request_t = r as *mut Request as *mut ngx_http_request_t;
    let rc = unsafe { ngx_http_read_client_request_body(raw, Some(body_ready)) };
    if rc >= NGX_HTTP_SPECIAL_RESPONSE as isize {
        return Status(rc);
    }
    // Release the reference the body read took (r->main->count++). The ACCESS
    // phase does not finalize on NGX_DONE the way the CONTENT phase would, so
    // this has to happen here — see the same note in engine::pow::verify_solution.
    unsafe { ngx_http_finalize_request(raw, Status::NGX_DONE.0) };
    Status::NGX_DONE
}

/// Body-ready callback: build the payload and send the cached challenge page
/// around it. Any reason the request cannot be captured (unreadable body, unsafe
/// target, budget used up) degrades to the plain page — the client is still
/// challenged, it just loses the request the way it did before.
extern "C" fn body_ready(r: *mut ngx_http_request_t) {
    let req = unsafe { Request::from_ngx_http_request(r) };

    let lc = match unsafe { runtime::location_conf(r) } {
        Some(lc) => lc,
        None => return finalize(req, HTTPStatus::INTERNAL_SERVER_ERROR, b"error\n"),
    };
    let cfg = runtime::resolve(lc);
    let page = unsafe { as_bytes(&lc.page_cache) };

    // Reserved before the body is copied, from the declared length: base64 plus
    // the surrounding JSON, whose only other sizeable part is the target.
    // The RAW client-sent target (still percent-encoded, unlike r->uri), so the
    // replayed request goes exactly where the original one did. Held to
    // `same_site_path` by Captured::new.
    let url = unsafe { as_str(&(*r).unparsed_uri) };
    let length = unsafe { runtime::content_length(r) }.unwrap_or(0);
    let tag = if unsafe { reserve(r, length / 3 * 4 + 6 * url.len() + 2048) } {
        let content_type = runtime::header(req, "content-type").unwrap_or_default();
        unsafe { runtime::request_body_limited(r, cfg.replay_max_body) }.and_then(|body| {
            Captured::new(runtime::method(req), url, &content_type, &body).map(|c| c.script_tag())
        })
    } else {
        None
    };
    let Some(tag) = tag else {
        serve_challenge_page(req, cfg, &lc.page_cache);
        return;
    };

    // no-store: this page carries the client's own request back to it.
    let (head, tail) = page.split_at(insertion_point(page));
    // SAFETY: `page` is the location's page_cache; its cycle outlives the request.
    unsafe {
        send_shared_and_finish(
            req,
            HTTPStatus::OK,
            "text/html; charset=utf-8",
            &[
                Part::Shared(head),
                Part::Copied(tag.as_bytes()),
                Part::Shared(tail),
            ],
            &[("Cache-Control", "no-store")],
        );
    }
}

/// Terse terminal response for the paths that cannot render a page at all.
fn finalize(req: &mut Request, status: HTTPStatus, body: &[u8]) {
    let _ = send_and_finish_with_headers(req, status, "text/plain", body, &[]);
}
