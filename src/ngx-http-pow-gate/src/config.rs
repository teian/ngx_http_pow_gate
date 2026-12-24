//! Configuration surface: directives, config structs, and create/merge.
//!
//! Every field maps 1:1 to a directive. This array — `NGX_HTTP_POW_GATE_COMMANDS`
//! — *is* the "native config format": contexts and argument counts are encoded in
//! the `type_` bitmask exactly like every built-in nginx directive, so the gate
//! composes with `geo`, `map`, `location`, and inheritance for free.
//!
//! ## Inheritance model
//!
//! Almost every directive lives in [`LocationConf`] and is valid in `http`, `server`,
//! and `location` (a few only in `server`+`location`). That is the idiomatic
//! nginx pattern — exactly how `proxy_*` work: you set a value high in the tree
//! and override it precisely lower down, and `merge_location_conf` resolves it. This
//! means *all* the tunables (TTLs, difficulty, cookie attributes, the key file,
//! the endpoint…) inherit and can be overridden per server or per location.
//!
//! The single exception is [`MainConf`]: it holds only the named-verifier
//! registry built by the `pow_gate_verifier { }` block, which is global by nature
//! (verifiers are referenced by name via `verify:<name>` from any context).

use core::mem::offset_of;
use ngx::core::{NGX_CONF_ERROR, NGX_CONF_OK};
use ngx::ffi::*;
use ngx::http::{HttpModule, HttpModuleConfExt, NgxHttpCoreModule};
use ngx::ngx_string;
use std::os::raw::{c_char, c_void};
use std::ptr;

use crate::challenge::load_page;
use crate::verifier::pow_gate_verifier_block;

// nginx's ngx_conf_merge_* and NGX_CONF_UNSET_UINT are C macros, not exported
// symbols, so define the equivalents we need here. `*conf` keeps any value set at
// this level; otherwise it inherits `prev`, falling back to `default` when the
// parent is unset too.
const UNSET_UINT: ngx_uint_t = ngx_uint_t::MAX;
const UNSET_SIZE: usize = usize::MAX; // NGX_CONF_UNSET_SIZE

#[inline]
unsafe fn merge_flag(conf: &mut ngx_flag_t, prev: ngx_flag_t, default: ngx_flag_t) {
    if *conf == NGX_CONF_UNSET as ngx_flag_t {
        *conf = if prev == NGX_CONF_UNSET as ngx_flag_t {
            default
        } else {
            prev
        };
    }
}
#[inline]
unsafe fn merge_uint(conf: &mut ngx_uint_t, prev: ngx_uint_t, default: ngx_uint_t) {
    if *conf == UNSET_UINT {
        *conf = if prev == UNSET_UINT { default } else { prev };
    }
}
#[inline]
unsafe fn merge_size(conf: &mut usize, prev: usize, default: usize) {
    if *conf == UNSET_SIZE {
        *conf = if prev == UNSET_SIZE { default } else { prev };
    }
}
#[inline]
unsafe fn merge_sec(conf: &mut time_t, prev: time_t, default: time_t) {
    if *conf == NGX_CONF_UNSET as time_t {
        *conf = if prev == NGX_CONF_UNSET as time_t {
            default
        } else {
            prev
        };
    }
}
#[inline]
unsafe fn merge_ptr<T>(conf: &mut *mut T, prev: *mut T) {
    if conf.is_null() {
        *conf = prev;
    }
}
#[inline]
unsafe fn merge_str(conf: &mut ngx_str_t, prev: &ngx_str_t, default: &'static [u8]) {
    if conf.len == 0 {
        if prev.len != 0 {
            conf.len = prev.len;
            conf.data = prev.data;
        } else {
            conf.len = default.len();
            conf.data = default.as_ptr() as *mut u8;
        }
    }
}

/// Like [`merge_str`] for a setting whose empty value means something: `""` set
/// here ends inheritance, as with nginx's own strings. nginx leaves `data` null
/// only when the directive is absent.
#[inline]
unsafe fn merge_optional_str(conf: &mut ngx_str_t, prev: &ngx_str_t) {
    if conf.data.is_null() {
        conf.len = prev.len;
        conf.data = prev.data;
    }
}

/// Browsers discard a cookie whose name promises more than its attributes keep
/// (`__Secure-`, `__Host-`), so nobody could ever hold a clearance. They compare
/// the prefix without regard to case.
fn cookie_prefix_error(name: &str, domain: &str, path: &str, secure: bool) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    if name.starts_with("__secure-") && !secure {
        return Some("a \"__Secure-\" cookie name needs pow_gate_cookie_secure on");
    }
    if name.starts_with("__host-") && !(secure && domain.is_empty() && path == "/") {
        return Some(
            "a \"__Host-\" cookie name needs pow_gate_cookie_secure on, pow_gate_cookie_path / \
             and no pow_gate_cookie_domain",
        );
    }
    None
}

// ───────────────────────── per-location configuration ─────────────────────────
//
// nginx creates one of these per location and MERGES parent into child, which is
// how `pow_gate on;` at server level and `pow_gate off;` in a `location`
// cooperate for free. EVERY inheritable knob lives here so it can be set at
// http/server/location and overridden downward.

#[repr(C)]
pub struct LocationConf {
    // Cycle-owned, initialized lazily in each worker after inheritance/fork.
    pub resolved: *mut std::sync::OnceLock<Box<crate::runtime::Cfg>>,
    // ── gate + decision ──
    pub enabled: ngx_flag_t,                     // pow_gate on|off
    pub trusted: *mut ngx_http_complex_value_t,  // pow_gate_trusted   $var   (server, location)
    pub decision: *mut ngx_http_complex_value_t, // pow_gate_decision  $var   (server, location)

    // ── challenge page (the page is overridable; the solver is always the
    //    module-provided embedded one — no directive) ──
    pub page_path: ngx_str_t,  // pow_gate_page <file>
    pub page_cache: ngx_str_t, // rendered bytes (loaded once at merge)

    // ── no-JS challenge page (served on `challenge:nojs` decisions). Cached
    //    RAW at merge: its placeholders ({{pass_url}}, {{delay}}) are
    //    per-request, unlike the JS page's config-time ones. ──
    pub nojs_page_path: ngx_str_t,  // pow_gate_nojs_page <file>
    pub nojs_page_cache: ngx_str_t, // template bytes (loaded once at merge)

    // ── PoW + token tunables (were http-only; now inherit to server/location) ──
    pub difficulty: ngx_uint_t,    // pow_gate_difficulty N
    pub hmac_key_file: ngx_str_t,  // pow_gate_hmac_key_file <file>
    pub clearance_ttl: time_t,     // pow_gate_clearance_ttl <time>
    pub proof_skew: time_t,        // pow_gate_proof_skew <time>
    pub require_proof: ngx_flag_t, // pow_gate_require_proof on|off (fetch/XHR)
    pub ipv4_prefix: ngx_uint_t,
    pub ipv6_prefix: ngx_uint_t,
    pub policy: ngx_str_t,
    // pow_gate_difficulty_scale $var: issue-time multiplier (load surcharge)
    pub difficulty_scale: *mut ngx_http_complex_value_t,
    // pow_gate_weights $a $b …: summed into $pow_gate_score
    pub weights: *mut ngx_array_t,
    pub endpoint: ngx_str_t, // pow_gate_endpoint <prefix>

    // ── captured-request replay (a POST must survive the challenge) ──
    pub replay: ngx_flag_t,             // pow_gate_replay on|off
    pub replay_max_body: usize,         // pow_gate_replay_max_body <size>
    pub confirm_cross_site: ngx_flag_t, // pow_gate_confirm_cross_site on|off

    // ── clearance-cookie attributes (pow_gate_cookie_*) ──
    // Empty str / NGX_CONF_UNSET flag ⇒ merge applies the documented default.
    pub cookie_name: ngx_str_t,           // default: pow_clearance
    pub cookie_effective_name: ngx_str_t, // derived once after inheritance
    pub cookie_scope_suffix: ngx_flag_t,  // default: on
    pub cookie_domain: ngx_str_t,         // default: host-only (no Domain=)
    pub cookie_path: ngx_str_t,           // default: /
    pub cookie_samesite: ngx_str_t,       // Lax|Strict|None, default: Lax
    pub cookie_secure: ngx_flag_t,        // default: on
    pub cookie_httponly: ngx_flag_t,      // default: on
    pub cookie_partitioned: ngx_flag_t,   // default: off (CHIPS, for gated iframes)
                                          // Max-Age tracks pow_gate_clearance_ttl; no separate directive.
}

// ───────────────────────── main (per-http) configuration ──────────────────────
//
// Cycle-owned verifier definitions and replay zone. Other settings inherit.

#[repr(C)]
pub struct MainConf {
    pub redemption_zone: *mut ngx_shm_zone_t,
    pub metrics_zone: *mut ngx_shm_zone_t,
    pub state_file: ngx_str_t,          // pow_gate_state_file <file>
    pub client_redemptions: ngx_uint_t, // pow_gate_client_redemptions N
    pub cluster: *mut c_void,           // optional cycle-owned Redis configuration
    pub verifiers: *mut c_void,         // map<name, Verifier> built by pow_gate_verifier {}
}

// Context masks reused below.
const HTTP_SERVER_LOCATION: ngx_uint_t =
    (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF) as ngx_uint_t; // http+server+location
const SERVER_LOCATION: ngx_uint_t = (NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF) as ngx_uint_t; // server+location

// ───────────────────────────── command table ─────────────────────────────────

#[no_mangle]
pub static mut NGX_HTTP_POW_GATE_COMMANDS: [ngx_command_t; 33] = [
    // pow_gate on|off;
    ngx_command_t {
        name: ngx_string!("pow_gate"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, enabled),
        post: ptr::null_mut(),
    },
    // pow_gate_trusted $var;   (server + location)
    ngx_command_t {
        name: ngx_string!("pow_gate_trusted"),
        type_: SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_http_set_complex_value_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, trusted),
        post: ptr::null_mut(),
    },
    // pow_gate_decision $var;  allow|deny|challenge|verify:<name>   (server + location)
    ngx_command_t {
        name: ngx_string!("pow_gate_decision"),
        type_: SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_http_set_complex_value_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, decision),
        post: ptr::null_mut(),
    },
    // pow_gate_page <file>;
    ngx_command_t {
        name: ngx_string!("pow_gate_page"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, page_path),
        post: ptr::null_mut(),
    },
    // pow_gate_nojs_page <file>;
    ngx_command_t {
        name: ngx_string!("pow_gate_nojs_page"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, nojs_page_path),
        post: ptr::null_mut(),
    },
    // (no pow_gate_solver: the solver is always served by the module from the
    //  embedded SOLVER_JS — it is the client half of the protocol, not config.)
    // pow_gate_difficulty N;
    ngx_command_t {
        name: ngx_string!("pow_gate_difficulty"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_num_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, difficulty),
        post: ptr::null_mut(),
    },
    // pow_gate_hmac_key_file <file>;
    ngx_command_t {
        name: ngx_string!("pow_gate_hmac_key_file"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, hmac_key_file),
        post: ptr::null_mut(),
    },
    // pow_gate_clearance_ttl <time>;
    ngx_command_t {
        name: ngx_string!("pow_gate_clearance_ttl"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_sec_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, clearance_ttl),
        post: ptr::null_mut(),
    },
    // pow_gate_proof_skew <time>;
    ngx_command_t {
        name: ngx_string!("pow_gate_proof_skew"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_sec_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, proof_skew),
        post: ptr::null_mut(),
    },
    // pow_gate_require_proof on|off;  (require a valid per-request proof on
    // fetch/XHR requests — the only kind that can carry a custom header. Off by
    // default: enabling it needs page-side integration to sign the proofs.)
    ngx_command_t {
        name: ngx_string!("pow_gate_require_proof"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, require_proof),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("pow_gate_ipv4_prefix"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_num_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, ipv4_prefix),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("pow_gate_ipv6_prefix"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_num_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, ipv6_prefix),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("pow_gate_policy"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, policy),
        post: ptr::null_mut(),
    },
    // pow_gate_endpoint <prefix>;
    ngx_command_t {
        name: ngx_string!("pow_gate_endpoint"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, endpoint),
        post: ptr::null_mut(),
    },
    // pow_gate_replay on|off;  (capture a challenged POST/PUT/PATCH/DELETE body
    // into the challenge page so the solver can re-issue the request after the
    // clearance is minted, instead of losing it to the reload.)
    ngx_command_t {
        name: ngx_string!("pow_gate_replay"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, replay),
        post: ptr::null_mut(),
    },
    // pow_gate_replay_max_body <size>;  (bodies above this — or above
    // client_max_body_size — are NOT read: the client gets the plain challenge
    // page and the request is lost, as it was before replay existed.)
    ngx_command_t {
        name: ngx_string!("pow_gate_replay_max_body"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_size_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, replay_max_body),
        post: ptr::null_mut(),
    },
    // pow_gate_confirm_cross_site on|off;  (when another website led here and
    // the browser withheld SameSite cookies, ask before reloading the page: the
    // reload comes from this site and would send them.)
    ngx_command_t {
        name: ngx_string!("pow_gate_confirm_cross_site"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, confirm_cross_site),
        post: ptr::null_mut(),
    },
    // ── clearance-cookie attributes ──
    // pow_gate_cookie_name <name>;
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_name"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_name),
        post: ptr::null_mut(),
    },
    // pow_gate_cookie_domain <domain>;
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_scope_suffix"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_scope_suffix),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_domain"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_domain),
        post: ptr::null_mut(),
    },
    // pow_gate_cookie_path <path>;
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_path"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_path),
        post: ptr::null_mut(),
    },
    // pow_gate_cookie_samesite Lax|Strict|None;
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_samesite"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_samesite),
        post: ptr::null_mut(),
    },
    // pow_gate_cookie_secure on|off;
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_secure"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_secure),
        post: ptr::null_mut(),
    },
    // pow_gate_cookie_httponly on|off;
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_httponly"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_httponly),
        post: ptr::null_mut(),
    },
    // pow_gate_cookie_partitioned on|off;
    ngx_command_t {
        name: ngx_string!("pow_gate_cookie_partitioned"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_FLAG as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, cookie_partitioned),
        post: ptr::null_mut(),
    },
    // pow_gate_difficulty_scale $var;  (multiplies the difficulty of NEWLY
    // issued challenges; the clearance requirement is unchanged, so raising
    // it under load never re-challenges clients that are already cleared.)
    ngx_command_t {
        name: ngx_string!("pow_gate_difficulty_scale"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(ngx_http_set_complex_value_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: offset_of!(LocationConf, difficulty_scale),
        post: ptr::null_mut(),
    },
    // pow_gate_weights $a $b …;  (integer signals, summed into $pow_gate_score)
    ngx_command_t {
        name: ngx_string!("pow_gate_weights"),
        type_: HTTP_SERVER_LOCATION | NGX_CONF_1MORE as ngx_uint_t,
        set: Some(set_weights),
        conf: NGX_HTTP_LOC_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    // pow_gate_status;  (serve the outcome counters from this location)
    ngx_command_t {
        name: ngx_string!("pow_gate_status"),
        type_: (NGX_HTTP_LOC_CONF | NGX_CONF_NOARGS) as ngx_uint_t,
        set: Some(crate::metrics::set_status),
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
    // pow_gate_state_file <file>;  (keep the local store identity across a
    // full restart so clearances survive it — http only.)
    ngx_command_t {
        name: ngx_string!("pow_gate_state_file"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_MAIN_CONF_OFFSET,
        offset: offset_of!(MainConf, state_file),
        post: ptr::null_mut(),
    },
    // pow_gate_client_redemptions N;  (how many clearances one client network
    // may redeem from the local store per token lifetime; 0 = no limit — http.)
    ngx_command_t {
        name: ngx_string!("pow_gate_client_redemptions"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(ngx_conf_set_num_slot),
        conf: NGX_HTTP_MAIN_CONF_OFFSET,
        offset: offset_of!(MainConf, client_redemptions),
        post: ptr::null_mut(),
    },
    // pow_gate_verifier <name> { ... };   global registry — http only (block).
    ngx_command_t {
        name: ngx_string!("pow_gate_verifier"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_BLOCK | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(pow_gate_verifier_block),
        conf: NGX_HTTP_MAIN_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("pow_gate_redis"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_BLOCK | NGX_CONF_NOARGS) as ngx_uint_t,
        set: Some(crate::cluster::configure),
        conf: NGX_HTTP_MAIN_CONF_OFFSET,
        offset: 0,
        post: ptr::null_mut(),
    },
    // ngx_null_command terminator — nginx scans until it hits a zeroed entry.
    ngx_command_t {
        name: ngx_str_t {
            len: 0,
            data: ptr::null_mut(),
        },
        type_: 0,
        set: None,
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
];

/// `pow_gate_weights $a $b …;` — compile each argument as a complex value.
unsafe extern "C" fn set_weights(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let conf = &mut *(conf as *mut LocationConf);
    if !conf.weights.is_null() {
        return c"is duplicate".as_ptr().cast_mut();
    }
    let count = (*(*cf).args).nelts;
    let values = (*(*cf).args).elts as *mut ngx_str_t;
    let weights = ngx_array_create(
        (*cf).pool,
        count - 1,
        std::mem::size_of::<ngx_http_complex_value_t>(),
    );
    if weights.is_null() {
        return NGX_CONF_ERROR;
    }
    for index in 1..count {
        let value = ngx_array_push(weights) as *mut ngx_http_complex_value_t;
        if value.is_null() {
            return NGX_CONF_ERROR;
        }
        ptr::write_bytes(value, 0, 1);
        let mut compile: ngx_http_compile_complex_value_t = std::mem::zeroed();
        compile.cf = cf;
        compile.value = values.add(index);
        compile.complex_value = value;
        if ngx_http_compile_complex_value(&mut compile) != 0 {
            return NGX_CONF_ERROR;
        }
    }
    conf.weights = weights;
    NGX_CONF_OK
}

// ───────────────────────── create / merge main conf ──────────────────────────

pub extern "C" fn create_main_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    unsafe {
        let p = ngx_pcalloc((*cf).pool, std::mem::size_of::<MainConf>()) as *mut MainConf;
        // pcalloc zeroes; the verifier map is built lazily by the block parser.
        if !p.is_null() {
            (*p).client_redemptions = UNSET_UINT;
        }
        p as *mut c_void
    }
}

// ───────────────────────── create / merge location conf ───────────────────────────

pub extern "C" fn create_location_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    unsafe {
        let p = ngx_pcalloc((*cf).pool, std::mem::size_of::<LocationConf>()) as *mut LocationConf;
        if p.is_null() {
            return ptr::null_mut();
        }
        // pcalloc zeroes; mark numeric/time/flag fields "unset" so merge can tell
        // "set here" from "inherit". (Built-in slot setters also reject a second
        // write only when the field is non-UNSET, so flags MUST start UNSET.)
        let cleanup = ngx_pool_cleanup_add((*cf).pool, 0);
        if cleanup.is_null() {
            return ptr::null_mut();
        }
        (*p).resolved = Box::into_raw(Box::new(std::sync::OnceLock::new()));
        (*cleanup).data = (*p).resolved.cast();
        (*cleanup).handler = Some(drop_resolved);
        (*p).enabled = NGX_CONF_UNSET as ngx_flag_t;
        (*p).trusted = ptr::null_mut(); // NGX_CONF_UNSET_PTR conceptually
        (*p).decision = ptr::null_mut();
        (*p).difficulty = UNSET_UINT;
        (*p).ipv4_prefix = UNSET_UINT;
        (*p).ipv6_prefix = UNSET_UINT;
        (*p).clearance_ttl = NGX_CONF_UNSET as time_t;
        (*p).proof_skew = NGX_CONF_UNSET as time_t;
        (*p).require_proof = NGX_CONF_UNSET as ngx_flag_t;
        (*p).replay = NGX_CONF_UNSET as ngx_flag_t;
        (*p).replay_max_body = UNSET_SIZE;
        (*p).confirm_cross_site = NGX_CONF_UNSET as ngx_flag_t;
        (*p).cookie_secure = NGX_CONF_UNSET as ngx_flag_t;
        (*p).cookie_scope_suffix = NGX_CONF_UNSET as ngx_flag_t;
        (*p).cookie_httponly = NGX_CONF_UNSET as ngx_flag_t;
        (*p).cookie_partitioned = NGX_CONF_UNSET as ngx_flag_t;
        // str fields (page_path, hmac_key_file, endpoint, cookie_*) stay zeroed;
        // merge substitutes the canonical default string when inherited len == 0.
        p as *mut c_void
    }
}

unsafe extern "C" fn drop_resolved(data: *mut c_void) {
    drop(Box::from_raw(
        data.cast::<std::sync::OnceLock<Box<crate::runtime::Cfg>>>(),
    ));
}

/// Re-evaluate the variables of a policy value on every use.
///
/// nginx keeps a `map` result for the whole request, across internal redirects
/// too. A decision taken in one location (`try_files … /index.php`) would then
/// also hold in the next, whatever that location's `pow_gate_weights` or the new
/// `$uri` say. The flag is what `volatile` sets in a `map`. It reaches the
/// variables named in the directive, not maps those build on.
unsafe fn evaluate_afresh(cf: *mut ngx_conf_t, value: *const ngx_http_complex_value_t) {
    let (Some(value), Some(core)) = (
        value.as_ref(),
        (*cf).http_main_conf_unchecked::<ngx_http_core_main_conf_t>(NgxHttpCoreModule::module()),
    ) else {
        return;
    };
    let core = core.as_ref();
    let mut index = value.flushes;
    if index.is_null() || core.variables_keys.is_null() {
        return;
    }
    let used = core.variables.elts.cast::<ngx_http_variable_t>();
    let keys = &(*core.variables_keys).keys;
    while *index != ngx_uint_t::MAX {
        let name = crate::response::as_bytes(&(*used.add(*index)).name);
        for position in 0..keys.nelts {
            let key = &*keys.elts.cast::<ngx_hash_key_t>().add(position);
            if crate::response::as_bytes(&key.key) == name {
                let variable = key.value.cast::<ngx_http_variable_t>();
                (*variable).flags |= NGX_HTTP_VAR_NOCACHEABLE as ngx_uint_t;
            }
        }
        index = index.add(1);
    }
}

pub extern "C" fn merge_location_conf(
    cf: *mut ngx_conf_t,
    parent: *mut c_void,
    child: *mut c_void,
) -> *mut c_char {
    unsafe {
        let prev = &mut *(parent as *mut LocationConf);
        let conf = &mut *(child as *mut LocationConf);

        // Standard nginx inheritance: set-here beats inherited; final arg is the
        // root default. This is what lets you set any knob at http and override it
        // per server or per location — and what makes `pow_gate off;` win locally.
        merge_flag(&mut conf.enabled, prev.enabled, 0 /* default off */);
        merge_ptr(&mut conf.trusted, prev.trusted);
        merge_ptr(&mut conf.decision, prev.decision);
        merge_ptr(&mut conf.difficulty_scale, prev.difficulty_scale);
        merge_ptr(&mut conf.weights, prev.weights);
        merge_optional_str(&mut conf.page_path, &prev.page_path);
        merge_optional_str(&mut conf.nojs_page_path, &prev.nojs_page_path);

        merge_uint(&mut conf.difficulty, prev.difficulty, 50000);
        merge_uint(&mut conf.ipv4_prefix, prev.ipv4_prefix, 32);
        merge_uint(&mut conf.ipv6_prefix, prev.ipv6_prefix, 128);
        merge_str(&mut conf.policy, &prev.policy, b"default");
        if !(1..=32).contains(&conf.ipv4_prefix) || !(1..=128).contains(&conf.ipv6_prefix) {
            eprintln!("[pow_gate] address prefixes must be 1..32 (IPv4) and 1..128 (IPv6)");
            return NGX_CONF_ERROR;
        }
        merge_str(&mut conf.hmac_key_file, &prev.hmac_key_file, b"");
        merge_sec(
            &mut conf.clearance_ttl,
            prev.clearance_ttl,
            43200, /* 12h */
        );
        merge_sec(&mut conf.proof_skew, prev.proof_skew, 5);
        merge_flag(
            &mut conf.require_proof,
            prev.require_proof,
            0, /* off */
        );
        merge_str(&mut conf.endpoint, &prev.endpoint, b"/.pow/");
        merge_flag(&mut conf.replay, prev.replay, 1 /* on */);
        // Default tracks nginx's own client_max_body_size default (1m): a body
        // the server would accept is a body worth keeping across a challenge.
        merge_size(&mut conf.replay_max_body, prev.replay_max_body, 1024 * 1024);
        merge_flag(&mut conf.confirm_cross_site, prev.confirm_cross_site, 1);

        merge_str(&mut conf.cookie_name, &prev.cookie_name, b"pow_clearance");
        merge_flag(&mut conf.cookie_scope_suffix, prev.cookie_scope_suffix, 1);
        merge_optional_str(&mut conf.cookie_domain, &prev.cookie_domain);
        merge_str(&mut conf.cookie_path, &prev.cookie_path, b"/");
        merge_str(&mut conf.cookie_samesite, &prev.cookie_samesite, b"Lax");
        merge_flag(&mut conf.cookie_secure, prev.cookie_secure, 1 /* on */);
        merge_flag(
            &mut conf.cookie_httponly,
            prev.cookie_httponly,
            1, /* on */
        );

        merge_flag(
            &mut conf.cookie_partitioned,
            prev.cookie_partitioned,
            0, /* off */
        );

        let same_site = crate::response::as_str(&conf.cookie_samesite).to_ascii_lowercase();
        // As `build_set_cookie` decides it.
        let secure = conf.cookie_secure != 0 || conf.cookie_partitioned != 0 || same_site == "none";
        let base = crate::response::as_str(&conf.cookie_name);
        let name = if conf.cookie_scope_suffix != 0 {
            let domain = crate::response::as_str(&conf.cookie_domain)
                .trim_start_matches('.')
                .to_ascii_lowercase();
            let ipv4_prefix = conf.ipv4_prefix.to_string();
            let ipv6_prefix = conf.ipv6_prefix.to_string();
            let mut fields = vec![
                domain.as_str(),
                crate::response::as_str(&conf.cookie_path),
                same_site.as_str(),
                if secure { "secure" } else { "http" },
                if conf.cookie_httponly != 0 {
                    "httponly"
                } else {
                    "readable"
                },
                crate::response::as_str(&conf.endpoint),
                crate::response::as_str(&conf.policy),
                &ipv4_prefix,
                &ipv6_prefix,
            ];
            // Appended only when set: names of existing, unpartitioned
            // deployments must not change on upgrade.
            if conf.cookie_partitioned != 0 {
                fields.push("partitioned");
            }
            pow_gate_core::cookie::scoped_name(base, &fields)
        } else {
            base.to_owned()
        };
        let data = ngx_pnalloc((*cf).pool, name.len()).cast::<u8>();
        if data.is_null() {
            return NGX_CONF_ERROR;
        }
        ptr::copy_nonoverlapping(name.as_ptr(), data, name.len());
        conf.cookie_effective_name = ngx_str_t {
            len: name.len(),
            data,
        };

        // Where the gate is on, the HMAC key is mandatory and must be usable.
        // Validate NOW so a misconfigured gate refuses to start instead of
        // silently running with an empty/weak key (which makes every clearance
        // and challenge token forgeable). The worker re-reads it at request time
        // and additionally fails closed (see runtime::load_key / Cfg::key_ok),
        // which also covers the case where only the worker user can't read it.
        if conf.enabled != 0 {
            // Every path under the endpoint prefix belongs to the module, so a
            // sloppy value would swallow pages, or all of the site.
            let endpoint = crate::response::as_bytes(&conf.endpoint);
            if endpoint.len() < 3 || endpoint[0] != b'/' || !endpoint.ends_with(b"/") {
                eprintln!(
                    "[pow_gate] pow_gate_endpoint must start and end with \"/\" and name \
                     a path of its own, such as /.pow/"
                );
                return NGX_CONF_ERROR;
            }
            let texts = [
                &conf.endpoint,
                &conf.policy,
                &conf.page_path,
                &conf.nojs_page_path,
                &conf.hmac_key_file,
                &conf.cookie_name,
                &conf.cookie_domain,
                &conf.cookie_path,
                &conf.cookie_samesite,
            ];
            if texts
                .iter()
                .any(|value| crate::response::text(value).is_none())
            {
                eprintln!("[pow_gate] directive values must be valid UTF-8");
                return NGX_CONF_ERROR;
            }
            if let Some(message) = cookie_prefix_error(
                base,
                crate::response::as_str(&conf.cookie_domain),
                crate::response::as_str(&conf.cookie_path),
                secure,
            ) {
                eprintln!("[pow_gate] {message}: browsers would discard the clearance");
                return NGX_CONF_ERROR;
            }
            for value in [conf.trusted, conf.decision, conf.difficulty_scale] {
                evaluate_afresh(cf, value);
            }
            if !conf.weights.is_null() {
                let values = (*conf.weights).elts.cast::<ngx_http_complex_value_t>();
                for index in 0..(*conf.weights).nelts {
                    evaluate_afresh(cf, values.add(index));
                }
            }
            if conf.difficulty == 0 || conf.clearance_ttl <= 0 {
                eprintln!("[pow_gate] difficulty and clearance TTL must be positive");
                return NGX_CONF_ERROR;
            }
            let key_path = crate::response::as_str(&conf.hmac_key_file);
            let usable = matches!(
                std::fs::read(key_path),
                Ok(bytes) if bytes.len() >= crate::runtime::MIN_HMAC_KEY_LEN
            );
            if !usable {
                eprintln!(
                    "[pow_gate] \"pow_gate on\" requires pow_gate_hmac_key_file to be a \
                     readable file of at least {} bytes (got path {:?})",
                    crate::runtime::MIN_HMAC_KEY_LEN,
                    key_path
                );
                return NGX_CONF_ERROR;
            }
            // Load + render + cache the page once (falls back to the embedded
            // default when the path is empty); placeholders are substituted with
            // this location's effective difficulty/endpoint. An unreadable
            // pow_gate_page is a config error — same fail-closed stance as the
            // key check above. The solver is always the embedded SOLVER_JS.
            match load_page(cf, conf.page_path, conf.difficulty, conf.endpoint) {
                Some(page) => conf.page_cache = page,
                None => return NGX_CONF_ERROR,
            }
            // Same for the no-JS template (challenge:nojs decisions): cache the
            // RAW bytes — {{pass_url}}/{{delay}} are substituted per request.
            match crate::challenge::load_nojs_page(cf, conf.nojs_page_path) {
                Some(page) => conf.nojs_page_cache = page,
                None => return NGX_CONF_ERROR,
            }
        }
        NGX_CONF_OK
    }
}
