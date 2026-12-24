# Architecture

How the module fits into nginx, what happens to a request from socket to
upstream, and the security model behind the two tokens.

- [Design principle: lean on nginx](#design-principle-lean-on-nginx)
- [Where the module sits in the nginx pipeline](#where-the-module-sits-in-the-nginx-pipeline)
- [Configuration-time wiring](#configuration-time-wiring)
- [Request lifecycle](#request-lifecycle)
- [The two-token security model](#the-two-token-security-model)
- [Verified good-bot allowlist](#verified-good-bot-allowlist)
- [Threat model](#threat-model)
- [Source map](#source-map)

---

## Design principle: lean on nginx

The module deliberately does **not** implement IP matching or User-Agent
classification. nginx already has fast, battle-tested engines for both:

- **`geo`** maps the client address to a value → exposed as `$pow_trusted`.
- **`map`** maps `$http_user_agent` (or anything) to a value → `$pow_decision`.

The module consumes those variables and only owns the parts nginx can't express:
proof-of-work issuance/verification, the clearance/proof tokens, and a
good-bot verifier. This keeps the configuration idiomatic — operators compose
the gate with tools they already know, and *path exclusions are just a
`location` with `pow_gate off;`* rather than a bespoke match syntax.

```mermaid
flowchart LR
    subgraph builtin[built-in nginx]
      geo[geo → $pow_trusted]
      map[map → $pow_decision]
    end
    subgraph module[pow_gate module]
      acc[ACCESS handler]
      pow[PoW engine]
      ver[verifier]
    end
    geo --> acc
    map --> acc
    acc --> pow
    acc --> ver
```

---

## Where the module sits in the nginx pipeline

nginx processes each request through ordered **phases**. The gate installs one
handler on the **ACCESS phase** (the same phase `allow`/`deny` and `auth_request`
use), which runs *after* rewrite and *before* content generation — exactly where
an accept/reject decision belongs.

```mermaid
flowchart TD
    POST_READ[POST_READ<br/>realip sets real client IP] --> SERVER_REWRITE[SERVER_REWRITE]
    SERVER_REWRITE --> FIND_CONFIG[FIND_CONFIG<br/>match location → pick LocationConf]
    FIND_CONFIG --> REWRITE[REWRITE]
    REWRITE --> PREACCESS[PREACCESS<br/>limit_req / limit_conn]
    PREACCESS --> ACCESS["ACCESS<br/><b>pow_gate_access</b> ← this module"]
    ACCESS --> CONTENT[CONTENT<br/>proxy_pass / static]
    ACCESS -. challenge .-> CONTENT_C[CONTENT<br/>serve challenge page]
    CONTENT --> done([response])
```

Why ACCESS:

- It sees the **matched location**, so per-location `pow_gate on|off` and
  `pow_gate_decision` are already resolved.
- Returning `NGX_DECLINED` means "no objection, continue" — other ACCESS
  handlers (e.g. `allow`/`deny`) still run. Refusing a client and serving the page
  both finalize the request, so nothing after the gate can overrule them.
- nginx runs the handler that was registered last first, and dynamic modules
  register after the built-in ones. The gate therefore answers **before** nginx's own
  `allow`/`deny`, `auth_basic` and `auth_request`. The content stays behind both, but
  a client those rules reject still gets the challenge page and can use the `/.pow/`
  routes. To keep an address away from these as well, deny it through
  `pow_gate_decision` or refuse it earlier, for example with a `geo` variable and
  `return 403` in the REWRITE phase.
- `realip` has already run in POST_READ, so `$remote_addr` is the true client
  when behind a load balancer (provided you configured `set_real_ip_from`).

---

## Configuration-time wiring

Before any request is served, nginx builds the config tree and calls the module's
HTTP context callbacks (defined in [`src/lib.rs`](../src/ngx-http-pow-gate/src/lib.rs)):

```mermaid
sequenceDiagram
    participant Ng as nginx (config load)
    participant Mod as pow_gate module

    Ng->>Mod: create_main_conf()      %% MainConf = instance-wide state (verifiers, zones, Redis)
    Ng->>Mod: create_location_conf()  (per location)  %% all tunables + UNSET sentinels
    Note over Ng,Mod: parse directives via the command table<br/>(set_flag/str/num/sec/complex_value slots)
    Ng->>Mod: pow_gate_verifier { } block handler  %% build named Verifier (global)
    Ng->>Mod: merge_location_conf(parent, child)  (per location)
    Note over Mod: inheritance http→server→location for<br/>every knob; pow_gate off wins locally;<br/>load+cache challenge page once
    Ng->>Mod: postconfiguration()     %% ACCESS handler, LOG-phase counter, shared-memory zones
    Note over Ng: zone init: reuse on reload, else create<br/>(restore the issuer from pow_gate_state_file)
    Note over Ng: worker fork
    Ng->>Mod: init_process()  (per worker)  %% attach zones, load HMAC key(s), start range refreshers
```

Key points:

- **`create_*`** zero the structs (via `ngx_pcalloc`) and mark numeric/pointer
  fields with `NGX_CONF_UNSET*` so `merge_*` can tell "not set here" from
  "explicitly set". This is what makes inheritance work.
- **Almost every directive lives in `LocationConf`**, so it is valid in
  `http`/`server`/`location` and inherits downward (set once high, override low) —
  the same model as `proxy_*`. `MainConf` holds only what is instance-wide: the
  verifier registry, the Redis settings, the state-file path and the two
  shared-memory zones. `merge_location_conf` resolves every knob with its documented default.
  Each location owns a small config-pool cache. On its first request in a worker,
  it stores resolved strings, the pre-serialized policy scope, and the initialized
  HMAC key schedule. The key is still loaded after fork under worker permissions;
  later requests reuse that state without the key-cache mutex. Config-pool cleanup
  releases it with its nginx cycle, including failed reloads.
- **`merge_location_conf`** is where `pow_gate off;` in a child location overrides a
  parent `pow_gate on;` — plain nginx flag inheritance, no special code.
- The **challenge page is loaded and cached once** at merge time, not per
  request.
- **`postconfiguration`** is the only place the handler can be registered,
  because the phase arrays don't exist until the whole HTTP block is parsed. It
  also reserves the two shared-memory zones and adds a LOG-phase handler that
  counts each request's final outcome.

### Shared memory

| Zone | Size | Holds |
| ---- | ---- | ----- |
| `pow_gate_redemptions_v3` | 2 MiB | the store's random issuer, a clock high-water mark, the one-use ledger (one table for proof-of-work, one for cheap redemptions) and the per-client counters; not reserved when Redis is configured |
| `pow_gate_metrics_v2` | 256 KiB | the `(result, reason)` pairs and one row of counters per worker, summed by `pow_gate_status` |

Both survive a graceful reload, because nginx hands the existing zone to the new
configuration. On a full restart they start empty. `pow_gate_state_file` keeps
only the issuer on disk: the restored store then refuses every challenge and
grant issued at or before the second it started, since the ledger that could
have recorded their redemption is gone ([security.md](security.md#restart-survival)).

The counter table is append-only. A slot is claimed under the zone mutex the
first time a pair is seen; after that a request only increments an atomic, so
counting takes no lock on the request path.

### Policy inputs the module computes

`$pow_gate_score` sums the location's `pow_gate_weights` values, and
`$pow_gate_load` is the one-minute load average as a percentage of the available
CPUs, read from `/proc/loadavg` at most once per second per worker. Both are
ordinary variables: a `map` turns them into a decision or into
`pow_gate_difficulty_scale`. The scale multiplies the difficulty of **newly
issued** challenges only. `/verify` accepts a challenge at or above the
location's difficulty, and a clearance records the base difficulty, so a client
that is already cleared is never challenged again because load went up.

---

## Request lifecycle

The full path for an un-trusted browser, from first hit to cleared:

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as ACCESS handler
    participant E as PoW engine
    participant U as Upstream

    rect rgb(245,245,245)
    note over B,A: first visit — no cookie
    B->>A: GET /
    A->>A: enabled? trusted? decision?
    A->>A: has_valid_clearance() → false
    A-->>B: 200 challenge.html
    end

    rect rgb(245,245,245)
    note over B,E: solve loop (in solver.js)
    B->>B: Generate/load P-256 keypair
    B->>E: GET /.pow/challenge (X-Pow-Key)
    E-->>B: { salt, target, expires_at }
    B->>B: keypair; find nonce: H(salt‖nonce) < target
    B->>E: POST /.pow/verify { version, salt, nonce, pubkey, signature, ... }
    E->>E: context/key/policy match? hash and signature valid? redeem once
    E-->>B: 204 Set-Cookie: pow_clearance
    end

    rect rgb(235,245,235)
    note over B,U: cleared
    B->>A: GET / (Cookie + X-Pow-Proof)
    A->>E: has_valid_clearance()
    E->>E: HMAC ok? not expired? proof signed & fresh?
    A->>U: NGX_DECLINED → proxy_pass
    U-->>B: page
    end
```

### A POST that meets an expired clearance

A challenge is served *instead of* the request the client made — which for a
`GET` costs nothing (the reload re-issues it) but would throw away a form
submission. So the gate reads the body first and hands the request back inside
the challenge page; the solver re-issues it once the clearance is minted. No
server-side buffer, no TTL, no eviction policy: the client keeps its own data.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant A as ACCESS handler
    participant E as PoW engine
    participant U as Upstream

    B->>A: POST /order (own form, clearance expired)
    A->>A: read body (≤ pow_gate_replay_max_body)
    A-->>B: 200 challenge.html + <script id="pow-replay">{method,url,type,body}
    B->>E: solve → POST /.pow/verify
    E-->>B: 204 Set-Cookie: pow_clearance
    B->>U: POST /order (re-issued by solver.js, same body)
    U-->>B: the page the submit was meant to produce
```

Every data-carrying method takes this path, not just `POST` — the deny-list is
`GET`/`HEAD`/`TRACE`/`CONNECT`, and what decides is whether the request declared
a body. Bounded by `pow_gate_replay_max_body` (default `1m`, matching nginx's
`client_max_body_size` default) because the body is buffered before the client
has proven anything, and skipped for requests that never render the page
(`Sec-Fetch-Dest` outside `document`/`iframe`/`frame`) or cannot carry a body
back (`challenge:nojs`). A request from another website is never captured, because
the solver would repeat it as a same-origin one. The page is sent around the
payload from the shared template, and each worker holds at most 16 MiB of payloads
that clients have not read yet. Implementation:
[`src/replay.rs`](../src/ngx-http-pow-gate/src/replay.rs) +
[`core/replay.rs`](../src/pow-gate-core/src/replay.rs).

The payload is deliberately **unauthenticated**, unlike the two tokens below: it
travels only back to the client that sent it, and a client that edits it just
sends a different request of its own — which it could do anyway, having solved
the challenge. What is enforced is that it cannot break out of the page (the URL
is held to an absolute same-site path; `<`, `>` and `&` are escaped in the JSON).

---

## The two-token security model

Protocol v2 commits the client public key, client address policy, User-Agent,
policy scope and random shared-store issuer into every PoW challenge. The client
signs redemption with that key. In the default local backend, the challenge token is consumed atomically
under nginx's process-shared mutex before clearance is minted. The bounded
2 MiB store is shared by all workers, persists across graceful reloads and never
evicts live entries. A full restart changes its issuer and invalidates old
challenges and clearances. No-JS grants use the same context and one-use store.

The clearance contains version, public key, opaque context, authenticated
assurance (PoW difficulty / no-JS wait), issue time and expiry, protected by a
domain-separated HMAC. Validation checks the client/policy context, current
minimum assurance, expiry and current configured maximum age. A cheap clearance
cannot unlock a stronger policy.

Per-request proofs additionally demonstrate key possession on requests that send
`X-Pow-Proof`; missing-proof enforcement remains optional for fetch/XHR. Browser
navigations still use a bearer cookie within its address/UA context. Sharing a
cookie inside that context remains possible; fetch metadata is not an identity
signal for arbitrary HTTP clients. See [security.md](security.md) for the exact
limits, memory budget and Redis backend.

---

## Verified good-bot allowlist

`verify:<name>` exists because User-Agent strings are trivially spoofed. Anyone
can send `User-Agent: Googlebot`. A verifier confirms the *connecting IP* really
belongs to the bot before allowing it:

```mermaid
flowchart TD
    in([decision = verify:search_engines]) --> ip{IP in published<br/>ranges? ip_ranges_url}
    ip -- yes --> allow[/allow/]
    ip -- no --> fc{FCrDNS passes?}
    fc -- yes --> allow
    fc -- no --> chal[/fall through to challenge/]

    subgraph FCrDNS[Forward-Confirmed reverse DNS]
      f1[PTR of IP ends in<br/>an fcrdns_suffix?]
      f2[that hostname resolves<br/>back to the same IP?]
      f1 --> f2
    end
    fc -.-> FCrDNS
```

- **IP ranges** are fetched from the bot operators' official JSON feeds
  (`ip_ranges_url`) and refreshed on a timer (`ip_ranges_refresh`). The merged
  table is swapped in atomically (`arc_swap`) so lookups never lock.
- **FCrDNS** verdicts are cached (`fcrdns_ttl`) so the hot path never blocks on
  DNS. A spoofed UA from a non-matching IP simply falls through to the normal
  challenge — it is not outright denied, so a misconfigured-but-real client
  still has a path through.

Implementation: [`src/verifier.rs`](../src/ngx-http-pow-gate/src/verifier.rs).

---

## Threat model

| Attack                                   | Defense                                                            |
| ---------------------------------------- | ----------------------------------------------------------------- |
| Mass scraping by cost-sensitive bots     | PoW makes each un-cleared request cost CPU (`pow_gate_difficulty`) |
| Spoofed good-bot User-Agent              | `verify:<name>` checks IP ranges + FCrDNS, not the UA string       |
| Clearance cookie theft / sharing         | Per-request proof bound to a private key the thief doesn't have (`pow_gate_require_proof on`, needs page integration) |
| Challenge/proof replay                      | Challenges redeem once across workers; proofs require freshness (not a per-proof nonce ledger)               |
| One client exhausting the one-use store  | A share per client network (`pow_gate_client_redemptions`), and a separate table for cheap redemptions |
| Another website using the challenge page to act on the origin | Only the site's own requests are re-issued; a cross-site visit asks before withheld cookies are sent (`pow_gate_confirm_cross_site`) |
| Forged clearance cookie                  | HMAC-SHA256 with server-only `pow_gate_hmac_key_file`              |
| Long-term precomputed PoW solutions   | Random salt, bound key/client/policy, short expiry and atomic one-use redemption        |
| Abusive UA you want to hard-block        | `map … deny` → `403`, no challenge offered                         |

**Out of scope / caveats:**

- PoW raises *cost*, it does not make scraping impossible. A determined,
  well-funded adversary can still pay it. Tune `pow_gate_difficulty` to your
  threat, and keep rate-limiting (`limit_req`) in front.
- A real browser with JS disabled cannot solve the challenge. Keep genuine
  non-JS clients (feeds, monitoring) on excluded locations or `allow`.
- The HMAC key is a server secret. Protect `pow_gate_hmac_key_file` (mode `600`,
  not world-readable) and rotate it if leaked — rotation invalidates all
  outstanding clearances.

---

## Source map

| Concern                         | File                                            |
| ------------------------------- | ----------------------------------------------- |
| Module registration, phase hook | [`src/lib.rs`](../src/ngx-http-pow-gate/src/lib.rs)                    |
| Directives, config, merge       | [`src/config.rs`](../src/ngx-http-pow-gate/src/config.rs)             |
| The accept/reject decision      | [`src/access.rs`](../src/ngx-http-pow-gate/src/access.rs)             |
| Challenge page + `/.pow/` routes | [`src/challenge.rs`](../src/ngx-http-pow-gate/src/challenge.rs)        |
| Captured POST replay            | [`src/replay.rs`](../src/ngx-http-pow-gate/src/replay.rs) + [`core/replay.rs`](../src/pow-gate-core/src/replay.rs) |
| Good-bot verifier               | [`src/verifier.rs`](../src/ngx-http-pow-gate/src/verifier.rs)         |
| One-use ledger, state file      | [`src/redemption.rs`](../src/ngx-http-pow-gate/src/redemption.rs) + [`core/redemption.rs`](../src/pow-gate-core/src/redemption.rs) |
| Outcome variables, score        | [`src/observability.rs`](../src/ngx-http-pow-gate/src/observability.rs) |
| Counters, status endpoint, load | [`src/metrics.rs`](../src/ngx-http-pow-gate/src/metrics.rs)           |
| Decision grammar                | [`core/decision.rs`](../src/pow-gate-core/src/decision.rs)            |
| Clearance cookie                | [`src/engine/clearance.rs`](../src/ngx-http-pow-gate/src/engine/clearance.rs) |
| Per-request proof               | [`src/pow-gate-core/src/proof.rs`](../src/pow-gate-core/src/proof.rs) |
| PoW challenge/verify math       | [`src/engine/pow.rs`](../src/ngx-http-pow-gate/src/engine/pow.rs)     |
| Browser solver                  | [`assets/solver.js`](../assets/solver.js)       |

### Clearance decoding and immutable output

The nginx clearance path uses `with_verified_prepared`: the authenticated payload
borrows JSON strings from a small stack buffer, with a bounded heap fallback for
larger valid payloads under the 4 KiB token limit. A callback keeps borrowed data
inside its storage lifetime and receives an already-decoded public key. The
existing owned API delegates to the same validation and converts the result into
owned strings. Every request still checks authentication, binding, assurance,
expiry and any proof; no successful-verification results are cached.

Cached challenge templates and the embedded solver use private request-pool
`ngx_buf_t` metadata with nginx's read-only `memory` flag. Their body bytes remain
in the configuration pool or static storage until output finishes. Callers of
`send_cached_and_finish` must uphold that lifetime and immutability contract.
Generated protocol responses and replay/no-JS bodies continue to use copied
request-owned buffers. Large/slow responses, gzip and repeated requests cover
the shared-body path in the native filter regression.
