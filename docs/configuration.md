# Configuration reference

Every directive the module adds: context, arguments, default, inheritance, and
how it interacts with the rest. The companion native directives (`geo`, `map`,
`set_real_ip_from`) are stock nginx and are covered only where they matter to the
gate.

- [Quick map](#quick-map)
- [Core directives](#core-directives)
- [Clearance-cookie directives](#clearance-cookie-directives)
- [Decision values](#decision-values)
- [The `pow_gate_verifier` block](#the-pow_gate_verifier-block)
- [Inheritance & how `off` wins](#inheritance--how-off-wins)
- [Recipes](#recipes)
- [Tuning `pow_gate_difficulty`](#tuning-pow_gate_difficulty)
- [Common mistakes](#common-mistakes)
- [Scoped cookie names and migration (0.5.0)](#scoped-cookie-names-and-migration-050)
- [Crawler feed freshness](#crawler-feed-freshness)
- [Outcome logging](#outcome-logging)
- [Optional ASN policy](#optional-asn-policy)
- [Redis backend](#redis-backend)

---

## Quick map

| Directive                  | Context           | Args         | Default     | Backed by                  |
| -------------------------- | ----------------- | ------------ | ----------- | -------------------------- |
| `pow_gate`                 | http, server, location    | `on`\|`off`  | `off`       | `LocationConf.enabled`          |
| `pow_gate_trusted`         | server, location          | `$var`       | (unset)     | `LocationConf.trusted`          |
| `pow_gate_decision`        | server, location          | `$var`       | `challenge` | `LocationConf.decision`         |
| `pow_gate_page`            | http, server, location    | `<file>`     | embedded    | `LocationConf.page_path`        |
| `pow_gate_nojs_page`       | http, server, location    | `<file>`     | embedded    | `LocationConf.nojs_page_path`   |
| `pow_gate_ipv4_prefix` | http, server, location | `1..32` | `32` | Address binding prefix |
| `pow_gate_ipv6_prefix` | http, server, location | `1..128` | `128` | Address binding prefix |
| `pow_gate_policy` | http, server, location | `<name>` | `default` | Named client/clearance scope |
| `pow_gate_difficulty`      | http, server, location    | `N`          | `50000`     | `LocationConf.difficulty`       |
| `pow_gate_difficulty_scale` | http, server, location   | `$var`       | `1`         | [Issue-time difficulty multiplier](#load-adaptive-difficulty) |
| `pow_gate_weights`         | http, server, location    | `$var …`     | (unset)     | [Signals summed into `$pow_gate_score`](#weighted-scoring) |
| `pow_gate_hmac_key_file`   | http, server, location    | `<file>`     | —           | `LocationConf.hmac_key_file`    |
| `pow_gate_clearance_ttl`   | http, server, location    | `<time>`     | `12h`       | `LocationConf.clearance_ttl`    |
| `pow_gate_proof_skew`      | http, server, location    | `<time>`     | `5s`        | `LocationConf.proof_skew`       |
| `pow_gate_require_proof`   | http, server, location    | `on`\|`off`  | `off`       | `LocationConf.require_proof`    |
| `pow_gate_endpoint`        | http, server, location    | `<prefix>`   | `/.pow/`    | `LocationConf.endpoint`         |
| `pow_gate_replay`          | http, server, location    | `on`\|`off`  | `on`        | `LocationConf.replay`           |
| `pow_gate_replay_max_body` | http, server, location    | `<size>`     | `1m`        | `LocationConf.replay_max_body`  |
| `pow_gate_confirm_cross_site` | http, server, location | `on`\|`off`  | `on`        | `LocationConf.confirm_cross_site` |
| `pow_gate_client_redemptions` | http                   | `N`          | `512`       | `MainConf.client_redemptions`   |
| `pow_gate_cookie_name`     | http, server, location    | `<name>`     | `pow_clearance` | `LocationConf.cookie_name`  |
| `pow_gate_cookie_scope_suffix` | http, server, location | `on`\|`off` | `on` | [Scope-derived cookie-name suffix](#scoped-cookie-names-and-migration-050) |
| `pow_gate_cookie_domain`   | http, server, location    | `<domain>`   | host-only   | `LocationConf.cookie_domain`    |
| `pow_gate_cookie_path`     | http, server, location    | `<path>`     | `/`         | `LocationConf.cookie_path`      |
| `pow_gate_cookie_samesite` | http, server, location    | `Lax\|Strict\|None` | `Lax` | `LocationConf.cookie_samesite`   |
| `pow_gate_cookie_secure`   | http, server, location    | `on`\|`off`  | `on`        | `LocationConf.cookie_secure`    |
| `pow_gate_cookie_httponly` | http, server, location    | `on`\|`off`  | `on`        | `LocationConf.cookie_httponly`  |
| `pow_gate_cookie_partitioned` | http, server, location | `on`\|`off`  | `off`       | `LocationConf.cookie_partitioned` |
| `pow_gate_status`          | location          | —            | —           | [Outcome counters](#metrics) |
| `pow_gate_state_file`      | http              | `<file>`     | (unset)     | [Keep clearances across a restart](#surviving-a-restart) |
| `pow_gate_verifier <name>` | http (block)      | `{ … }`      | —           | `MainConf.verifiers`       |
| `pow_gate_redis`           | http (block)      | `{ … }`      | (absent: shared memory) | [Redis redemption backend](#redis-backend) |

Defaults marked `—` are required when the feature is used. **Every directive
except the `pow_gate_verifier` and `pow_gate_redis` blocks, `pow_gate_status`
and `pow_gate_state_file` inherits** down
`http → server → location`
and can be overridden at any level (standard nginx merge, just like `proxy_*`).
The verifier block stays `http`-only because it registers a *global* named
allowlist referenced by `verify:<name>` from anywhere; the Redis block is
instance-wide. The command table that
encodes these contexts lives in [`src/config.rs`](../src/ngx-http-pow-gate/src/config.rs).

---

## Core directives

### `pow_gate on | off;`

> Context: `http`, `server`, `location` · Default: `off` · Inheritable flag

The master switch for a location. `off` makes the handler return `NGX_DECLINED`
immediately — the request goes straight to your upstream with zero gate overhead.
Because it's a standard nginx flag, you set it broadly and turn it off precisely:

```nginx
server {
    location / { pow_gate on;  proxy_pass http://backend; }
    location = /healthz { pow_gate off; return 200; }   # excluded
}
```

### `pow_gate_trusted $var;`

> Context: `server`, `location` · Argument: a complex value (literal or `$variable`)

The gate allows the request and stops when this evaluates to `"1"`. It is
**source-agnostic** — any variable works. `geo` is the recommended default for
**IP ranges** (it is the only stock matcher that understands CIDR / longest-prefix):

```nginx
geo $pow_trusted {
    default        0;
    10.0.0.0/8     1;     # internal
    203.0.113.5/32 1;     # office egress
}
location / {
    pow_gate         on;
    pow_gate_trusted $pow_trusted;
}
```

#### Alternative: `map` (when trust is not a CIDR range)

`map` matches a variable **as a string** — it has no CIDR/subnet math, so use it
when trust keys off something other than an IP range (mTLS, a header, an API
token, `$server_name`) or off a short list of exact IPs. The output must be
`"1"`/`"0"` just like `geo`.

```nginx
# 1) mTLS client certificate
map $ssl_client_verify $pow_trusted {
    default  0;
    SUCCESS  1;
}

# 2) shared internal header / API token
map $http_x_internal_token $pow_trusted {
    default       0;
    "s3cr3t-xyz"  1;
}

# 3) a handful of exact IPs (no ranges)
map $remote_addr $pow_trusted {
    default      0;
    203.0.113.5  1;
    198.51.100.7 1;
}

# 4) coarse octet-boundary prefixes via anchored regex (fragile — prefer geo)
map $remote_addr $pow_trusted {
    default      0;
    ~^10\.       1;     # ≈ 10.0.0.0/8
    ~^192\.168\. 1;     # ≈ 192.168.0.0/16
}
```

Rule of thumb: **IP ranges → `geo`**; **mTLS / header / token / exact IPs →
`map`**. You can also layer them (`geo $ip_zone; map $ip_zone $pow_trusted`).
Either way `pow_gate_trusted` only sees the resolved `$pow_trusted` value.

### `pow_gate_decision $var;`

> Context: `server`, `location` · Argument: a complex value · Default: `challenge`

The per-request verdict, normally produced by a `map`. See
[Decision values](#decision-values). If unset/empty, the client is challenged.

```nginx
map $http_user_agent $pow_decision {
    default                  challenge;
    ~*(gptbot|bytespider)    deny;
    ~*(googlebot|bingbot)    verify:search_engines;
}
location / {
    pow_gate          on;
    pow_gate_decision $pow_decision;
}
```

### `pow_gate_page <file>;`

> Context: `http`, `server`, `location` · Default: embedded `challenge.html`

Path to a custom challenge/progress page. Loaded and cached once at config time;
`{{difficulty}}` and `{{endpoint}}` placeholders are substituted before caching.
If omitted, the page compiled into the module
([`assets/challenge.html`](../assets/challenge.html)) is used, so the module works
with zero extra files. An unreadable file is a config-load error — nginx refuses
to start/reload instead of silently falling back to the embedded page.

Your page only needs these hook IDs for the solver to drive it: `#pow-status`,
`#pow-progress`, `#pow-percent`, `#pow-error`. Everything else is yours. Full
guide — contract, placeholders, minimal template, reload caveat — in
[docs/challenge-page.md](challenge-page.md).

> The **solver** (`{endpoint}solver.js`) is **always provided by the module** from
> its embedded copy — there is no override directive. It is the client half of the
> proof-of-work protocol and must stay in lockstep with the engine, so it ships
> with the module. You customize the *page*; the solver is fixed.

### `pow_gate_nojs_page <file>;`

> Context: `http`, `server`, `location` · Default: embedded `challenge-nojs.html`

Path to a custom **no-JS** challenge page, served on `challenge:nojs` decisions
(see [Decision values](#decision-values)). Unlike `pow_gate_page`, its
placeholders are substituted **per request** (the grant token is one-shot):
`{{pass_url}}` — the redeem URL your page must meta-refresh or link to — and
`{{delay}}` — the wait in seconds. The template bytes are still cached at
config time, and an unreadable file is a config-load error, same as
`pow_gate_page`. The embedded default
([`assets/challenge-nojs.html`](../assets/challenge-nojs.html)) works in lynx,
w3m and any browser with JavaScript disabled.

### Client and policy binding (protocol v2)

`pow_gate_ipv4_prefix` defaults to **32** and `pow_gate_ipv6_prefix` to **128**:
clearances are tied to the exact client address and User-Agent. Prefix 0 is
rejected. IPv6 `/64` is an optional compromise for privacy-address rotation;
clients inside that subnet then share the same address binding.

`pow_gate_policy <name>` defaults to `default`. It joins cookie scope and endpoint
in the authenticated policy identity. Change the name to invalidate existing
clearances in that scope. Different difficulty tiers are also enforced: an easy
or no-JS clearance never grants a stronger PoW policy. Configure an endpoint in
the same location when overriding policy/difficulty there:

```nginx
location /search/ {
    pow_gate on;
    pow_gate_policy search;
    pow_gate_difficulty 2000000;
    pow_gate_endpoint /search/.pow/;
    proxy_pass http://backend;
}
```

The default 2 MiB replay store is shared by all workers and survives graceful
reloads. Its full restart invalidates cookies/challenges; saturation returns 503.
[`pow_gate_client_redemptions`](#pow_gate_client_redemptions-n) keeps one client
from saturating it.
The optional [Redis backend](redis.md) supports multiple instances and survives
process restarts. See [security.md](security.md) for limits and guarantees.

### `pow_gate_difficulty N;`

> Context: `http`, `server`, `location` · Argument: integer

The *expected number of hashes* a client performs per solve. The module converts
it to a 256-bit target (`target = 2^256 / N`). Higher = more client CPU = more
friction. See [Tuning](#tuning-pow_gate_difficulty). Inherits and is overridable
per server/location, so you can run a harder gate on a hot path
(`location /search/ { pow_gate_difficulty 200000; }`) than on the rest of the site.

### `pow_gate_hmac_key_file <file>;`

> Context: `http`, `server`, `location` · Argument: file path · **Required wherever `pow_gate on`**

The server secret used to HMAC-sign clearance cookies and challenge salts.

> **Fail-closed.** Wherever the gate is enabled, this must point to a readable
> file of **at least 16 bytes** (use 32+). If it is missing, unset, or too short,
> nginx **refuses to start** (`nginx -t` fails) rather than running with an empty
> key — an empty/known key would make every clearance and challenge token
> forgeable. The worker also re-checks at request time: if *it* cannot read the
> file (e.g. wrong ownership, see below), the gate fails closed — clients are
> challenged and `/.pow/` returns `503` — instead of falling open. Run the worker
> as the key file's owner.

Set it once at `http` and let it inherit — that keeps a single key everywhere, which is
what you want: the `pow_gate_endpoint` location that *issues* a clearance and the
gated location that *verifies* it must resolve to the **same** key (and the same
`pow_gate_endpoint`), or clearances won't validate. Override per server/location
only for deliberate isolation between vhosts. Generate 32+ random bytes and lock
it down:

```bash
head -c 32 /dev/urandom > /etc/pow/hmac.key
chmod 600 /etc/pow/hmac.key
chown nginx:nginx /etc/pow/hmac.key
```

Rotating the key invalidates all outstanding clearances (clients re-solve once).

### `pow_gate_clearance_ttl <time>;`

> Context: `http`, `server`, `location` · Default: `12h`

Maximum clearance age after a solve. Both the signed expiry and the current
location's TTL are enforced; lowering this setting also restricts older cookies.
The default is `12h`. Shorter lifetimes increase repeat solving for visitors and
reduce how long a crawler can browse after one solve. Choose using observed
traffic and combine with request limits.

Cookies remain bound to their address/UA/policy context. Optional fetch proofs
add key possession where required, but client-controlled fetch metadata does not
prevent arbitrary HTTP clients from omitting that requirement. See
[security.md](security.md) for the exact guarantees and limitations.

nginx time syntax: `30m`, `12h`, `72h`, `90s`.

### `pow_gate_proof_skew <time>;`

> Context: `http`, `server`, `location` · Default: `5s`

The validity window for the per-request proof timestamp. Must absorb realistic
clock skew and network delay between client and server, but small enough that a
captured proof can't be meaningfully replayed. `5s` is a sane start. The bundled
solver stamps proofs with the server's time (see
[protocol](protocol.md#server-time-and-clock-skew)), so wrong *device* clocks do
not need a larger window; keep it at `5s`-`10s`. Only raise it if a custom client
cannot use `X-Pow-Now`, and check `$pow_gate_reason` for `proof_skew` first.

### `pow_gate_require_proof on | off;`

> Context: `http`, `server`, `location` · Default: `off`

Controls whether a valid per-request proof (`X-Pow-Proof`) is **required** on
fetch/XHR requests that present a clearance cookie.

- `off` (default) — a valid context-bound cookie is accepted on every request (the proof
  is still verified when present, but never demanded). This is the default
  because demanding the proof only works when the gated site's own pages can
  sign one, which needs page-side integration: something must load the
  clearance key and attach `X-Pow-Proof` to every `fetch`/XHR call the pages
  make. Without that, `on` challenges all of the site's AJAX.
- `on` — a request the browser marks as scripted fetch/XHR
  (`Sec-Fetch-Dest: empty`) must carry a valid proof signed by the
  clearance-bound key; a context-bound cookie alone does not satisfy this
  request shape. Enable it only once your pages attach proofs
  to their own `fetch`/XHR traffic.

Only fetch/XHR calls can attach a custom header, and browsers mark exactly
those with `Sec-Fetch-Dest: empty` — so everything else is always allowed on
a valid context-bound cookie: top-level navigations, tag-driven subresource loads
(`<script>`, `<img>`, `<link rel=stylesheet>`, fonts, media), and clients that
send **no** `Sec-Fetch-*` metadata at all (older browsers, non-browser
agents). Requiring a proof of those would challenge every static asset on a
gated page. Note that `Sec-Fetch-Mode` is deliberately not the signal: fonts,
module scripts and preloads use `mode: cors` yet still cannot carry headers.

### `pow_gate_endpoint <prefix>;`

> Context: `http`, `server`, `location` · Default: `/.pow/`

The URL prefix for the internal routes the module serves
(`challenge`, `solver.js`, `verify`, `status`, `pass`). Change it if `/.pow/` collides with your
app. Must start and end with `/` and name a path of its own; `nginx -t` rejects
anything else. The same value is injected into the page as `{{endpoint}}`.

The whole prefix belongs to the module. A path under it that is not one of these
routes is answered with `404` (`reason=unknown_endpoint`) and never reaches the
upstream, because these routes are served before any decision or clearance check.
Do not choose a prefix under which your application serves something itself.

### `pow_gate_replay on | off;`

> Context: `http`, `server`, `location` · Default: `on`

Keep a challenged **request that carried data** alive across the challenge
instead of losing it — `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, WebDAV's
`PROPFIND`/`PROPPATCH`/`LOCK`/`MKCOL`, or whatever else your API speaks. The
rule is a deny-list, not a verb table: everything is replayable except `GET` and
`HEAD` (nothing to keep — the reload re-issues them), `TRACE` (must not carry a
body) and `CONNECT` (not a request-response exchange). What decides is whether
the request actually declared a body, and the method is echoed back **verbatim**
— HTTP methods are case-sensitive.

Only requests **the site itself** sent are kept. The solver re-issues the request
from a page on your origin, so the repeat carries `SameSite` cookies and your own
`Origin`; doing that for a form on another website would defeat your
application's CSRF protection. A request counts as the site's own when the
browser says `Sec-Fetch-Site: same-origin` (or `none` without a foreign `Origin`).
Browsers without fetch metadata, and all browsers on plain-HTTP sites, need an
`Origin` header that matches the `Host` nginx receives.

> **Callbacks that arrive as a cross-site `POST`** — SAML and OIDC `form_post`
> logins, some payment providers — are therefore not carried across a challenge,
> and a `SameSite=Lax` clearance cookie does not accompany them either. Turn the
> gate off for those endpoints (`pow_gate off;`); they authenticate the message
> themselves.

A clearance expires while a page is open; the user submits the form; the gate
answers that `POST` with the challenge page. Once the solve finishes there is
nothing left to submit — reloading re-issues a `GET`, or makes the browser ask
the user to confirm a resubmission. With `pow_gate_replay on` the module reads
the body first and embeds the whole request in the challenge page it is already
sending back to that same client:

```html
<script id="pow-replay" type="application/json">
{"method":"POST","url":"/order","type":"application/x-www-form-urlencoded","body":"<base64url>"}
</script>
```

`solver.js` re-issues it the moment the clearance cookie is set. What a form can
send (`application/x-www-form-urlencoded`, `multipart/form-data` including files,
`text/plain`) goes back as a real form submit, so redirects, history, downloads
and the response's own security headers work as usual. Anything else goes through
`fetch`, and its answer is shown as plain text.
Request-body replay stores no server-side payload, because the client
already has the data. The page carrying it is sent `Cache-Control: no-store`.

Not captured (the request is lost exactly as it was before this existed — the
client is still challenged and still gets through):

- bodies over [`pow_gate_replay_max_body`](#pow_gate_replay_max_body-size), and
  bodies with no declared length (`Transfer-Encoding: chunked`) — reading those
  blind is exactly what the budget exists to prevent. (A body over
  `client_max_body_size` never gets this far: nginx `413`s it before the gate
  runs.);
- requests from another website, or whose origin cannot be told (see above). The
  solver then opens the page with a `GET` instead of offering to resend;
- requests the browser marks as ones that will not render the page —
  `Sec-Fetch-Dest` other than `document`, `iframe` or `frame`. A `fetch`/XHR
  call gets the challenge page as inert bytes, so there is nothing to replay
  from; API clients must handle a re-solve themselves;
- anything beyond 16 MiB of captured requests that one worker still has to
  deliver. The page stays in memory until the client has read it, so without a
  total many slow clients could exhaust it. One request always fits;
- the `challenge:nojs` tier — a meta-refresh cannot carry a body, and without
  JavaScript nothing can re-issue the request.

Set `off` to restore the old behaviour (and never read an un-cleared client's
body), e.g. on an upload location.

### `pow_gate_replay_max_body <size>;`

> Context: `http`, `server`, `location` · Default: `1m`

The largest request body captured for a replay. This is a real budget, not a
formality: the body is read into the worker *before* the client has proven
anything, so it bounds what an un-cleared client can make nginx buffer. A
declared `Content-Length` above it means the body is never read at all.

The default deliberately matches nginx's own `client_max_body_size` default
(`1m`): a body the server would have accepted is a body worth keeping across a
challenge.

`client_max_body_size` still wins, and it wins *first* — nginx rejects an
over-limit declared body with `413` in the FIND_CONFIG phase, which runs before
ACCESS, so such a request never reaches the gate at all (that is nginx's
behaviour with the gate off, too). Setting this directive higher than
`client_max_body_size` therefore does nothing useful, but breaks nothing either;
setting it *lower* is the meaningful direction, when you want a tighter buffer
budget for un-cleared clients than the body limit you otherwise accept.

On file-upload locations prefer `pow_gate_replay off;` over reasoning about
sizes at all.

### `pow_gate_confirm_cross_site on | off;`

> Context: `http`, `server`, `location` · Default: `on`

After the solve the page reloads itself. Browsers treat that reload as a request
from your own site, even when a link on another website led to the page. Cookies
marked `SameSite=Strict`, which the browser withheld from the original request,
can go along with the reload (Chromium does this; Firefox keeps withholding them).
Without a check, a link like `/account/unlink?id=5` on a foreign page would run in
the visitor's session, which `Strict` is meant to prevent.

With `on`, the challenge page of a cross-site request carries digests of the
cookie names that arrived. Before leaving the page, the solver has
`{endpoint}status` compare them with those of its own, same-origin request. Only
if that one carries more cookies is the visitor shown the address and asked to
continue. A visitor without such cookies, for example coming from a search engine
for the first time, never notices.

Set `off` where something in front of nginx adds a cookie to every first response
(a load balancer's sticky-session cookie looks like a withheld one, so first-time
visitors from other sites would be asked too) and your application does not rely on
`SameSite=Strict` for `GET` requests. The check needs fetch metadata, which
browsers send only to HTTPS sites. Independently of it, do not let a `GET` change
anything on the strength of `SameSite=Strict` alone; the no-JS tier redirects from
your own site as well.

### `pow_gate_client_redemptions N;`

> Context: `http` · Default: `512` · `0` = no limit · local store only

How many challenges and no-JS grants one client network may redeem within two
minutes, the lifetime of a challenge. A client network is one IPv4 address or one
IPv6 /64. Beyond that the answer is `429` (`reason=client_limit`).

Entries of the one-use store are never evicted while they are live, so without a
limit a single client could fill it and keep every new visitor out. The default
allows about four *new* visitors per second behind one shared address (company or
carrier NAT); visitors who hold a clearance do not count. Raise it if you see
`client_limit` for a legitimate network. If you see it for everyone, nginx
probably sees your load balancer's address instead of the client's: configure
realip first.

This limits how much of the store one client takes, not its request rate. Put a
[`limit_req`](#global-limits-for-regular-traffic) in front of the gate as well.

---

## Clearance-cookie directives

Control the name and attributes of the `Set-Cookie` the module emits after a
solve. All are valid in `http`, `server`, and `location` (they inherit and
override like the rest) and are assembled in
[`engine::clearance::build_set_cookie`](../src/ngx-http-pow-gate/src/engine/clearance.rs). Defaults are
hardened (`Secure`, `HttpOnly`, `SameSite=Lax`, host-only) — change them only
with reason.

### `pow_gate_cookie_name <name>;`

> Default: `pow_clearance`

The cookie **base** name. The same name is used when *reading* the cookie on later
requests, so changing it does not strand existing clients beyond one re-solve.
Use this to avoid collisions or to obscure the mechanism. Browsers discard a cookie
whose name starts with `__Secure-` or `__Host-` unless its attributes fit, so nginx
refuses to start with such a mismatch: both need `Secure`, and `__Host-` also needs
path `/` and no domain. With
`pow_gate_cookie_scope_suffix on` (the default) the effective name is this base
plus a scope-derived suffix — see
[Scoped cookie names](#scoped-cookie-names-and-migration-050).

### `pow_gate_cookie_domain <domain>;`

> Default: *(unset — host-only cookie)*

Sets the cookie `Domain=`. Leave unset for a **host-only** cookie (matches only
the exact host that served `/verify`) — the safest default and correct for a
single hostname. Set it to a parent domain to **share one clearance across
subdomains**:

```nginx
pow_gate_cookie_domain .example.com;   # app.example.com + www.example.com share clearance
```

A server that should not share sets `pow_gate_cookie_domain "";`, which ends the
inheritance and makes its cookie host-only again. The same works for `pow_gate_page`
and `pow_gate_nojs_page`, to return to the built-in page.

Don't set a domain you don't control or a public suffix — browsers reject those.

### `pow_gate_cookie_path <path>;`

> Default: `/`

The cookie `Path=`. `/` (whole site) is almost always right. Narrow it only if
the gate guards a sub-tree and you want the cookie scoped to it.

### `pow_gate_cookie_samesite Lax | Strict | None;`

> Default: `Lax`

The `SameSite` attribute.

- `Lax` — sent on top-level navigations; good default, survives clicking a link
  to your site.
- `Strict` — never sent cross-site; can cause an extra challenge when arriving
  from an external link.
- `None` — sent on all cross-site requests; **requires** `Secure`, so the module
  forces `Secure` on when you pick `None`. Use only if the gated origin is loaded
  cross-site (embedded, third-party context).

### `pow_gate_cookie_secure on | off;`

> Default: `on`

Adds the `Secure` flag (cookie only sent over HTTPS). Keep `on` in production.
Turning it `off` is for plain-HTTP local testing only. Forced `on` when
`SameSite=None`.

### `pow_gate_cookie_httponly on | off;`

> Default: `on`

Adds `HttpOnly` (JavaScript cannot read the cookie). Keep `on` — the solver never
needs to read the clearance cookie from JS; the browser sends it automatically.
Only turn `off` if some client-side code must inspect it (rare, discouraged).

### `pow_gate_cookie_partitioned on | off;`

> Default: `off`

Adds `Partitioned` ([CHIPS](https://developer.mozilla.org/en-US/docs/Web/Privacy/Guides/Privacy_sandbox/Partitioned_cookies))
and forces `Secure`, which browsers require for it. Turn it on when the gated
site is embedded in an `<iframe>` on another site: browsers that block
third-party cookies drop an unpartitioned clearance there, and the visitor
loops on the challenge. Combine it with `pow_gate_cookie_samesite None`. A
partitioned cookie is scoped to the embedding site, so the visitor solves once
per embedding site. With the scope suffix on, switching this directive changes
the cookie name; existing clearances are re-earned once.

> **Max-Age** is not a separate directive — it tracks `pow_gate_clearance_ttl`,
> so the cookie expires exactly when the clearance does.

Example — share clearance across subdomains, relax SameSite for an embedded app:

```nginx
http {
    pow_gate_cookie_name     gate_clearance;
    pow_gate_cookie_domain   .example.com;
    pow_gate_cookie_samesite None;          # forces Secure on
    pow_gate_clearance_ttl   1h;            # → cookie Max-Age=3600
}
```

Resulting header:

```
Set-Cookie: gate_clearance=<token>; Path=/; Domain=.example.com; Max-Age=3600; SameSite=None; Secure; HttpOnly
```

---

## Decision values

`pow_gate_decision` understands exactly these:

| Value                   | Effect                                                                 |
| ----------------------- | ---------------------------------------------------------------------- |
| `allow`                 | Pass to upstream. No challenge.                                        |
| `deny`                  | `403 Forbidden`. No challenge offered, and the routes under `pow_gate_endpoint` refuse the client too. Only `pow_gate_trusted` overrides it. |
| `deny:<status>`         | Refuse with another status from 400 to 599, for example `deny:429` or `deny:410`. `deny:444` closes the connection without sending a response. A status outside that range denies with 403. |
| `challenge`             | Must solve PoW at the configured difficulty (unless already cleared). The default. |
| `challenge:<N>`         | Must solve PoW at difficulty `N` — per-client cost without a separate `location`. The issued difficulty is HMAC-bound into the challenge token, so a client cannot swap in an easier one. |
| `challenge:js`          | JS-execution proof only (difficulty 1): the keypair + verify roundtrip is the whole test, no measurable hashing. The cheap tier for clients you barely suspect. |
| `challenge:nojs`        | No-JS meta-refresh challenge: wait `2` seconds, then redeemed via `{endpoint}pass`. For text browsers (lynx, w3m), accessibility setups, JS-free clients. |
| `challenge:nojs:<secs>` | Same, explicit wait (clamped to 1–30 s).                               |
| `verify:<name>`         | Run `pow_gate_verifier <name>`; pass if it confirms the IP, else challenge. |
| *(empty)*               | Treated as `challenge`.                                                |

`deny` is final: nginx's `satisfy any` does not let an `allow` rule or a login of the
same location overrule it. It must judge all requests of one client alike. A map
that denies a script's `fetch` but not the page load of the same browser would show
the challenge page and then refuse to hand out the challenge.

`challenge:<N>` and `challenge:js` are absolute. They replace the location's
`pow_gate_difficulty`, also when that is higher: with `challenge:js` in an inherited
map, a location with `pow_gate_difficulty 2000000` still costs such a client nothing.
Give an expensive path a decision map of its own if no client may go below a
certain price there.

`verify:<name>` that *fails* falls through to a challenge — it does **not** deny.
That way a real client behind an odd UA still has a route through. Anything
unparsable is treated as plain `challenge` — a typo in a `map` can never open
the gate.

Tier intuition (mirrors what Anubis calls its challenge methods): `challenge:js`
for low suspicion, `challenge`/`challenge:<N>` scaling up with suspicion,
`challenge:nojs` **only** where you deliberately route text-browser UAs — it is
the weakest tier (a headless browser waits it out trivially) and is therefore
never reachable unless your `map` sends a client there:

```nginx
map $http_user_agent $pow_decision {
    default                          challenge:js;    # cheap JS proof
    ~*(python|curl|go-http|scrapy)   challenge:500000; # expensive for tools
    ~*(lynx|w3m|links|elinks)        challenge:nojs;  # text browsers: time-based
    ~*(gptbot|bytespider)            deny;
    ~*(googlebot|bingbot)            verify:search_engines;
}
```

The no-JS clearance cookie carries no key binding (a text browser cannot sign
per-request proofs), so under `pow_gate_require_proof on` such a client's
fetch/XHR requests would still be challenged — irrelevant for actual text
browsers, but do not route ordinary browsers to `challenge:nojs` on a site
that enforces proofs.

---

## The `pow_gate_verifier` block

> Context: `http` · Form: `pow_gate_verifier <name> { … }`

Defines a named good-bot verifier referenced as `verify:<name>` from a `map`.

```nginx
pow_gate_verifier search_engines {
    ip_ranges_url     https://developers.google.com/static/crawling/ipranges/common-crawlers.json;
    ip_ranges_url     https://www.bing.com/toolbox/bingbot.json;
    ip_ranges_refresh 12h;
    fcrdns_suffix     .googlebot.com .google.com .search.msn.com;
    fcrdns_ttl        1h;
}
```

Inner directives:

| Inner directive     | Args                 | Meaning                                                        |
| ------------------- | -------------------- | ------------------------------------------------------------- |
| `ip_ranges_url`     | `<url>` (repeatable) | Official JSON IP-range feed to fetch and merge.               |
| `ip_ranges_refresh` | `<time>`             | How often to re-fetch the feeds (e.g. `12h`).                 |
| `ip_ranges_max_stale` | `<time>`           | How long a feed's last good snapshot stays valid without a successful refresh (default `48h`; see [Crawler feed freshness](#crawler-feed-freshness)). |
| `fcrdns_suffix`     | `<suffix> …`         | Allowed reverse-DNS suffixes (matched on a DNS **label boundary**). |
| `fcrdns_ttl`        | `<time>`             | How long to cache an FCrDNS verdict per IP.                   |

A verifier passes a client if its IP is in the merged ranges **or** FCrDNS
confirms it. Both are cache-backed; the request hot path never makes a network
or DNS call. Refreshers run per worker (`init_process`). Define multiple blocks
with different names for different bot classes. A name may be defined only once:
nginx refuses to start on a second block, for example your own `search_engines` next
to the one in [`rules/verifiers.conf`](../rules/verifiers.conf).

`fcrdns_suffix` matches on a **DNS label boundary**, so `googlebot.com` accepts
`crawl-1.googlebot.com` but rejects the look-alike `evilgooglebot.com`. A leading
dot is optional (`.googlebot.com` and `googlebot.com` behave identically). FCrDNS
still requires the forward lookup of the PTR name to resolve back to the same IP,
so a matching suffix alone is never sufficient.

---

## Inheritance & how `off` wins

`pow_gate`, `pow_gate_page`, and `pow_gate_difficulty` inherit from `http` →
`server` → `location` using nginx's standard merge. The interesting case:

```nginx
server {
    pow_gate on;                              # default for the whole server
    location / { proxy_pass http://backend; } #  → inherits ON
    location = /robots.txt {                  #  → explicit OFF wins
        pow_gate off;
        proxy_pass http://backend;
    }
}
```

This works because `create_location_conf` marks `enabled` as `NGX_CONF_UNSET` and
`merge_location_conf` calls `ngx_conf_merge_value` — set-here beats inherited, and the
final fallback default is `off`. `pow_gate_trusted` and `pow_gate_decision`
**do** inherit too (set them once at `server` and every location picks them up;
override in a specific location if needed) — they're valid in `server` and
`location`.

---

## Recipes

**Protect everything, exclude well-known paths:**

```nginx
server {
    # set once at server level — every location inherits it
    pow_gate          on;
    pow_gate_trusted  $pow_trusted;
    pow_gate_decision $pow_decision;

    location /               { proxy_pass http://backend; }   # inherits: gated
    location = /robots.txt   { pow_gate off; proxy_pass http://backend; }
    location = /favicon.ico  { pow_gate off; proxy_pass http://backend; }
    location ^~ /.well-known/ { pow_gate off; proxy_pass http://backend; }
}
```

Because `pow_gate`, `pow_gate_trusted`, and `pow_gate_decision` now inherit, you
declare them once on the `server` and only flip `pow_gate off;` on the
exceptions — no repetition.

**Credentialed API — gate off, upstream validates the key:**

```nginx
location ^~ /api/ { pow_gate off; proxy_pass http://backend; }
```

**Behind a load balancer — fix the client IP first (or `geo`/verifiers see the LB):**

```nginx
set_real_ip_from 10.0.0.0/8;
real_ip_header   X-Forwarded-For;
```

**Harder gate for a hot path, softer elsewhere:**

```nginx
location /        { pow_gate on; pow_gate_difficulty 50000;  pow_gate_decision $pow_decision; }
location /search/ { pow_gate on; pow_gate_difficulty 200000; pow_gate_endpoint /search/.pow/; pow_gate_decision $pow_decision; }
```

---

## Tuning `pow_gate_difficulty`

`N` is the expected hash count. Rough intuition: the solver hashes in pure JS
across one Web Worker per core — a modern laptop does ~2 MH/s *per thread*
(8–15 MH/s total), a low-end phone roughly a tenth of that. Where workers are
unavailable (strict CSP `worker-src`, very old browsers) it falls back to a
single thread at the per-thread rate:

| `N`          | ~Human wait            | Use when                                         |
| ------------ | ---------------------- | ------------------------------------------------ |
| `50000`      | imperceptible (<0.1 s) | light deterrence, very latency-sensitive pages   |
| `500000`     | ~0.1–0.5 s             | sensible deterrence                              |
| `2000000`    | ~0.5–2 s               | aggressive scraping, you accept some human delay |
| `10000000+`  | several seconds        | targeted abuse; expect complaints from slow devices |

> The compiled-in default is still `50000`, chosen when the solver was ~30×
> slower. With the worker solver that costs an attacker only ~25 ms of one
> core per clearance — consider raising it explicitly.

Pick the smallest `N` that meaningfully taxes a scraping farm. Cost is linear in
`N` for the attacker *and* the honest visitor — there's no free lunch, so combine
with `limit_req` rather than cranking difficulty to extremes.

### Global limits for regular traffic

[`examples/regular-traffic-limits.conf`](../examples/regular-traffic-limits.conf)
is a complete include for the `http {}` context. Initial budgets are 5 dynamic
requests/second (burst 20), 40 asset requests/second (burst 80) and 32 concurrent
requests, each per client network: one IPv4 address or one IPv6 /64. Its zones
reserve 5 MiB shared across workers, separately from the gate's 2 MiB zone.
These are starting budgets, not measured Animexx capacity. It starts in dry-run
mode: log `$limit_req_status` and `$limit_conn_status`, inspect representative
traffic including shared NATs, then turn both dry-run directives off to enforce.
No cookie or claimed bot User-Agent exempts traffic from these limits.

nginx applies `limit_req` and `limit_conn` *before* the gate. They count every
request, including those that only get a challenge page and those to `/.pow/`, not
just cleared traffic. For that reason the include sets no site-wide total: with one
in front of the gate, five to ten addresses that never solved a challenge could use
it up and lock out all cleared visitors. Cap the whole behind the gate instead,
with `max_conns` on the upstream or a `limit_req` on an internal server that only
the gated location proxies to; the include shows both.

A dry run applies to every limit of the `http {}` block, not only to those in the
include. Add `limit_req_dry_run off;` next to limits of yours that must stay on.
A dynamic URL ending in `.js` gets the asset budget. Use actual static locations if
your routing permits a stricter split.
Existing server/location `limit_req` or `limit_conn` directives replace that
directive family's inherited list: repeat all applicable limits there. HTTP/2
and HTTP/3 count concurrent requests individually for connection limiting.
See nginx's [request-limit](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html)
and [connection-limit](https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html)
documentation. Request limits do not cap unauthenticated TCP handshakes or replace
upstream capacity controls. Leave the site-specific upload limits where needed.

---

## Common mistakes

- **No `set_real_ip_from` behind a proxy** → `geo`/verifiers match the load
  balancer's IP, so everyone looks trusted or nobody does. Configure realip.
- **Gating `/.well-known/` or ACME paths** → breaks cert issuance/renewal.
  Exclude them.
- **World-readable HMAC key** → anyone who reads it forges clearances. `chmod 600`.
- **HMAC key the worker can't read** → with `chmod 600` owned by `root`, an
  unprivileged nginx worker can't read it and the gate **fails closed** (clients
  stuck on the challenge, `/.pow/` returns `503`). `chown nginx:nginx` the key so
  the worker user owns it. Missing/short key now makes `nginx -t` fail outright.
- **`pow_gate_proof_skew` too low** → clients with skewed clocks fail forever.
  `5s`–`30s` is reasonable.
- **`pow_gate_require_proof on` without page integration** → every `fetch`/XHR
  call the site's pages make is challenged (they present the cookie but nothing
  signs `X-Pow-Proof` for them), so all AJAX returns the challenge page as
  `200 text/html`. Symptom walkthrough and the one-command check:
  [troubleshooting.md](troubleshooting.md).
- **Expecting non-JS clients to pass a challenge** → they can't. `allow` or
  exclude feeds, monitors, and other scripted-but-legitimate consumers.
- **Different `pow_gate_hmac_key_file` / `pow_gate_endpoint` / `pow_gate_policy` on the issuing vs.
  gated location** → clearances won't validate. Set them at `http` and let them
  inherit unless you deliberately want per-vhost isolation.


## Scoped cookie names and migration (0.5.0)

`pow_gate_cookie_scope_suffix on|off` inherits at `http`, `server`, and `location`
and defaults to **on**. The effective cookie name is the configured base name
(default `pow_clearance`) plus `_` and 24 hexadecimal characters derived from its
scope. Domain, path, SameSite, effective Secure/HttpOnly flags, endpoint, policy
and address prefixes define the scope. TTL/difficulty changes do not rename the
cookie; authenticated lifetime/assurance checks still enforce them.

Upgrading from fixed names requires one fresh solve. Legacy unsuffixed cookies
are not accepted or deleted at unknown paths/domains. They expire naturally and
cannot shadow the newly named cookie. Update any CDN bypass rules, dashboards
or integrations that assumed an exact fixed name. To retain an exact custom
name, explicitly set `pow_gate_cookie_scope_suffix off`; when changing scope in
that mode, also change the base cookie name to avoid old-cookie collisions.

The browser probes `GET {endpoint}status` after verification before navigating.
A valid clearance returns 204; missing/invalid clearance returns 409. This probe
uses the same policy/assurance/proof checks as content. Ensure the endpoint lies
inside the cookie path and receives the same policy as the protected content.
Blocked cookies stop after three attempts with a visible error, without reloads.

## Crawler feed freshness

Inside `pow_gate_verifier`, `ip_ranges_max_stale <time>` defaults to **48h** and
must be at least `ip_ranges_refresh`. Each URL retains its own last-known-good
snapshot. Failed, malformed, oversized or empty replacements retain that source
only until its freshness deadline. Other healthy sources keep refreshing.
The expiry check runs on every lookup even if refresh is delayed. Successful
refresh intervals have ±10% jitter; each fetch has a 10-second total deadline.
There are at most 32 sources per verifier, an 8 MiB response limit per source,
and 100,000 entries per feed. Malformed CIDRs reject the whole replacement.
Refresh/FCrDNS times must be positive and at most 365 days. Where the refresh time
comes close to `ip_ranges_max_stale`, the next fetch starts at 90% of the latter, so
that a healthy feed never goes stale in between. The initial snapshot
is empty, so unknown bots are challenged until a feed or DNS result confirms them.

## Outcome logging

Use nginx variables in `log_format` to inspect gate outcomes without sending
untrusted client headers upstream:

```nginx
log_format pow '$remote_addr "$request" $status '
               'pow=$pow_gate_result reason=$pow_gate_reason difficulty=$pow_gate_difficulty';
access_log /var/log/nginx/pow.log pow;
```

`$pow_gate_result` is `off`, `bypass`, `deny`, `challenge`, `issued`, `accepted`,
`rejected`, `error`, `asset`, or `honeypot` (a request for the
[trap URL](#honeypot), reason `trap`). A request passed to the upstream is `bypass` —
including one carrying a valid clearance (`reason=clearance`); `issued` is a
challenge or no-JS grant handed out, and `accepted` is a solution that minted a
clearance. `$pow_gate_reason` supplies a bounded reason such
as `disabled`, `trusted`, `allow`, `verified_range`, `verified_dns`, `verifier_unconfirmed`,
`feed_stale`, `clearance`, `no_clearance`, `policy`, `pow`, `nojs`, `solver`, `invalid_key`,
`invalid_submission`, `invalid_grant`, `body_too_large`, `replay`, `expired`, `client_limit`,
`unknown_endpoint`, `trap_not_followed`, `issuer_unavailable`, or `redemption_unavailable`. Failures have distinct reasons so clock problems are
diagnosable: `challenge_expired` (a `/verify` whose challenge had expired on arrival),
`bad_token`, `wrong_solution`, and `proof_skew` (valid clearance, but the proof
timestamp is outside `pow_gate_proof_skew`; result `challenge` or, on `status`,
`rejected`). A steady stream of `proof_skew` or `challenge_expired` points at
clients with wrong clocks or at a custom client that does not use the server time. `$pow_gate_cookie_name` exposes the effective scoped cookie name, including when
the gate is off in a helper location. `$pow_gate_difficulty` is the effective hash budget,
or 0 when not applicable. Variables are evaluated from request-local state and
are diagnostic output, not policy inputs. Successful issuance/acceptance also
logs at nginx INFO level when enabled. No token, cookie, key or Redis credential
is included in these events. Feed-refresh failures log the source index to stderr.

## Metrics

`pow_gate_status;` makes a location serve the gate's outcome counters in the
Prometheus text format. It takes no argument and is valid in `location` only.

```nginx
location = /pow_gate_status {
    pow_gate off;          # a scraper cannot solve a challenge
    allow 127.0.0.1;
    deny  all;
    pow_gate_status;
}
```

```text
pow_gate_build_info{version="0.8.0"} 1
pow_gate_requests_total{result="bypass",reason="clearance"} 48213
pow_gate_requests_total{result="challenge",reason="no_clearance"} 912
pow_gate_requests_total{result="accepted",reason="pow"} 877
pow_gate_requests_total{result="deny",reason="policy"} 15502
pow_gate_load1 0.42
pow_gate_load_percent 5
```

`pow_gate_requests_total` counts each gated request once, under the final
`$pow_gate_result` / `$pow_gate_reason` pair it is logged with; requests in
locations where the gate is off are not counted. The counters live in a
256 KiB shared-memory zone: they cover all workers of the instance, survive a
graceful reload and start at zero after a full restart. Each nginx instance
reports its own numbers, also with the Redis backend. A request that nginx
redirects internally before logging (for example to an `error_page`) is
counted with the outcome of the redirected request.

Keep the location private. The counters show how much traffic you refuse and
why. [examples/metrics.conf](../examples/metrics.conf) is a ready include.

## Weighted scoring

A `map` turns one input into one value. `pow_gate_weights` adds several of them
up, which stock nginx cannot do:

```nginx
pow_gate_weights  $pow_weight_language $pow_weight_fetch_metadata $pow_weight_agent;
pow_gate_decision $pow_score_decision;
```

Each argument is evaluated per request and read as a signed integer; anything
else, including an empty value, counts as 0. The sum is exposed as
`$pow_gate_score` (clamped to ±1,000,000), which you map to a decision:

```nginx
map $pow_gate_score $pow_score_decision {
    volatile;
    default        challenge;          # 10–19
    ~^-            allow;              # negative
    ~^\d$          challenge:js;       # 0–9
    ~^[2-9]\d$     challenge:400000;   # 20–99
    "~^\d{3,}$"    deny;               # 100 and above
}
```

`volatile` makes nginx evaluate the map again when an internal redirect
(`try_files`, `error_page`, `X-Accel-Redirect`) enters a location with other
weights; otherwise it keeps the first location's result for the whole request. The
module sets this itself for every variable named directly in `pow_gate_decision`,
`pow_gate_trusted`, `pow_gate_difficulty_scale` and `pow_gate_weights`. Maps that
those build on need the parameter.

Quote a regex that contains `{}`; nginx reads an unquoted brace as the start of
a block. The directive inherits and a lower level replaces the whole list.
`$pow_gate_score` is 0 where no weights are configured. A complete example is in
[examples/scoring.conf](../examples/scoring.conf).

## Load-adaptive difficulty

Two variables report how busy the machine is:

| Variable | Content |
| --- | --- |
| `$pow_gate_load` | One-minute load average as an integer percentage of the CPUs available to nginx; `100` means every CPU is busy |
| `$pow_gate_load_1m` | The raw one-minute load average, two decimals |

Both are read from `/proc/loadavg` at most once per second per worker and are
`0` where that file does not exist. Load average counts runnable and
I/O-blocked tasks on the whole machine, not only nginx.

`pow_gate_difficulty_scale $var;` multiplies the difficulty of **newly issued**
challenges by an integer from 1 to 1024. An unset, empty, zero or unparsable
value means 1.

```nginx
map $pow_gate_load $pow_load_scale {
    default                  1;
    ~^1\d\d$                 2;   # 100–199 %
    ~^[23]\d\d$              4;   # 200–399 %
    "~^([4-9]\d\d|\d{4,})$"  8;   # 400 % and above
}
location / {
    pow_gate on;
    pow_gate_difficulty_scale $pow_load_scale;
}
```

The clearance requirement does not change: `/verify` accepts a challenge at or
above the location's difficulty, and the clearance records the location's
difficulty. Raising the scale therefore makes a new clearance more expensive
without sending visitors who already hold one back to the challenge page. Using
`$pow_gate_load` to pick a `challenge:<N>` decision instead does re-challenge
everyone, because that raises the requirement itself.

## Honeypot

The embedded challenge page contains one link that nothing renders and no
person can reach (`display:none`, `aria-hidden`, `tabindex="-1"`,
`rel="nofollow"`). It points at `{endpoint}trap`. A client that requests it
follows every `href` it parses.

The gate reports the request and answers `404`; it does not block anyone by
itself:

- `$pow_gate_result` is `honeypot`, `$pow_gate_reason` is `trap`;
- the [counters](#metrics) gain `result="honeypot"`;
- the error log gets a `warn` line that nginx completes with the client
  address: `pow_gate honeypot hit, client: 203.0.113.9, server: …`.

Only a client that followed the link is reported: one that sends no fetch
metadata, as simple crawlers do, or a navigation from your own site. A browser
that merely loaded the URL, because another website or a forum post embeds it as an
image, gets the same `404` but no log line (`reason=trap_not_followed`). Browsers
send fetch metadata only to HTTPS sites. On a plain-HTTP site such an embedded
image still looks like a hit, so do not ban on this line there.

A fail2ban filter for that line:

```ini
[Definition]
failregex = ^\s*\[warn\] \d+#\d+: \*\d+ pow_gate honeypot hit, client: <HOST>, server:
```

Keep the filter anchored to the start of the line. nginx copies client headers such
as `Referer` into other error messages, so a pattern that matches anywhere lets
anyone have an address of their choice banned.

Add `Disallow: /.pow/` to your `robots.txt` so that well-behaved crawlers never
request it. The no-JS page carries no trap link, because text browsers show
hidden links. A custom `pow_gate_page` has a trap only if you add the link;
the endpoint exists either way.

## Surviving a restart

Without Redis, a full nginx restart creates a new redemption store with a new
random identity, and every clearance issued before it stops verifying.
`pow_gate_state_file <file>;` (`http` only) keeps that identity on disk:

```nginx
http {
    pow_gate_state_file /var/lib/nginx/pow_gate.state;
}
```

The file is created on first start (mode `0600`, owned by the user that starts
nginx) and read on every later start. Use an absolute path in a directory that
user can write to and that survives a reboot. If the file exists but cannot be
read or is malformed, nginx refuses to start. Adding the directive with a
reload records the running store's identity, so the next restart already keeps
the clearances. `nginx -t` only checks that the file could be written and creates
nothing. A reload replaces a file that holds another store's identity.

The list of redeemed challenges is still lost in a restart. To keep a solution
from being redeemed a second time, a restored store refuses every challenge
and no-JS grant issued at or before the second it started; those clients
solve again, at most two minutes' worth of outstanding challenges. Limits are
in [security.md](security.md#restart-survival).

The directive has no effect with `pow_gate_redis`, where Redis holds the
store. Do not point two nginx instances at one file.

## Bundled rules

[`rules/`](../rules/) holds maintained `map` includes and verifier blocks: AI
crawlers, search engines, and an optional list of HTTP libraries and headless
browsers. See [rules/README.md](../rules/README.md).
[`scripts/robots2map.py`](../scripts/robots2map.py) converts the
`Disallow: /` groups of a `robots.txt` into the same format.

## Link previews

Preview fetchers of chat apps and social networks cannot solve a challenge.
[examples/link-previews.conf](../examples/link-previews.conf) admits them by
User-Agent, checks the ones whose operator owns its network against the
client's ASN, and rate-limits all of them per client network, plus the unverified
ones as a whole. Its `limit_req` lines go into the gated location and replace
those inherited from outer levels; the include says which to repeat.

## Optional ASN policy

[examples/asn-policy.conf](../examples/asn-policy.conf) uses the optional
[ngx_http_geoip2_module](https://github.com/leev/ngx_http_geoip2_module) and a local
ASN database to feed native `map` decisions. It introduces no GeoIP dependency in
the gate. Replace documentation ASNs with observed network policy and update the
MaxMind database separately via atomic replacement. Give content and challenge
endpoints identical decisions; URI-only difficulty rules need corresponding
endpoint locations. Keep regular request limits after clearance.

## Redis backend

`pow_gate_redis { ... }` is optional, `http`-only and instance-wide. With no block,
the existing shared-memory backend remains in use. See [redis.md](redis.md) for
required settings, epoch initialization, AUTH, bounds and failover fencing.
