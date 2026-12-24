# Client binding, one-use redemption and cluster coordination

## Implemented: one nginx instance, multiple workers

Protocol v2 binds challenges to the canonical P-256 public key, canonical client
address/network, exact User-Agent, issuing policy/scope and redemption-store
identity. Redemption also requires a signature by the committed key. Clearances
carry the same context and authenticated assurance (PoW difficulty or no-JS wait).
A lower assurance cannot satisfy a stronger policy. Legacy unbound tokens fail.

Address binding defaults to exact IPv4 /32 and IPv6 /128. Configure
`pow_gate_ipv4_prefix` / `pow_gate_ipv6_prefix` to deliberately allow a network;
for example IPv6 /64 tolerates privacy-address rotation within that subnet, but
also allows cookie sharing inside it. IPv4-mapped IPv6 is canonicalized to IPv4.
IP changes cause a fresh challenge. Set up trusted nginx realip processing before
the gate when using a load balancer; arbitrary forwarding headers are not trusted.

`pow_gate_policy` names an operator-controlled policy scope. The context also
includes cookie domain (or normalized request host), name/path, and endpoint.
Difficulty is checked separately as authenticated assurance. A domain cookie can
span subdomains only when their context/policy settings match. Configure matching
endpoints when a protected location overrides its difficulty or scope.

One fixed **2 MiB shared-memory zone for the entire nginx instance** contains
32,768 entries for proof-of-work redemptions, 16,384 for cheap ones (24 bytes
each), 32,768 client counters (16 bytes each), its issuer and nginx allocator
metadata. It is not a 2 MiB allocation per worker. Critical sections are bounded
to 64 probes per table, and the hot clearance path does not lock the zone.
Only fully verified JS/no-JS redemptions enter it; each stores a 128-bit SHA-256
token identifier and expiry. Another valid nonce for the same challenge is still a
replay. Expired slots are reusable; live entries are never evicted. Capacity or
probe-window exhaustion returns 503 instead of growing memory or allowing reuse.

Because live entries stay, whoever fills a table keeps new visitors out for up to
two minutes. Two rules limit that. One client network (an IPv4 address or an IPv6
/64) may redeem `pow_gate_client_redemptions` times per two minutes, 512 by
default, and gets 429 afterwards. No-JS grants and challenges below 1,000 expected
hashes, which cost next to nothing, have the smaller table to themselves, so
farming them cannot block visitors who did real work. An attacker with a few dozen
IPv4 addresses, or an IPv6 allocation larger than /64, can still fill a table;
combine the gate with request limits. Counters that find no free slot are skipped,
never the one-use check.

A streaming filter stops verification bodies above 8 KiB before the nginx save
filter buffers/spools them, including unknown-length HTTP/2 and chunked HTTP/1.1
bodies. An additional bounded collector protects the JSON parsing buffer.

The nginx shared mutex serializes redemptions across workers. Expiry is sampled
inside that lock using a shared clock high-water mark, so scheduling delays or
backward wall-clock adjustments cannot reopen reclaimed challenges. Graceful reloads
reuse the zone, keeping outstanding challenges, cookies and spent tokens valid.
A full restart creates a fresh random issuer and invalidates older tokens.
In the default local backend, independent nginx instances reject each other's
tokens even if keys match; use sticky routing or enable the [Redis backend](redis.md). Upgrade the module with a full nginx process/container restart, deploying the
module and embedded solver together. Do not overwrite a live mapped `.so`; use
atomic file installation or a rebuilt container image. A rolling protocol-v1/v2
deployment requires routing isolation because
v1 nodes do not enforce these guarantees. The documented custom-page solver src
`{{endpoint}}solver.js` is automatically versioned during template rendering.
Custom pages should use that placeholder to receive the content fingerprint.
Hardcoded unversioned URLs receive the current solver with `no-store`.

The FCrDNS fallback also has explicit resource bounds. Per nginx worker there are
two resolver threads for first-time lookups and one for renewals, each group with
its own queue of 64 jobs, and 512 KiB configured stack per thread. Per
verifier/worker there are at most 2,048 confirmed and 2,048 refused verdicts.
Pending lookups are deduplicated, and one client network (an IPv4 /24 or IPv6 /48)
may have four in flight. Full queues fail closed to challenge, and late results
cannot recreate discarded entries. Resolver threads and cache entries are allocated
lazily.

Anyone can cause a refused verdict or a slow lookup; only a real crawler can cause
a confirmed one. Hence refused verdicts have their own pool, expire after at most
five minutes, and make room when it is full. A confirmed verdict is renewed on the
separate thread during the last quarter of `fcrdns_ttl`, while it still admits the
crawler. An attacker with many networks and slow reverse DNS can still delay the
*first* confirmation of a new crawler address, because the system resolver offers no
deadline per lookup. Crawlers with a published IP-range feed do not depend on DNS.
Configured IP-range feeds and normal nginx connection/body buffers have their
own memory costs; the 2 MiB bound refers specifically to replay state.

Verifier definitions and the replay-zone reference belong to their nginx
configuration cycle. A failed reload must not change policy or leave discarded
configuration pointers in a respawned worker. Definitions are activated after
fork from that worker's active cycle, with configuration-pool cleanup.

## Security review (2026-10-18)

The review checked token authentication/domain separation, public-key possession,
address/UA/scope/assurance binding, one-use races, expiry/reclamation, nginx reload
lifetime, request-body allocation and verifier concurrency. In addition to the
original reuse/sharing fixes, it corrected unbounded DNS threads/cache, streaming
verification-body buffering, and verifier mutation during failed reloads. The
failed-reload verifier test reproduces the policy leak on v0.3.0 and passes on
v0.4.0. A later-stage failed reload also tests replay-zone lifetime and one-use
state after worker respawn.

Native nginx 1.31.7 and 1.30.6 tests exercise four workers, 16 simultaneous
redemptions, HTTP/1.1 and multiplexed HTTP/2, JS/no-JS flows, source-address and UA
changes, policy/difficulty downgrade, independent issuer separation,
graceful reload, and exact 8 KiB body boundaries. Core tests cover table
saturation, collision bounds and late DNS replies. This is an implementation
review and regression suite, not an independent audit or proof of DoS resistance.

HTTP/3 follow-up on the same date passed on both versions over real TLS/QUIC,
using both the existing distributable modules and modules rebuilt against
HTTP/3-enabled nginx. The suite verifies `h3` negotiation, multiplexed and
cross-connection one-use races reaching all four workers, key substitution,
client-context/difficulty checks, request proofs, and no-JS reuse. It also
requires rejection of an 8,193-byte body before QUIC stream FIN while accepting
8,192 bytes. No module changes were required. See [testing.md](testing.md) for
reproduction and untested transport features.

## Client clocks

No server-side decision trusts a client clock. Challenge, clearance and redemption
expiry use only the server clock. The one client-supplied time, the `X-Pow-Proof`
timestamp, is checked against the server clock within `pow_gate_proof_skew`; a
proof outside that window is rejected without examining its signature, so the
window is not widened for clients with wrong clocks. Instead the server publishes
its time (`now` in the challenge, `X-Pow-Now`) and the client stamps proofs with
it. `X-Pow-Now` and `X-Pow-Reason: proof_skew` are public information and give an
attacker nothing a `Date` header does not.

## Restart survival

`pow_gate_state_file` restores the local store's identity after a full restart,
so clearances stay valid. The one-use ledger is not restored. A restored store
therefore records its start time and refuses any challenge or no-JS grant whose
issue time (`exp` minus the fixed 120-second lifetime) is at or before it: the
only tokens the lost ledger could have seen redeemed. `tests/pow-clearance/restart-test.py`
checks that a clearance survives, that a spent and an outstanding pre-restart
grant are both refused, and that a fresh grant redeems exactly once.

Limits:

- The cut-off uses the wall clock. If the clock is set back across the restart
  by more than the downtime, a challenge redeemed before the restart can be
  redeemed once more until it expires.
- During a binary upgrade (`USR2`) the old and the new master each have their
  own ledger but, with a state file, the same identity. Until the old workers
  exit, one solution can be redeemed once per generation. Without a state file
  the two generations have different identities and this cannot happen.
- The file holds the store identity, not the HMAC key. Knowing it does not
  allow forging a token, but it must not be shared between instances: two
  stores with one identity each redeem a solution once.

## Requests other websites start

The gate answers a request with a page of its own on the protected origin, and that
page then acts there. Three rules keep this from lending the origin's authority to
another website:

- Only a request the site itself sent is captured and re-issued
  ([`pow_gate_replay`](configuration.md#pow_gate_replay-on--off)). Re-issuing a
  foreign form would turn it into a same-origin submission, with the visitor's
  `SameSite` cookies and the site's own `Origin`.
- A page that another website's link led to asks before it reloads, if the reload
  would send cookies the browser had withheld
  ([`pow_gate_confirm_cross_site`](configuration.md#pow_gate_confirm_cross_site-on--off)).
- The answer to a re-issued request is rendered by the browser as a normal
  navigation, under the headers the application sent, or shown as text. It is never
  written into the challenge page.

All three rely on what the browser reports about a request. They protect visitors
from other websites; a client that forges these headers only affects itself.

## Request framing

The gate answers in the ACCESS phase, before any content handler. It therefore
discards an unread request body itself before every response, sends no body in
reply to `HEAD`, and ends the connection when a body cannot be read. Otherwise the
leftover bytes would be parsed as another request or response, on a connection that
a proxy may share between users. `tests/pow-clearance/hardening-test.py` checks this
on the wire.

## Operational limits

Navigation cookies remain bearer credentials inside the allowed address/network
and User-Agent context. Mandatory fetch proofs depend on client-controlled fetch
metadata. These mechanisms cannot distinguish cooperating clients that share an
allowed address, UA, cookies and keys. They add no request budget or rate limit.

## Implemented: Redis backend for multiple proxy instances

Enable the optional `pow_gate_redis` block to coordinate JS/no-JS one-use
redemption across independent nginx instances. Ordinary clearance checks stay
local. The implementation uses nginx socket events, a bounded queue/connection
budget, atomic epoch fencing plus NX/EX redemption, and an explicitly provisioned
shared issuer. Missing control state and ambiguous replies fail closed, with no
fallback to the local ledger. Cluster mode allocates no local replay zone.

See [Redis configuration, deployment and failover](redis.md) for the complete
contract, epoch provisioning/rotation commands, memory sizing, tests and limits.
Redis replication does not itself provide durable exactly-once failover: fence
the fleet and rotate the epoch whenever spent-state continuity is uncertain.

### Verification acceleration

The nginx module enables `pow-gate-core/native-crypto`, using ring's HMAC-SHA-256
and fixed-width P-256/SHA-256 verifier for redemption and request proofs. It validates each
signature; no successful verification result is cached. The standalone core
keeps its pure Rust default. The protocol's canonical public-key admission,
request binding, timestamp windows and redemption checks are unchanged.
Prepared HMAC key schedules reuse only key initialization, with a fresh cloned
state for every authenticated message. Address/UA/policy and Redis issuer
binding are still computed for every cleared request, so fencing remains live.

The rendered solver URL includes a SHA-256 fingerprint of the script's contents, but
not the module version, which every client would see. Only that exact URL has `Cache-Control: public,
max-age=31536000, immutable`, allowing the page and its workers to share the
static script. Unversioned, obsolete or modified queries return the current
script with `no-store`. Challenges, verification/status/pass responses and
challenge pages remain `no-store`; the cached script contains no client state.
