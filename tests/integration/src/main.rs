//! Black-box end-to-end test for the PoW gate.
//!
//! Drives a live nginx (with the module loaded) through the whole handshake,
//! reusing `pow-gate-core` to solve the PoW and `p256` to sign the per-request
//! proof — the exact primitives the browser solver uses. Exits non-zero on the
//! first failed assertion, so it doubles as a CI gate.
//!
//!   BASE_URL (env, default http://localhost:8080)
//!
//! Steps:
//!   1. /healthz is excluded (pow_gate off) → 200 "ok"
//!   2. GET /  with no cookie → a challenge page (NOT upstream content)
//!   3. GET /.pow/challenge → { salt, exp, difficulty, token }
//!   4. solve the PoW (pow_gate_core::target::solution_valid)
//!   5. POST /.pow/verify → 204 + Set-Cookie: pow_clearance=...
//!   6. GET /  with the cookie (+ X-Pow-Proof) → upstream content
//!   6b. fetch/XHR (Sec-Fetch-Dest: empty) without proof → challenged
//!       (require_proof is enabled on / in the test config)
//!   6c. fetch/XHR with a fresh proof → upstream content
//!   6d. navigation (Sec-Fetch-Mode: navigate) on the cookie alone → upstream
//!   6e. tag subresources (image / font / module script) on the cookie alone
//!       → upstream (they cannot carry the proof header)
//!   6f. /default-proof (require_proof unset ⇒ default off): fetch/XHR on the
//!       cookie alone → upstream
//!   11. a challenged POST (and PUT, and any other data-carrying method) comes
//!       back inside the challenge page (pow_gate_replay) so the solver can
//!       re-issue it; replay off / oversized / over client_max_body_size fall back

mod client;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use p256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use pow_gate_core::target::solution_valid;
use p256::elliptic_curve::Generate;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(serde::Deserialize)]
struct Challenge {
    version: u8,
    salt: String,
    exp: i64,
    difficulty: u64,
    token: String,
    /// Server clock, lets clients with a wrong wall clock stay on server time.
    now: i64,
}

fn base() -> String {
    std::env::var("BASE_URL").unwrap_or_else(|_| "http://localhost:8080".into())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn fail(msg: impl AsRef<str>) -> ! {
    eprintln!("E2E FAIL: {}", msg.as_ref());
    std::process::exit(1);
}

fn main() {
    let base = base();
    println!("e2e: target {base}");

    // 1. excluded path is never gated
    // Compose starts containers concurrently; entrypoint scripts can still be
    // running when the client starts, especially under ARM emulation. Retry
    // transport failures only, under one bounded startup deadline.
    let startup = client::Agent::new(Some(Duration::from_secs(2)), true);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match startup.get(&format!("{base}/healthz")).call() {
            Ok(response) if response.status() == 200 => {
                let body = response.into_string().unwrap_or_default();
                if body.trim() != "ok" {
                    fail("/healthz did not return the excluded response".to_owned());
                }
                println!("✓ /healthz excluded (200)");
                break;
            }
            Err(client::Error::Transport(_)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            other => fail(format!("/healthz expected 200, got {other:?}")),
        }
    }

    // 2. uncleared request gets a challenge, not upstream content
    let first = client::get(&format!("{base}/"))
        .set("User-Agent", "e2e-client")
        .call();
    let body = match first {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(client::Error::Status(_, r)) => r.into_string().unwrap_or_default(),
        Err(e) => fail(format!("GET / failed: {e}")),
    };
    if body.contains("upstream-content") {
        fail("uncleared request reached upstream — gate not engaged");
    }
    println!("✓ uncleared request was challenged");

    let sk = SigningKey::generate();
    let pk = VerifyingKey::from(&sk)
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let pubkey = B64.encode(&pk);

    // 3. fetch a challenge
    let ch: Challenge = match client::get(&format!("{base}/.pow/challenge"))
        .set("X-Pow-Key", &pubkey)
        .set("User-Agent", "e2e-client")
        .call()
    {
        Ok(r) => r
            .into_json()
            .unwrap_or_else(|e| fail(format!("bad challenge json: {e}"))),
        Err(e) => fail(format!("GET /.pow/challenge failed: {e}")),
    };
    println!("✓ challenge: difficulty={} exp={}", ch.difficulty, ch.exp);
    if !(0..=130).contains(&(ch.exp - ch.now)) {
        fail(format!("challenge `now` inconsistent with exp: now={} exp={}", ch.now, ch.exp));
    }

    // 4. solve it
    let mut nonce = 0u64;
    while !solution_valid(&ch.salt, nonce, ch.difficulty) {
        nonce += 1;
        if nonce > 50_000_000 {
            fail("could not solve challenge — difficulty too high for the test");
        }
    }
    println!("✓ solved: nonce={nonce}");

    // keypair for clearance binding + proof

    // 5. submit the solution
    let verify = client::post(&format!("{base}/.pow/verify")).set("User-Agent", "e2e-client").send_json(serde_json::json!({
        "version": ch.version,
        "signature": B64.encode(Signature::to_bytes(&sk.sign(pow_gate_core::proof::challenge_message(&ch.token).as_bytes()))),
        "salt": ch.salt, "exp": ch.exp, "token": ch.token,
        "nonce": nonce, "pubkey": pubkey, "difficulty": ch.difficulty,
    }));
    let set_cookie = match verify {
        Ok(r) if r.status() == 204 || r.status() == 200 => r
            .header("set-cookie")
            .map(str::to_string)
            .unwrap_or_else(|| fail("/verify did not set a cookie")),
        Ok(r) => fail(format!("/verify status {}", r.status())),
        Err(e) => fail(format!("POST /.pow/verify failed: {e}")),
    };
    let cookie = set_cookie.split(';').next().unwrap_or("").to_string();
    println!("✓ verified, got clearance cookie");
    // A redeemed token stays spent across all worker connections.
    let replay = client::post(&format!("{base}/.pow/verify"))
        .set("User-Agent", "e2e-client").send_json(serde_json::json!({
            "version": ch.version, "salt": ch.salt, "exp": ch.exp, "token": ch.token,
            "nonce": nonce, "difficulty": ch.difficulty, "pubkey": pubkey,
            "signature": B64.encode(Signature::to_bytes(&sk.sign(pow_gate_core::proof::challenge_message(&ch.token).as_bytes()))),
        }));
    if !matches!(replay, Err(client::Error::Status(409, _))) {
        fail("redeemed challenge accepted twice");
    }
    println!("✓ repeated redemption rejected (409)");

    let moved = client::get(&format!("{base}/"))
        .set("Cookie", &cookie)
        .set("User-Agent", "different-client")
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    if moved.contains("upstream-content") {
        fail("cookie accepted under another User-Agent");
    }
    println!("✓ cookie sharing across User-Agents rejected");
    for (path, header) in [
        ("/other-policy", None),
        ("/stronger", None),
        ("/", Some(("X-Pow-Test-IP", "198.51.100.42"))),
    ] {
        let mut request = client::get(&format!("{base}{path}"))
            .set("Cookie", &cookie)
            .set("User-Agent", "e2e-client");
        if let Some((key, value)) = header {
            request = request.set(key, value);
        }
        let body = request.call().unwrap().into_string().unwrap();
        if body.contains("upstream-content") {
            fail(format!("cookie escaped context/policy at {path}"));
        }
    }
    println!("✓ cookie sharing across addresses/policies and stronger-policy downgrade rejected");

    // Race fresh redemption over independent connections and nginx workers.
    let racing: Challenge = client::get(&format!("{base}/.pow/challenge"))
        .set("X-Pow-Key", &pubkey)
        .set("User-Agent", "e2e-client")
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    let winning_nonce = (0..)
        .find(|n| solution_valid(&racing.salt, *n, racing.difficulty))
        .unwrap();
    let racing_body = serde_json::json!({
        "version": racing.version, "salt": racing.salt, "exp": racing.exp, "token": racing.token,
        "nonce": winning_nonce, "difficulty": racing.difficulty, "pubkey": pubkey,
        "signature": B64.encode(Signature::to_bytes(&sk.sign(pow_gate_core::proof::challenge_message(&racing.token).as_bytes()))),
    });
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
    let racers: Vec<_> = (0..16)
        .map(|_| {
            let base = base.clone();
            let body = racing_body.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                match client::post(&format!("{base}/.pow/verify"))
                    .set("User-Agent", "e2e-client")
                    .send_json(body)
                {
                    Ok(r) => r.status(),
                    Err(client::Error::Status(code, _)) => code,
                    Err(_) => 0,
                }
            })
        })
        .collect();
    let statuses: Vec<_> = racers.into_iter().map(|t| t.join().unwrap()).collect();
    if statuses.iter().filter(|s| **s == 204).count() != 1
        || statuses.iter().filter(|s| **s == 409).count() != 15
    {
        fail(format!(
            "racing redemptions expected one 204 and fifteen 409: {statuses:?}"
        ));
    }
    println!("✓ concurrent redemption: exactly one winner across worker connections");

    // 6. cleared request reaches upstream
    let ts = now();
    let msg = format!("GET / {ts}");
    let sig: Signature = sk.sign(msg.as_bytes());
    let proof = format!("{}.{}", B64.encode(sig.to_bytes()), ts);

    let cleared = client::get(&format!("{base}/"))
        .set("Cookie", &cookie)
        .set("X-Pow-Proof", &proof)
        .set("User-Agent", "e2e-client")
        .call();
    let cleared_body = match cleared {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(client::Error::Status(s, _)) => fail(format!("cleared GET / status {s}")),
        Err(e) => fail(format!("cleared GET / failed: {e}")),
    };
    if !cleared_body.contains("upstream-content") {
        fail("cleared request did NOT reach upstream");
    }

    // 6b. clock hardening: /status always reports the server time; a proof whose
    // timestamp is far off is reported as skew (not as a generic failure) and
    // carries the server time so a client with a wrong clock can resync.
    let status_url = format!("{base}/.pow/status");
    let proof_for = |ts: i64| {
        let sig: Signature = sk.sign(format!("GET /.pow/status {ts}").as_bytes());
        format!("{}.{}", B64.encode(sig.to_bytes()), ts)
    };
    let server_now = |r: &client::Response| -> i64 {
        r.header("x-pow-now")
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| fail("response lacks a numeric X-Pow-Now"))
    };
    match client::get(&status_url).set("Cookie", &cookie).set("X-Pow-Proof", &proof_for(now())).set("User-Agent", "e2e-client").call() {
        Ok(r) if r.status() == 204 => {
            if (server_now(&r) - now()).abs() > 5 { fail("X-Pow-Now is not the current server time"); }
            if r.header("cache-control") != Some("no-store") { fail("/status must be no-store"); }
        }
        Ok(r) => fail(format!("/status with valid proof: status {}", r.status())),
        Err(e) => fail(format!("/status with valid proof failed: {e}")),
    }
    let far_off = now() - 3600;
    match client::get(&status_url).set("Cookie", &cookie).set("X-Pow-Proof", &proof_for(far_off)).set("User-Agent", "e2e-client").call() {
        Err(client::Error::Status(409, r)) => {
            if r.header("x-pow-reason") != Some("proof_skew") { fail("skewed proof not reported as proof_skew"); }
            if (server_now(&r) - now()).abs() > 5 { fail("skew response lacks the current server time"); }
        }
        other => fail(format!("skewed proof expected 409, got {:?}", other.map(|r| r.status()))),
    }
    // in the window but a wrong signature: invalid, NOT skew
    let forged = format!("{}.{}", B64.encode([0u8; 64]), now());
    match client::get(&status_url).set("Cookie", &cookie).set("X-Pow-Proof", &forged).set("User-Agent", "e2e-client").call() {
        Err(client::Error::Status(409, r)) => {
            if r.header("x-pow-reason").is_some() { fail("forged proof must not be reported as skew"); }
        }
        other => fail(format!("forged proof expected 409, got {:?}", other.map(|r| r.status()))),
    }
    // no cookie at all: still tells the time (for the solver's resync)
    match client::get(&status_url).set("User-Agent", "e2e-client").call() {
        Err(client::Error::Status(409, r)) if r.header("x-pow-now").is_some() => {}
        other => fail(format!("cookie-less /status expected 409 with X-Pow-Now, got {:?}", other.map(|r| r.status()))),
    }
    println!("✓ clock hardening: X-Pow-Now on /status, proof_skew reported only for window violations");

    println!("✓ cleared request reached upstream");

    // 6b. require_proof (enabled on / in the test config): a fetch/XHR request
    //     (Sec-Fetch-Dest: empty — the only kind that CAN attach a custom
    //     header) WITHOUT a proof must be challenged, even with a valid
    //     clearance cookie — this is what defeats stolen-cookie replay.
    let no_proof_fetch = client::get(&format!("{base}/"))
        .set("Cookie", &cookie)
        .set("Sec-Fetch-Mode", "cors")
        .set("Sec-Fetch-Dest", "empty")
        .set("User-Agent", "e2e-client")
        .call();
    let no_proof_body = match no_proof_fetch {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(client::Error::Status(_, r)) => r.into_string().unwrap_or_default(),
        Err(e) => fail(format!("fetch-no-proof GET / failed: {e}")),
    };
    if no_proof_body.contains("upstream-content") {
        fail("fetch/XHR request without proof reached upstream — replay not blocked");
    }
    println!("✓ fetch/XHR without proof was challenged (require_proof)");

    // 6c. the same fetch/XHR request WITH a fresh valid proof passes.
    let ts2 = now();
    let sig2: Signature = sk.sign(format!("GET / {ts2}").as_bytes());
    let proof2 = format!("{}.{}", B64.encode(sig2.to_bytes()), ts2);
    let with_proof = client::get(&format!("{base}/"))
        .set("Cookie", &cookie)
        .set("Sec-Fetch-Mode", "cors")
        .set("Sec-Fetch-Dest", "empty")
        .set("X-Pow-Proof", &proof2)
        .set("User-Agent", "e2e-client")
        .call();
    let with_proof_body = match with_proof {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(client::Error::Status(s, _)) => fail(format!("fetch-with-proof GET / status {s}")),
        Err(e) => fail(format!("fetch-with-proof GET / failed: {e}")),
    };
    if !with_proof_body.contains("upstream-content") {
        fail("fetch/XHR request WITH valid proof did NOT reach upstream");
    }
    println!("✓ fetch/XHR with valid proof reached upstream");

    // 6d. a top-level navigation (Sec-Fetch-Mode: navigate) passes on the cookie
    //     alone — it cannot carry a custom header.
    let nav = client::get(&format!("{base}/"))
        .set("Cookie", &cookie)
        .set("Sec-Fetch-Mode", "navigate")
        .set("User-Agent", "e2e-client")
        .call();
    let nav_body = match nav {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(client::Error::Status(s, _)) => fail(format!("navigation GET / status {s}")),
        Err(e) => fail(format!("navigation GET / failed: {e}")),
    };
    if !nav_body.contains("upstream-content") {
        fail("navigation request on cookie alone did NOT reach upstream");
    }
    println!("✓ navigation on cookie alone reached upstream");

    // 6e. tag-driven subresource loads pass on the cookie alone: the browser
    //     issues them itself, so they can never carry X-Pow-Proof. Covers the
    //     three Sec-Fetch shapes browsers use — classic tags (no-cors), fonts
    //     and module scripts (both cors, which is why mode alone must NOT be
    //     used to demand a proof). Regression test for the bug where every
    //     asset on a gated page was served the challenge page.
    for (mode, dest, what) in [
        ("no-cors", "image", "<img> load"),
        ("cors", "font", "font load"),
        ("cors", "script", "module-script load"),
    ] {
        let sub = client::get(&format!("{base}/"))
            .set("Cookie", &cookie)
            .set("Sec-Fetch-Mode", mode)
            .set("Sec-Fetch-Dest", dest)
            .set("Sec-Fetch-Site", "same-origin")
            .set("User-Agent", "e2e-client")
            .call();
        let sub_body = match sub {
            Ok(r) => r.into_string().unwrap_or_default(),
            Err(client::Error::Status(s, _)) => fail(format!("{what} status {s}")),
            Err(e) => fail(format!("{what} failed: {e}")),
        };
        if !sub_body.contains("upstream-content") {
            fail(format!(
                "{what} (mode={mode}, dest={dest}) on cookie alone did NOT reach upstream"
            ));
        }
        println!("✓ {what} on cookie alone reached upstream");
    }

    // 6f. a location that does NOT set pow_gate_require_proof gets the default
    //     (off): fetch/XHR passes on the cookie alone, no proof demanded.
    let default_proof = client::get(&format!("{base}/default-proof"))
        .set("Cookie", &cookie)
        .set("Sec-Fetch-Mode", "cors")
        .set("Sec-Fetch-Dest", "empty")
        .set("User-Agent", "e2e-client")
        .call();
    let default_proof_body = match default_proof {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(client::Error::Status(s, _)) => fail(format!("default-proof GET status {s}")),
        Err(e) => fail(format!("default-proof GET failed: {e}")),
    };
    if !default_proof_body.contains("upstream-content") {
        fail(
            "fetch/XHR without proof was challenged on default require_proof — default is not off",
        );
    }
    println!(
        "✓ fetch/XHR without proof reached upstream where require_proof is unset (default off)"
    );

    // 7. verifier: a UA that maps to verify:test reaches upstream WITHOUT solving,
    //    once the background refresher has loaded the IP-range feed (0.0.0.0/0 ⇒
    //    any client IP is in range). Retry to absorb the refresher's startup.
    let mut verified = false;
    for _ in 0..40 {
        let body = client::get(&format!("{base}/"))
            .set("User-Agent", "verifierbot/1.0")
            .call()
            .map(|r| r.into_string().unwrap_or_default())
            .unwrap_or_default();
        if body.contains("upstream-content") {
            verified = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    if !verified {
        fail("verified good-bot (verify:test) did not reach upstream");
    }
    println!("✓ verified good-bot allowed via IP-range verifier");
    let mut dns_verified = false;
    for _ in 0..40 {
        let body = client::get(&format!("{base}/"))
            .set("User-Agent", "dnsbot/1.0")
            .set("X-Pow-Test-IP", "127.0.0.1")
            .call()
            .map(|r| r.into_string().unwrap_or_default())
            .unwrap_or_default();
        if body.contains("upstream-content") {
            dns_verified = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !dns_verified {
        fail("bounded DNS worker pool did not verify localhost");
    }
    println!("✓ bounded FCrDNS pool verified and cached the local resolver result");

    // 8. challenge:<N> — a UA mapped to challenge:5000 is issued exactly that
    //    difficulty, the echoed value verifies, and echoing a LOWER one with
    //    the same token is rejected (HMAC-bound).
    let hard: Challenge = match client::get(&format!("{base}/.pow/challenge"))
        .set("X-Pow-Key", &pubkey)
        .set("User-Agent", "hardbot/1.0")
        .call()
    {
        Ok(r) => r
            .into_json()
            .unwrap_or_else(|e| fail(format!("bad hardbot challenge json: {e}"))),
        Err(e) => fail(format!("hardbot GET /.pow/challenge failed: {e}")),
    };
    if hard.difficulty != 5000 {
        fail(format!(
            "challenge:5000 override not applied — issued difficulty {}",
            hard.difficulty
        ));
    }
    let mut hard_nonce = 0u64;
    while !solution_valid(&hard.salt, hard_nonce, hard.difficulty) {
        hard_nonce += 1;
    }
    let downgrade = client::post(&format!("{base}/.pow/verify")).set("User-Agent", "hardbot/1.0").send_json(serde_json::json!({
        "version": hard.version,
        "signature": B64.encode(Signature::to_bytes(&sk.sign(pow_gate_core::proof::challenge_message(&hard.token).as_bytes()))),
        "salt": hard.salt, "exp": hard.exp, "token": hard.token,
        "nonce": hard_nonce, "pubkey": pubkey, "difficulty": 4,
    }));
    match downgrade {
        Err(client::Error::Status(400, _)) => println!("✓ difficulty downgrade rejected (400)"),
        other => fail(format!("downgraded difficulty expected 400, got {other:?}")),
    }
    let hard_ok = client::post(&format!("{base}/.pow/verify")).set("User-Agent", "hardbot/1.0").send_json(serde_json::json!({
        "version": hard.version,
        "signature": B64.encode(Signature::to_bytes(&sk.sign(pow_gate_core::proof::challenge_message(&hard.token).as_bytes()))),
        "salt": hard.salt, "exp": hard.exp, "token": hard.token,
        "nonce": hard_nonce, "pubkey": pubkey, "difficulty": hard.difficulty,
    }));
    match hard_ok {
        Ok(r) if r.status() == 204 || r.status() == 200 => {
            println!("✓ challenge:5000 solved + verified with echoed difficulty")
        }
        other => fail(format!("hardbot verify expected 204, got {other:?}")),
    }

    // 9. challenge:js — the lightweight tier issues difficulty 1 (any nonce).
    let js: Challenge = match client::get(&format!("{base}/.pow/challenge"))
        .set("X-Pow-Key", &pubkey)
        .set("User-Agent", "litebot/1.0")
        .call()
    {
        Ok(r) => r
            .into_json()
            .unwrap_or_else(|e| fail(format!("bad litebot challenge json: {e}"))),
        Err(e) => fail(format!("litebot GET /.pow/challenge failed: {e}")),
    };
    if js.difficulty != 1 {
        fail(format!(
            "challenge:js expected difficulty 1, got {}",
            js.difficulty
        ));
    }
    let mut js_nonce = 0u64;
    while !solution_valid(&js.salt, js_nonce, js.difficulty) {
        js_nonce += 1;
    }
    let js_ok = client::post(&format!("{base}/.pow/verify")).set("User-Agent", "litebot/1.0").send_json(serde_json::json!({
        "version": js.version,
        "signature": B64.encode(Signature::to_bytes(&sk.sign(pow_gate_core::proof::challenge_message(&js.token).as_bytes()))),
        "salt": js.salt, "exp": js.exp, "token": js.token,
        "nonce": js_nonce, "pubkey": pubkey, "difficulty": js.difficulty,
    }));
    match js_ok {
        Ok(r) if r.status() == 204 || r.status() == 200 => {
            println!("✓ challenge:js (difficulty 1) verified")
        }
        other => fail(format!("litebot verify expected 204, got {other:?}")),
    }

    // 10. challenge:nojs — the full meta-refresh flow, exactly as a text
    //     browser walks it. No redirect-following: we assert each hop.
    let agent = client::Agent::new(None, false);
    let nojs_path = "/?q=some+query&page=2"; // return path must survive verbatim
    let nojs_page = match agent
        .get(&format!("{base}{nojs_path}"))
        .set("User-Agent", "nojsbot/1.0")
        .call()
    {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(client::Error::Status(s, _)) => fail(format!("nojs GET expected 200 page, got {s}")),
        Err(e) => fail(format!("nojs GET failed: {e}")),
    };
    if !nojs_page.contains("http-equiv=\"refresh\"") {
        fail("challenge:nojs did not serve the meta-refresh page");
    }
    let pass_url =
        extract_pass_url(&nojs_page).unwrap_or_else(|| fail("no pass URL in the nojs page"));
    println!("✓ nojs page served with meta refresh → {pass_url}");

    // 10a. redeeming immediately must NOT clear — it re-serves the page with a
    //      fresh grant (the wait starts over).
    let early = match agent
        .get(&format!("{base}{pass_url}"))
        .set("User-Agent", "nojsbot/1.0")
        .call()
    {
        Ok(r) => {
            if r.header("set-cookie").is_some() {
                fail("too-early pass redeem set a clearance cookie");
            }
            r.into_string().unwrap_or_default()
        }
        other => fail(format!("too-early pass expected 200 page, got {other:?}")),
    };
    if !early.contains("http-equiv=\"refresh\"") {
        fail("too-early pass redeem did not re-serve the nojs page");
    }
    let fresh_pass_url = extract_pass_url(&early)
        .unwrap_or_else(|| fail("no pass URL in the too-early re-challenge"));
    println!("✓ too-early redeem re-challenged without cookie");

    // 10b. wait out the (fresh) grant's delay, then redeem: 302 + cookie +
    //      Location = the original path, verbatim.
    std::thread::sleep(std::time::Duration::from_millis(2500));
    let redeemed = match agent
        .get(&format!("{base}{fresh_pass_url}"))
        .set("User-Agent", "nojsbot/1.0")
        .call()
    {
        Ok(r) if r.status() == 302 => r,
        other => fail(format!("pass redeem expected 302, got {other:?}")),
    };
    let nojs_cookie = redeemed
        .header("set-cookie")
        .unwrap_or_else(|| fail("pass redeem did not set a clearance cookie"))
        .split(';')
        .next()
        .unwrap_or("")
        .to_string();
    let location = redeemed.header("location").unwrap_or("").to_string();
    if location != nojs_path {
        fail(format!(
            "pass redirect Location {location:?} != original path {nojs_path:?}"
        ));
    }
    println!("✓ pass redeemed after wait: 302 to original path + cookie");
    let reused_nojs = agent
        .get(&format!("{base}{fresh_pass_url}"))
        .set("User-Agent", "nojsbot/1.0")
        .call();
    if !matches!(reused_nojs, Err(client::Error::Status(409, _))) {
        fail("no-JS grant could be redeemed twice");
    }
    println!("✓ no-JS grant reuse rejected (409)");

    // 10c. the no-JS clearance opens the gate like any other.
    let nojs_cleared = client::get(&format!("{base}/default-proof"))
        .set("Cookie", &nojs_cookie)
        .set("User-Agent", "nojsbot/1.0")
        .call()
        .map(|r| r.into_string().unwrap_or_default())
        .unwrap_or_default();
    if !nojs_cleared.contains("upstream-content") {
        fail("nojs clearance cookie did not reach upstream");
    }
    println!("✓ nojs clearance cookie reached upstream");

    // 11. POST replay — a challenged form submit must come back inside the
    //     challenge page so the solver can re-issue it (pow_gate_replay).
    let form_path = "/submit?next=%2Fthanks";
    let form_body = "qty=2&note=hello+world";
    let challenged = post_form(&format!("{base}{form_path}"), form_body, &[]);
    if challenged.status != 200 {
        fail(format!(
            "challenged POST expected the 200 page, got {}",
            challenged.status
        ));
    }
    if challenged.cache_control != "no-store" {
        fail(format!(
            "captured page must be no-store, got {:?}",
            challenged.cache_control
        ));
    }
    let captured = extract_replay(&challenged.body)
        .unwrap_or_else(|| fail("challenged POST carried no pow-replay payload"));
    if captured["method"] != "POST" || captured["url"] != form_path {
        fail(format!(
            "replay payload targets the wrong request: {captured}"
        ));
    }
    if captured["type"] != "application/x-www-form-urlencoded" {
        fail(format!("replay payload lost the content type: {captured}"));
    }
    let replay_body = B64
        .decode(captured["body"].as_str().unwrap_or_default())
        .unwrap_or_else(|e| fail(format!("replay body is not base64url: {e}")));
    if replay_body != form_body.as_bytes() {
        fail(format!(
            "replay body {:?} != {form_body:?}",
            String::from_utf8_lossy(&replay_body)
        ));
    }
    println!("✓ challenged POST captured into the challenge page verbatim");

    // 11a. every data-carrying method, not just POST: a PUT is captured the
    //      same way, with the method echoed verbatim.
    let put = send_body("PUT", &format!("{base}/item/7"), "qty=9", &[]);
    let put_captured = extract_replay(&put.body)
        .unwrap_or_else(|| fail("challenged PUT carried no pow-replay payload"));
    if put_captured["method"] != "PUT" || put_captured["url"] != "/item/7" {
        fail(format!("PUT replay payload is wrong: {put_captured}"));
    }
    println!("✓ challenged PUT captured too (method echoed verbatim)");

    // 11a'. a form another website submitted is never handed back: re-issued by
    //       the solver it would become a same-origin request.
    let foreign = post_form(
        &format!("{base}{form_path}"),
        form_body,
        &[("Sec-Fetch-Site", "cross-site")],
    );
    if extract_replay(&foreign.body).is_some() {
        fail("a cross-site POST was captured for replay");
    }
    println!("✓ cross-site POST is challenged but not captured");

    // 11b. `pow_gate_replay off` → the plain page, request lost (as before).
    let off = post_form(&format!("{base}/replay-off"), form_body, &[]);
    if extract_replay(&off.body).is_some() {
        fail("pow_gate_replay off still captured the request");
    }
    // 11c. a body over pow_gate_replay_max_body is never read.
    let big = format!("blob={}", "x".repeat(1024));
    let over = post_form(&format!("{base}/replay-small"), &big, &[]);
    if extract_replay(&over.body).is_some() {
        fail("a body over pow_gate_replay_max_body was captured anyway");
    }
    println!("✓ replay off / oversized body fall back to the plain page");

    // 11d. client_max_body_size wins, and it wins BEFORE the gate: nginx
    //      rejects an over-limit body in the FIND_CONFIG phase, which runs
    //      ahead of ACCESS. So a pow_gate_replay_max_body above it changes
    //      nothing — such a request is 413'd exactly as it would be with the
    //      gate switched off, and never reaches the capture at all.
    let refused = post_form(&format!("{base}/replay-over-limit"), &big, &[]);
    if refused.status != 413 {
        fail(format!(
            "over client_max_body_size expected nginx's 413, got {}",
            refused.status
        ));
    }
    println!("✓ client_max_body_size still rejects before the gate ever runs (413)");

    // 11e. with the clearance the POST is no longer gated: it reaches the
    //      CONTENT phase, where the static module answers 405 (it serves files,
    //      not submissions) — proof the gate declined rather than challenged.
    let cleared_post = post_form(
        &format!("{base}{form_path}"),
        form_body,
        &[("Cookie", &cookie)],
    );
    if cleared_post.status != 405 {
        fail(format!(
            "cleared POST expected 405 from upstream, got {}",
            cleared_post.status
        ));
    }
    if extract_replay(&cleared_post.body).is_some() {
        fail("cleared POST was challenged instead of passed through");
    }
    println!("✓ cleared POST passed the gate (405 from the static upstream)");

    extras(&base);

    println!("\nE2E PASS");
}

/// Status and body of a GET that is allowed to fail with an HTTP status.
fn get(url: &str, headers: &[(&str, &str)]) -> (u16, String, Option<String>) {
    let mut request = client::get(url);
    for (key, value) in headers {
        request = request.set(key, value);
    }
    let response = match request.call() {
        Ok(response) | Err(client::Error::Status(_, response)) => response,
        Err(error) => fail(format!("GET {url} failed: {error}")),
    };
    let status = response.status();
    let header = response.header("x-pow-test-score").map(str::to_owned);
    (status, response.into_string().unwrap_or_default(), header)
}

/// 12. deny status codes, weighted scoring, the honeypot, issue-time
///     difficulty scaling, the partitioned cookie and the outcome counters.
fn extras(base: &str) {
    // 12a. deny:<status>
    let (status, _, _) = get(&format!("{base}/"), &[("User-Agent", "ratebot")]);
    if status != 429 {
        fail(format!("deny:429 expected 429, got {status}"));
    }
    match client::get(&format!("{base}/")).set("User-Agent", "closebot").call() {
        Err(client::Error::Transport(_)) => {}
        other => fail(format!("deny:444 should close the connection, got {other:?}")),
    }
    println!("✓ deny:429 answers 429, deny:444 closes the connection");

    // 12b. $pow_gate_score sums the weights; the map turns it into a decision
    for (agent, signal, score, admitted, status) in [
        ("plain", "", "0", false, 200),
        ("plain", "good", "-20", true, 200),
        ("scorebot", "good", "-15", true, 200),
        ("scorebot", "", "5", false, 200),
        ("scorebot", "bad", "20", false, 403),
    ] {
        let (got, body, header) = get(
            &format!("{base}/scored"),
            &[("User-Agent", agent), ("X-Test-Signal", signal)],
        );
        if got != status
            || header.as_deref() != Some(score)
            || body.contains("upstream-content") != admitted
        {
            fail(format!(
                "score {agent}/{signal}: status {got}, score {header:?}, expected {status}/{score}/admitted={admitted}"
            ));
        }
    }
    println!("✓ pow_gate_weights sum into $pow_gate_score and drive the decision");

    // 12c. honeypot: linked from the challenge page, answered with 404
    let (_, page, _) = get(&format!("{base}/"), &[("User-Agent", "e2e-client")]);
    if !page.contains("href=\"/.pow/trap\"") {
        fail("challenge page does not carry the honeypot link");
    }
    let (status, _, _) = get(&format!("{base}/.pow/trap"), &[("User-Agent", "trap-follower")]);
    if status != 404 {
        fail(format!("honeypot expected 404, got {status}"));
    }
    println!("✓ honeypot link present and answered with 404");

    // 12d. surcharged issuance: 3× at /challenge, still redeemable against the
    //      unscaled policy, and the cookie is partitioned
    let sk = SigningKey::generate();
    let pk = VerifyingKey::from(&sk).to_sec1_point(false).as_bytes().to_vec();
    let pubkey = B64.encode(&pk);
    let response = client::get(&format!("{base}/extras/.pow/challenge"))
        .set("X-Pow-Key", &pubkey)
        .set("User-Agent", "e2e-client")
        .set("X-Test-Scale", "3")
        .call()
        .unwrap_or_else(|e| fail(format!("scaled challenge failed: {e}")));
    let load = response.header("x-pow-test-load").unwrap_or("").to_owned();
    let ch: Challenge = response.into_json().unwrap_or_else(|e| fail(format!("bad json: {e}")));
    if ch.difficulty != 6000 {
        fail(format!("scale 3 on difficulty 2000 issued {}", ch.difficulty));
    }
    let parts: Vec<&str> = load.split(' ').collect();
    if parts.len() != 2 || parts[0].parse::<u64>().is_err() || parts[1].parse::<f64>().is_err() {
        fail(format!("load variables malformed: {load:?}"));
    }
    let mut nonce = 0u64;
    while !solution_valid(&ch.salt, nonce, ch.difficulty) {
        nonce += 1;
    }
    let verify = client::post(&format!("{base}/extras/.pow/verify"))
        .set("User-Agent", "e2e-client")
        .send_json(serde_json::json!({
            "version": ch.version,
            "signature": B64.encode(Signature::to_bytes(&sk.sign(pow_gate_core::proof::challenge_message(&ch.token).as_bytes()))),
            "salt": ch.salt, "exp": ch.exp, "token": ch.token,
            "nonce": nonce, "pubkey": pubkey, "difficulty": ch.difficulty,
        }))
        .unwrap_or_else(|e| fail(format!("scaled verify failed: {e}")));
    let set_cookie = verify.header("set-cookie").unwrap_or("").to_owned();
    if !set_cookie.contains("; Secure") || !set_cookie.ends_with("; Partitioned") {
        fail(format!("cookie not partitioned: {set_cookie}"));
    }
    let cookie = set_cookie.split(';').next().unwrap_or("");
    let (_, body, _) = get(
        &format!("{base}/extras/"),
        &[("User-Agent", "e2e-client"), ("Cookie", cookie)],
    );
    if !body.contains("upstream-content") {
        fail("clearance from a surcharged challenge was not accepted");
    }
    println!("✓ difficulty scale applies at issuance only; cookie is Partitioned; load={load}");

    // 12e. the counters saw all of it (written in the LOG phase, so allow the
    //      last request a moment to be counted)
    std::thread::sleep(Duration::from_millis(200));
    let (status, metrics, _) = get(&format!("{base}/pow-metrics"), &[]);
    if status != 200 {
        fail(format!("/pow-metrics expected 200, got {status}"));
    }
    for needle in [
        "pow_gate_build_info{version=",
        "pow_gate_requests_total{result=\"honeypot\",reason=\"trap\"} 1",
        "pow_gate_requests_total{result=\"deny\",reason=\"policy\"} ",
        "pow_gate_requests_total{result=\"accepted\",reason=\"pow\"} ",
        "pow_gate_requests_total{result=\"bypass\",reason=\"clearance\"} ",
        "pow_gate_load_percent ",
    ] {
        if !metrics.contains(needle) {
            fail(format!("metrics lack {needle:?}:\n{metrics}"));
        }
    }
    println!("✓ pow_gate_status reports the outcome counters");
}

/// A form POST that never follows redirects, with the browser navigation
/// markers a real form submit carries.
struct Posted {
    status: u16,
    cache_control: String,
    body: String,
}

fn post_form(url: &str, body: &str, headers: &[(&str, &str)]) -> Posted {
    send_body("POST", url, body, headers)
}

/// Same, for any other data-carrying method (`PUT`, `PATCH`, …).
fn send_body(method: &str, url: &str, body: &str, headers: &[(&str, &str)]) -> Posted {
    let agent = client::Agent::new(None, false);
    let mut req = agent
        .request(method, url)
        .set("User-Agent", "e2e-client")
        .set("Content-Type", "application/x-www-form-urlencoded")
        .set("Sec-Fetch-Dest", "document")
        .set("Sec-Fetch-Mode", "navigate");
    // The site's own form, unless the caller says where it came from.
    if !headers.iter().any(|(k, _)| *k == "Sec-Fetch-Site") {
        req = req.set("Sec-Fetch-Site", "same-origin");
    }
    for (k, v) in headers {
        req = req.set(k, v);
    }
    let res = match req.send_string(body) {
        Ok(r) => r,
        Err(client::Error::Status(_, r)) => r,
        Err(e) => fail(format!("POST {url} failed: {e}")),
    };
    Posted {
        status: res.status(),
        cache_control: res.header("cache-control").unwrap_or_default().to_string(),
        body: res.into_string().unwrap_or_default(),
    }
}

/// Pull the injected `<script id="pow-replay" …>` payload out of a page. Takes
/// the LAST match: the page's own customization comment mentions the tag too,
/// while the real one is injected just before `</body>`.
fn extract_replay(page: &str) -> Option<serde_json::Value> {
    let i = page.rfind("id=\"pow-replay\"")?;
    let start = page[i..].find('>')? + i + 1;
    let end = page[start..].find("</script>")? + start;
    serde_json::from_str(&page[start..end]).ok()
}

/// Pull the pass URL out of the nojs page (`content="2;url=<here>"`).
fn extract_pass_url(page: &str) -> Option<String> {
    let i = page.find(";url=")? + 5;
    let rest = &page[i..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}
