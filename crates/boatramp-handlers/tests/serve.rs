//! End-to-end engine test: load a real `wasi:http` component and serve a
//! request through wasmtime. The fixture (`fixtures/http-200.wasm`) is the
//! `examples/handlers/http-200` guest, prebuilt and committed so this test runs
//! without a wasm toolchain. Regenerate with:
//! ```sh
//! (cd examples/handlers/http-200 && cargo build --release --target wasm32-wasip2)
//! cp examples/handlers/http-200/target/wasm32-wasip2/release/boatramp_example_http_200.wasm \
//!    crates/boatramp-handlers/tests/fixtures/http-200.wasm
//! ```
#![cfg(feature = "engine")]

use std::sync::Arc;

use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_handlers::{Bindings, HandlerEngine, HandlerError, Limits, empty_body};
use http_body_util::BodyExt;

/// No capabilities granted — these fixtures exercise only the http path.
fn no_caps() -> Bindings {
    Bindings::new("test")
}

const HTTP_200: &[u8] = include_bytes!("fixtures/http-200.wasm");
/// A `wasi:http` + `wasi:keyvalue` guest: increments a per-site "hits" counter
/// and returns it. See `examples/handlers/kv-counter`. Regenerate with:
/// ```sh
/// boatramp function build --dir examples/handlers/kv-counter   # (written on boatramp-sdk)
/// # then copy the built component to crates/boatramp-handlers/tests/fixtures/kv-counter.wasm,
/// # or rebuild every fixture: `just build-fixtures`
/// ```
const KV_COUNTER: &[u8] = include_bytes!("fixtures/kv-counter.wasm");
/// A `wasi:http` guest that calls a sibling function through the boatramp
/// `invoke` capability and echoes the callee's response. See
/// `examples/handlers/invoke-caller`. Regenerate with:
/// ```sh
/// boatramp function build --dir examples/handlers/invoke-caller   # (written on boatramp-sdk)
/// # then copy the built component to crates/boatramp-handlers/tests/fixtures/invoke-caller.wasm,
/// # or rebuild every fixture: `just build-fixtures`
/// ```
#[cfg(feature = "invoke")]
const INVOKE_CALLER: &[u8] = include_bytes!("fixtures/invoke-caller.wasm");
/// A `wasi:http` guest that runs a GraphQL operation against the project supergraph through the
/// boatramp `graphql` capability and returns the response. See `examples/handlers/graphql-run-caller`.
/// Regenerate with:
/// ```sh
/// boatramp function build --dir examples/handlers/graphql-run-caller   # (written on boatramp-sdk)
/// # then copy the built component to crates/boatramp-handlers/tests/fixtures/graphql-run-caller.wasm,
/// # or rebuild every fixture: `just build-fixtures`
/// ```
#[cfg(feature = "graphql")]
const GRAPHQL_RUN_CALLER: &[u8] = include_bytes!("fixtures/graphql-run-caller.wasm");

/// The hard wall-clock bound on a looping-guest test (its guest ceiling is 100ms or 10s of fuel).
const LOOPING_GUEST_TEST_SECS: u64 = 60;

/// Run `body` on its OWN tokio runtime (`workers` worker threads) on a separate OS thread, and fail
/// the test if it hasn't finished within `secs`. The watchdog is a plain OS-thread wait, so it fires
/// even when every worker of the test's runtime is wedged (a guest that never yields holds a worker,
/// and a stalled timer can't fire a `tokio::time::timeout`) — a hang regression fails in seconds
/// instead of running until the CI job limit. A panic inside `body` is re-raised here.
fn within<F, Fut>(secs: u64, workers: usize, body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("test runtime");
        rt.block_on(body());
        let _ = done_tx.send(());
        // A wedged runtime is leaked on the timeout path (its threads are parked forever); a
        // finished one shuts down without waiting on any stuck task.
        rt.shutdown_background();
    });
    match done_rx.recv_timeout(std::time::Duration::from_secs(secs)) {
        Ok(()) => {
            let _ = worker.join();
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            // The body panicked before finishing: re-raise its panic.
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
            panic!("the test body exited without finishing");
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the test body did not finish within {secs}s (hung)");
        }
    }
}

fn engine() -> HandlerEngine {
    HandlerEngine::new(Limits::default(), 16).expect("engine")
}

type ReqBody = http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>;

fn request() -> http::Request<ReqBody> {
    request_path("/")
}

fn request_path(path: &str) -> http::Request<ReqBody> {
    http::Request::builder()
        .uri(format!("http://example.test{path}"))
        .body(empty_body())
        .expect("request")
}

#[cfg(feature = "graphql")]
fn request_with_auth(authorization: &str) -> http::Request<ReqBody> {
    http::Request::builder()
        .uri("http://example.test/")
        .header("authorization", authorization)
        .body(empty_body())
        .expect("request")
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_real_component_response() {
    let engine = engine();
    let response = engine
        .serve("http-200", HTTP_200, request(), no_caps())
        .await
        .expect("handler serves");
    assert_eq!(response.status(), 200);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"hello from boatramp handler\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn cached_compile_serves_twice() {
    // Second call hits the compilation cache (same hash) and still serves.
    let engine = engine();
    for _ in 0..2 {
        let response = engine
            .serve("http-200", HTTP_200, request(), no_caps())
            .await
            .expect("handler serves");
        assert_eq!(response.status(), 200);
    }
}

/// MEASUREMENT (an instance-observability request): drive REAL components through the engine
/// and read the LIVE instance stats, so the warm-hit / cold-compile / eviction / instantiate numbers
/// are MEASURED on a real wasi:http component, not inferred. Run with `--nocapture` to see the data;
/// the assertions pin the lifecycle contract (so it is also a CI-exercised correctness test).
#[tokio::test(flavor = "multi_thread")]
async fn instance_stats_measures_warm_cold_and_eviction_on_real_components() {
    // (A) STEADY STATE: a comfortably-sized cache (16), one component served 50×. Exactly ONE cold
    // compile; the other 49 are warm hits; NO eviction — the shape an operator should see if the box is
    // big enough. The per-request instantiate cost is the term distinct from a cold compile.
    let engine = HandlerEngine::new(Limits::default(), 16).expect("engine");
    for _ in 0..50 {
        let r = engine
            .serve("http-200", HTTP_200, request(), no_caps())
            .await;
        assert!(r.is_ok(), "http-200 serves");
    }
    let snap = engine.instance_stats();
    let r = &snap.request;
    println!(
        "[WARM] http-200 x50 @cache16: warm_hits={} cold_misses={} evictions={} \
         instantiate_us(avg={} max={}) compile_ms(avg={} max={}) warm_now={}/{} rss_bytes={:?} \
         per_instance_limit={}",
        r.warm_hits,
        r.cold_misses,
        r.evictions,
        r.instantiate_us_avg,
        r.instantiate_us_max,
        r.compile_ms_avg,
        r.compile_ms_max,
        r.warm_now,
        r.warm_capacity,
        snap.memory.rss_bytes,
        snap.memory.per_instance_limit_bytes
    );
    assert_eq!(r.cold_misses, 1, "one compile, then the cache stays warm");
    assert_eq!(r.warm_hits, 49, "the other 49 served from the warm cache");
    assert_eq!(
        r.evictions, 0,
        "a 16-slot cache holds one component with zero eviction"
    );
    assert_eq!(r.warm_now, 1);
    assert_eq!(
        r.instantiations, 50,
        "every served request instantiated once"
    );

    // (B) EVICTION under a TIGHT cache (1 slot), two distinct components alternated → churn: every
    // serve is a cold miss, each new insert evicts the prior — the pathology HYPOTHESIZED
    // (but which, at its ~15 components vs the default 64-slot cache, should NOT be occurring; this
    // proves the signal fires when it IS). The 2nd/3rd serves may error at the kv grant check, but the
    // compile + instantiate are recorded first, so the lifecycle counts are exact.
    let tiny = HandlerEngine::new(Limits::default(), 1).expect("engine");
    let _ = tiny.serve("http-200", HTTP_200, request(), no_caps()).await; // miss #1 (no evict)
    let _ = tiny
        .serve("kv-counter", KV_COUNTER, request(), no_caps())
        .await; // miss #2, evicts http-200
    let _ = tiny.serve("http-200", HTTP_200, request(), no_caps()).await; // miss #3, evicts kv-counter
    let tsnap = tiny.instance_stats();
    let t = &tsnap.request;
    println!(
        "[EVICT] alternating x3 @cache1: warm_hits={} cold_misses={} evictions={} warm_now={}/{}",
        t.warm_hits, t.cold_misses, t.evictions, t.warm_now, t.warm_capacity
    );
    assert_eq!(
        t.cold_misses, 3,
        "every serve missed — a 1-slot cache holds only one"
    );
    assert_eq!(t.warm_hits, 0, "nothing was ever reused");
    assert!(
        t.evictions >= 2,
        "the 2nd + 3rd inserts each evicted the prior component"
    );
    assert_eq!(t.warm_now, 1, "one component resident after the churn");
}

/// COLD-START THUNDERING HERD (the `activation_during_traffic_drops_no_requests` 504 root cause): a
/// burst of concurrent requests to a component that is NOT yet warm must pay exactly ONE cranelift
/// compile — the rest wait (asynchronously, off the worker threads) for that compile and then hit
/// the warm cache. Before the single-flight, every concurrent miss compiled the SAME component
/// synchronously ON a tokio worker: N duplicate compiles pinned every worker, starving in-flight
/// guests whose epoch deadline kept ticking, so under host load innocent requests trapped
/// `Timeout` → 504. Deterministic: the assertion is on the compile COUNT, not on timing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cold_requests_compile_the_component_once() {
    let engine = Arc::new(
        HandlerEngine::new(
            Limits {
                max_concurrency: 512,
                ..Limits::default()
            },
            16,
        )
        .expect("engine"),
    );
    // Release every request at once so they all observe the cold cache together.
    let start = Arc::new(tokio::sync::Barrier::new(64));
    let mut handles = Vec::new();
    for _ in 0..64 {
        let (engine, start) = (engine.clone(), start.clone());
        handles.push(tokio::spawn(async move {
            start.wait().await;
            engine
                .serve("http-200", HTTP_200, request(), no_caps())
                .await
                .map(|r| r.status())
        }));
    }
    for handle in handles {
        assert_eq!(handle.await.unwrap().expect("handler serves"), 200);
    }
    let r = engine.instance_stats().request;
    assert_eq!(
        r.cold_misses, 1,
        "a concurrent cold burst must compile the component exactly once (single-flight), \
         not once per request"
    );
    assert_eq!(
        r.warm_hits, 63,
        "every other request served from the warm cache"
    );
}

/// PERF (memory-instance observability): a WARM component serves WITHOUT its bytes — so the request path
/// can skip re-reading (and, on a remote blob backend, re-fetching over the network) a component it
/// would only discard on a warm hit. Proves `request_component_warm` + that `serve` ignores the
/// `wasm` argument on a cache hit; and that a cold miss with empty bytes fails CLEARLY (the
/// eviction-window guard), not with garbage.
#[tokio::test(flavor = "multi_thread")]
async fn warm_component_serves_without_its_bytes() {
    let engine = engine();
    // Cold: compiles + caches.
    engine
        .serve("http-200", HTTP_200, request(), no_caps())
        .await
        .expect("cold serve compiles");
    assert!(
        engine.request_component_warm("http-200"),
        "the component is now resident"
    );

    // Warm: serve with EMPTY bytes — the engine must hit the cache and never look at them. This is
    // the fix: a warm request reads no component blob (zero backend hit).
    let response = engine
        .serve("http-200", &[], request(), no_caps())
        .await
        .expect("a warm component serves with no bytes supplied");
    assert_eq!(response.status(), 200);

    // A cold miss with empty bytes (a stale warm-check on an over-capacity node) fails with a clear,
    // retryable compile error — never a panic or a wrong result.
    assert!(!engine.request_component_warm("never-seen"));
    let err = engine
        .serve("never-seen", &[], request(), no_caps())
        .await
        .expect_err("empty bytes on a cold miss must error");
    assert!(
        matches!(err, HandlerError::Compile(_)),
        "a cold miss with no bytes is a clear compile error, got {err:?}"
    );
}

/// HOST-AUTHORITY HEADER SEAL — the guest-boundary choke point. Every guest-bound request (all
/// `serve*` lanes funnel into `serve_lane`) has every reserved `x-boatramp-*` header a client/guest
/// put on it STRIPPED, and ONLY the host's typed `HostAssertions` extension materialised. Driven
/// through a REAL guest (`http-200` `/echo-header` reflects what the guest actually receives) on
/// each engine lane. Mutation-verified: delete the `seal` call in `serve_lane` and the forged values
/// reach the guest (RED); drop the assertion re-insert and the host values vanish (RED).
#[tokio::test(flavor = "multi_thread")]
async fn guest_boundary_seals_every_host_authority_header() {
    use boatramp_handlers::host_headers::{HostAssertions, HostHeader};
    let engine = engine();
    let forged_request = || {
        let mut b = http::Request::builder().uri("http://example.test/echo-header");
        // Hard-coded (NOT the implementation's `RESERVED`): shrinking the reserved set must go RED.
        for name in [
            "x-boatramp-verified-claims",
            "x-boatramp-verified-issuer-trust",
            "x-boatramp-stream-principal",
            "x-boatramp-trigger",
            "x-boatramp-egress-depth",
        ] {
            b = b
                .header(name, "FORGED-A")
                .header(name.to_ascii_uppercase(), "FORGED-B");
        }
        b.header("authorization", "Bearer raw")
            .body(empty_body())
            .expect("request")
    };

    // (1) No assertions: every forged reserved header is stripped (on every lane).
    for lane in [
        boatramp_handlers::Lane::Sync,
        boatramp_handlers::Lane::Async,
        boatramp_handlers::Lane::Streaming,
    ] {
        let (resp, _t) = engine
            .serve_lane(
                "http-200",
                HTTP_200,
                forged_request(),
                no_caps(),
                Limits::default(),
                lane,
            )
            .await
            .expect("serves");
        let body = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes())
            .to_string();
        assert!(
            !body.contains("FORGED"),
            "{lane:?}: a forgery reached the guest: {body}"
        );
        for field in [
            "verified-claims",
            "verified-issuer-trust",
            "stream-principal",
            "trigger",
            "egress-depth",
        ] {
            assert!(
                body.contains(&format!("{field}=ABSENT")),
                "{lane:?}: forged {field} must be stripped: {body}"
            );
        }
        assert!(
            body.contains("authorization=Bearer raw"),
            "non-reserved headers pass untouched: {body}"
        );
    }

    // (2) Host assertions: the guest sees EXACTLY the host's values, never the forged ones.
    let mut req = forged_request();
    HostAssertions::new()
        .with(
            HostHeader::StreamPrincipal,
            http::HeaderValue::from_static(r#"{"sub":"alice"}"#),
        )
        .with(HostHeader::Trigger, http::HeaderValue::from_static("cron"))
        .attach_to(&mut req);
    let resp = engine
        .serve("http-200", HTTP_200, req, no_caps())
        .await
        .expect("serves");
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
    assert!(
        !body.contains("FORGED"),
        "a forgery survived next to an assertion: {body}"
    );
    assert!(
        body.contains(r#"stream-principal={"sub":"alice"}"#),
        "the host-asserted principal reaches the guest: {body}"
    );
    assert!(
        body.contains("trigger=cron"),
        "the host-asserted trigger reaches the guest: {body}"
    );
    assert!(
        body.contains("verified-claims=ABSENT")
            && body.contains("verified-issuer-trust=ABSENT")
            && body.contains("egress-depth=ABSENT"),
        "un-asserted reserved headers stay absent: {body}"
    );

    // (3) The verified-caller PAIR: the claims and the issuer-trust verdict reach the guest ONLY as
    // the host asserted them — a forged `single` (which would grant a bare SDK `role(x)`) never
    // survives, on every lane, and is replaced by the host's own verdict when it asserts one.
    for (asserted_trust, lane) in [
        ("multi", boatramp_handlers::Lane::Sync),
        ("single", boatramp_handlers::Lane::Async),
        ("multi", boatramp_handlers::Lane::Streaming),
    ] {
        let mut req = http::Request::builder()
            .uri("http://example.test/echo-header")
            .header(
                "x-boatramp-verified-claims",
                r#"{"sub":"mallory","role":"staff"}"#,
            )
            .header("x-boatramp-verified-issuer-trust", "single")
            .header("X-Boatramp-Verified-Issuer-Trust", "single")
            .body(empty_body())
            .expect("request");
        HostAssertions::new()
            .with(
                HostHeader::VerifiedClaims,
                http::HeaderValue::from_static(r#"{"sub":"u42"}"#),
            )
            .with(
                HostHeader::VerifiedIssuerTrust,
                http::HeaderValue::from_static(asserted_trust),
            )
            .attach_to(&mut req);
        let (resp, _t) = engine
            .serve_lane(
                "http-200",
                HTTP_200,
                req,
                no_caps(),
                Limits::default(),
                lane,
            )
            .await
            .expect("serves");
        let body = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes())
            .to_string();
        assert!(
            body.contains(r#"verified-claims={"sub":"u42"}"#) && !body.contains("mallory"),
            "{lane:?}: only the host's verified claims reach the guest: {body}"
        );
        assert!(
            body.contains(&format!("verified-issuer-trust={asserted_trust}\n")),
            "{lane:?}: only the host's issuer-trust verdict reaches the guest: {body}"
        );
    }
    println!("HOST-HEADER GUEST-BOUNDARY SEAL OK");
}

/// LOW-A2 — request TRAILERS are sealed too. A client body carrying a trailer section with every
/// reserved `x-boatramp-*` name (plus a benign `x-other`) reaches the REAL guest (`/echo-trailers`
/// drains the body and reads its trailers) with the reserved names stripped and `x-other` intact.
/// Mutation: drop the trailer seal in `stream_incoming_body` ⇒ the forged values reach the guest.
#[tokio::test(flavor = "multi_thread")]
async fn request_trailers_cannot_carry_a_host_authority_header() {
    use http_body_util::{BodyExt as _, StreamBody};
    let engine = engine();
    let mut trailers = http::HeaderMap::new();
    for name in [
        "x-boatramp-verified-claims",
        "x-boatramp-verified-issuer-trust",
        "x-boatramp-stream-principal",
        "x-boatramp-trigger",
        "x-boatramp-egress-depth",
    ] {
        trailers.insert(name, http::HeaderValue::from_static("FORGED"));
    }
    trailers.insert("x-other", http::HeaderValue::from_static("kept"));
    let frames: Vec<Result<hyper::body::Frame<bytes::Bytes>, hyper::Error>> = vec![
        Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
            b"payload",
        ))),
        Ok(hyper::body::Frame::trailers(trailers)),
    ];
    let body = StreamBody::new(futures::stream::iter(frames)).boxed();
    let req = http::Request::builder()
        .method("POST")
        .uri("http://example.test/echo-trailers")
        .body(body)
        .expect("request");
    let resp = engine
        .serve("http-200", HTTP_200, req, no_caps())
        .await
        .expect("serves");
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
    assert!(
        body.contains("trailers=present"),
        "trailers delivered: {body}"
    );
    assert!(
        body.contains("x-other=kept"),
        "a benign trailer passes: {body}"
    );
    assert!(
        !body.contains("FORGED"),
        "a reserved trailer must be sealed: {body}"
    );
    println!("HOST-HEADER TRAILER SEAL OK");
}

/// A test [`Invoker`](boatramp_handlers::Invoker) that answers every target with
/// a canned 200 + body, so the invoke *host binding* (grant check, allowlist,
/// depth, wire conversion) is exercised by a real guest without a second guest.
#[cfg(feature = "invoke")]
struct StubInvoker {
    body: &'static [u8],
}

#[cfg(feature = "invoke")]
#[async_trait::async_trait]
impl boatramp_handlers::Invoker for StubInvoker {
    async fn invoke(
        &self,
        _target: &str,
        _request: boatramp_handlers::InvokeRequest,
        _depth: u32,
    ) -> Result<boatramp_handlers::InvokeResponse, boatramp_handlers::InvokeError> {
        Ok(boatramp_handlers::InvokeResponse {
            status: 200,
            headers: vec![],
            body: self.body.to_vec(),
        })
    }
}

/// A real guest importing `boatramp:handlers/invoke` calls its `greeter` target
/// through the host binding, and the callee's response flows back into its body.
#[cfg(feature = "invoke")]
#[tokio::test(flavor = "multi_thread")]
async fn invoke_caller_reaches_a_granted_target() {
    let engine = engine();
    let invoker: Arc<dyn boatramp_handlers::Invoker> = Arc::new(StubInvoker { body: b"hi" });
    let bindings = Bindings::new("test").with_invoke(invoker, vec!["greeter".into()], 0);
    let response = engine
        .serve("invoke-caller", INVOKE_CALLER, request(), bindings)
        .await
        .expect("handler serves");
    assert_eq!(response.status(), 200);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"greeter said (200): hi");
}

/// Without an invoke grant, the guest's `invoke` returns `access-denied`, which
/// the example surfaces as a 500.
#[cfg(feature = "invoke")]
#[tokio::test(flavor = "multi_thread")]
async fn invoke_caller_denied_without_grant() {
    let engine = engine();
    let response = engine
        .serve("invoke-caller", INVOKE_CALLER, request(), no_caps())
        .await
        .expect("handler serves");
    assert_eq!(response.status(), 500);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("capability not granted"),
        "{body:?}"
    );
}

/// Granted invoke, but the requested `greeter` is outside the allowlist, so the
/// host refuses with `target-not-allowed` before any invoker runs.
#[cfg(feature = "invoke")]
#[tokio::test(flavor = "multi_thread")]
async fn invoke_caller_target_outside_allowlist() {
    let engine = engine();
    let invoker: Arc<dyn boatramp_handlers::Invoker> = Arc::new(StubInvoker { body: b"hi" });
    let bindings = Bindings::new("test").with_invoke(invoker, vec!["other".into()], 0);
    let response = engine
        .serve("invoke-caller", INVOKE_CALLER, request(), bindings)
        .await
        .expect("handler serves");
    assert_eq!(response.status(), 500);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("not in the allowlist"),
        "{body:?}"
    );
}

/// A test [`SupergraphRunner`](boatramp_handlers::SupergraphRunner) that records the forwarded
/// bearer and returns a canned stitched response, so the `graphql` host binding (grant check,
/// wire conversion, bearer forwarding) is exercised by a real guest without a whole supergraph.
#[cfg(feature = "graphql")]
struct StubSupergraphRunner {
    seen_bearer: Arc<std::sync::Mutex<Option<String>>>,
    response: &'static [u8],
}

#[cfg(feature = "graphql")]
#[async_trait::async_trait]
impl boatramp_handlers::SupergraphRunner for StubSupergraphRunner {
    async fn run(
        &self,
        request: boatramp_handlers::GraphqlRequest,
        _depth: u32,
    ) -> Result<Vec<u8>, boatramp_handlers::SupergraphRunError> {
        *self.seen_bearer.lock().unwrap() = request.authorization.clone();
        Ok(self.response.to_vec())
    }
}

/// A real guest importing `boatramp:handlers/graphql` runs an operation against the project
/// supergraph through the host binding: the stitched response flows back into its body, and the
/// runner sees the guest's **own** forwarded bearer (so a guest acts as itself — no escalation).
#[cfg(feature = "graphql")]
#[tokio::test(flavor = "multi_thread")]
async fn graphql_run_caller_runs_a_supergraph_query_forwarding_its_bearer() {
    let engine = engine();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let runner: Arc<dyn boatramp_handlers::SupergraphRunner> = Arc::new(StubSupergraphRunner {
        seen_bearer: seen.clone(),
        response: br#"{"data":{"me":{"name":"Alice","reviews":[{"body":"great"}]}}}"#,
    });
    let bindings = Bindings::new("test").with_graphql(runner, 0);
    let response = engine
        .serve(
            "graphql-run-caller",
            GRAPHQL_RUN_CALLER,
            request_with_auth("Bearer t-acme"),
            bindings,
        )
        .await
        .expect("handler serves");
    assert_eq!(response.status(), 200);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    // The guest received the stitched supergraph response through the capability round-trip.
    assert!(
        String::from_utf8_lossy(&body).contains("\"reviews\""),
        "{body:?}"
    );
    // ...and the run carried the guest's own bearer (forwarded for per-subgraph re-verification).
    assert_eq!(*seen.lock().unwrap(), Some("Bearer t-acme".to_string()));
}

/// Without a graphql grant, the guest's `run` returns `access-denied`, surfaced as a 500.
#[cfg(feature = "graphql")]
#[tokio::test(flavor = "multi_thread")]
async fn graphql_run_caller_denied_without_grant() {
    let engine = engine();
    let response = engine
        .serve(
            "graphql-run-caller",
            GRAPHQL_RUN_CALLER,
            request(),
            no_caps(),
        )
        .await
        .expect("handler serves");
    assert_eq!(response.status(), 500);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("capability not granted"),
        "{body:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn trapping_handler_is_a_trap_error() {
    let engine = engine();
    let err = engine
        .serve("http-200", HTTP_200, request_path("/panic"), no_caps())
        .await
        .expect_err("panic traps");
    assert!(matches!(err, HandlerError::Trap(_)), "{err}");
}

#[test]
fn looping_handler_times_out() {
    within(LOOPING_GUEST_TEST_SECS, 2, || async {
        let limits = Limits {
            timeout_ms: 100,
            ..Limits::default()
        };
        let engine = HandlerEngine::new(limits, 16).expect("engine");
        let err = engine
            .serve("http-200", HTTP_200, request_path("/loop"), no_caps())
            .await
            .expect_err("infinite loop times out");
        assert!(matches!(err, HandlerError::Timeout), "{err}");
    });
}

#[test]
fn looping_handler_runs_out_of_fuel() {
    within(LOOPING_GUEST_TEST_SECS, 2, || async {
        // A generous wall-clock budget but a finite CPU fuel budget: the infinite
        // loop exhausts fuel and traps before the timeout fires.
        let limits = Limits {
            timeout_ms: 10_000,
            fuel: Some(50_000_000),
            ..Limits::default()
        };
        let engine = HandlerEngine::new(limits, 16).expect("engine");
        let err = engine
            .serve("http-200", HTTP_200, request_path("/loop"), no_caps())
            .await
            .expect_err("infinite loop exhausts fuel");
        assert!(matches!(err, HandlerError::OutOfFuel), "{err}");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn handler_over_its_memory_ceiling_is_out_of_memory() {
    // A memory ceiling of one page (64 KiB), below the guest's 17-page (~1 MiB) initial linear
    // memory: the instance's memory allocation is denied by the limiter, so the guest cannot start
    // and the host classifies the failure as `OutOfMemory` — a distinct terminal outcome (DLQ /
    // stats `out-of-memory`) rather than an opaque `Trap` (an async-lane-memory-budget request #4).
    // This exercises the real path end-to-end: `MemLimiter::memory_growing` observes the `Ok(false)`
    // deny, sets the flag, and `classify` maps the resulting error to `OutOfMemory`.
    let limits = Limits {
        memory_bytes: 64 * 1024,
        ..Limits::default()
    };
    let engine = HandlerEngine::new(limits, 16).expect("engine");
    let err = engine
        .serve("http-200", HTTP_200, request_path("/"), no_caps())
        .await
        .expect_err("a 64 KiB ceiling cannot fit the guest's 17-page initial memory");
    assert!(matches!(err, HandlerError::OutOfMemory), "{err}");
}

#[test]
fn sync_lane_clamps_a_declared_timeout_to_the_engine_ceiling() {
    within(LOOPING_GUEST_TEST_SECS, 2, || async {
        // The engine sync ceiling is 100ms; a handler that *declares* a far larger
        // budget is clamped down to it (an override may only lower, never raise) —
        // so a connection-bearing request can never hold longer than the ceiling.
        let limits = Limits {
            timeout_ms: 100,
            ..Limits::default()
        };
        let engine = HandlerEngine::new(limits, 16).expect("engine");
        let declares_10s = Limits {
            timeout_ms: 10_000,
            ..Limits::default()
        };
        let err = engine
            .serve_with_limits(
                "http-200",
                HTTP_200,
                request_path("/loop"),
                no_caps(),
                declares_10s,
            )
            .await
            .expect_err("declared 10s is clamped to the 100ms sync ceiling");
        assert!(matches!(err, HandlerError::Timeout), "{err}");
    });
}

/// **Gate — a guest that never yields cannot stop its own timeout.** The looping guest runs on
/// the ONLY worker of a one-worker runtime, so nothing else on that runtime can run until it
/// returns. Its 100ms ceiling must still fire: the epoch that drives every handler timeout cannot
/// depend on the scheduler the guests occupy. (Before the fix the epoch ticker was a task on that
/// runtime and this hung forever; the same starvation hit a busy multi-worker runtime whenever the
/// ticker could not get a worker.)
#[test]
fn a_looping_guest_times_out_even_when_it_holds_every_worker() {
    within(30, 1, || async {
        let engine = HandlerEngine::new(
            Limits {
                timeout_ms: 100,
                ..Limits::default()
            },
            16,
        )
        .expect("engine");
        let err = engine
            .serve("http-200", HTTP_200, request_path("/loop"), no_caps())
            .await
            .expect_err("the looping guest is stopped by its ceiling");
        assert!(matches!(err, HandlerError::Timeout), "{err}");
    });
}

/// **Gate — a spinning guest yields its worker.** As many looping guests as the runtime has workers
/// (one on the sync lane, one on the async lane, each with a 3 s ceiling) must not stall an unrelated
/// quick request: it is served well before either ceiling, because every guest yields to the runtime
/// each epoch tick. Each looping guest still traps at its OWN ceiling — the ceiling is absolute, so
/// yielding never extends it. (Mutation-verified: without the yield the quick request waits for a
/// looping guest's ceiling.)
#[test]
fn looping_guests_yield_so_a_quick_request_is_still_served() {
    within(LOOPING_GUEST_TEST_SECS, 2, || async {
        const CEILING: std::time::Duration = std::time::Duration::from_secs(3);
        let ceiling = Limits {
            timeout_ms: CEILING.as_millis() as u64,
            ..Limits::default()
        };
        let engine = Arc::new(
            HandlerEngine::new(ceiling, 16)
                .expect("engine")
                .with_async_limits(ceiling),
        );
        // Compile once up front, so the timings below measure scheduling, not a cold compile.
        engine
            .serve("http-200", HTTP_200, request(), no_caps())
            .await
            .expect("warm-up serve");

        let started = std::time::Instant::now();
        let sync_loop = {
            let engine = engine.clone();
            tokio::spawn(async move {
                let r = engine
                    .serve("http-200", HTTP_200, request_path("/loop"), no_caps())
                    .await;
                (r, std::time::Instant::now())
            })
        };
        let async_loop = {
            let engine = engine.clone();
            tokio::spawn(async move {
                let r = engine
                    .serve_with_limits_async(
                        "http-200",
                        HTTP_200,
                        request_path("/loop"),
                        no_caps(),
                        ceiling,
                    )
                    .await;
                (r, std::time::Instant::now())
            })
        };
        // Let both loopers take a worker each, then ask for an unrelated quick response.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let quick = engine
            .serve("http-200", HTTP_200, request(), no_caps())
            .await
            .expect("the quick request is served");
        let quick_at = started.elapsed();
        assert_eq!(quick.status(), 200);
        assert!(
            quick_at < CEILING * 2 / 3,
            "the quick request waited {quick_at:?}: a looping guest held its worker"
        );

        for (lane, task) in [("sync", sync_loop), ("async", async_loop)] {
            let (result, done) = task.await.expect("looper task");
            let err = result.expect_err("a looping guest never answers");
            assert!(matches!(err, HandlerError::Timeout), "{lane}: {err}");
            let ran = done - started;
            assert!(
                ran >= CEILING - std::time::Duration::from_millis(200),
                "{lane}: trapped after {ran:?}, before its {CEILING:?} ceiling"
            );
        }
    });
}

#[test]
fn async_lane_uses_its_own_ceiling_not_the_sync_one() {
    within(LOOPING_GUEST_TEST_SECS, 2, || async {
        // Sync ceiling is a generous 10s, but the async ceiling is 100ms. A call on
        // the async lane is bounded by the *async* ceiling — proof the two lanes are
        // clamped independently (here the async job traps fast despite the roomy sync
        // ceiling; in production the roles are reversed — async is the larger one).
        let sync_ceiling = Limits {
            timeout_ms: 10_000,
            ..Limits::default()
        };
        let async_ceiling = Limits {
            timeout_ms: 100,
            ..Limits::default()
        };
        let engine = HandlerEngine::new(sync_ceiling, 16)
            .expect("engine")
            .with_async_limits(async_ceiling);
        let declares_10s = Limits {
            timeout_ms: 10_000,
            ..Limits::default()
        };
        let err = engine
            .serve_with_limits_async(
                "http-200",
                HTTP_200,
                request_path("/loop"),
                no_caps(),
                declares_10s,
            )
            .await
            .expect_err("the async lane clamps to its own 100ms ceiling");
        assert!(matches!(err, HandlerError::Timeout), "{err}");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn async_ceiling_defaults_to_the_sync_ceiling_until_opted_in() {
    // Back-compat: an engine built the old way behaves identically on both lanes
    // (the async ceiling mirrors the sync one) until a caller opts into a larger
    // async lane — so existing deployments see no change.
    let engine = HandlerEngine::new(Limits::default(), 16).expect("engine");
    assert_eq!(engine.async_timeout_ms(), Limits::default().timeout_ms);
    assert_eq!(
        engine.async_max_concurrency(),
        Limits::default().max_concurrency
    );

    let raised = engine.with_async_limits(Limits {
        timeout_ms: 900_000,
        max_concurrency: 8,
        ..Limits::default()
    });
    assert_eq!(raised.async_timeout_ms(), 900_000);
    assert_eq!(raised.async_max_concurrency(), 8);
}

#[test]
fn streaming_lane_clamps_to_its_own_ceiling() {
    within(LOOPING_GUEST_TEST_SECS, 2, || async {
        // A streaming response runs on the streaming lane, clamped to *its* ceiling — separate
        // from the sync request lane — so a per-invocation request for more is capped here.
        let sync_ceiling = Limits {
            timeout_ms: 10_000,
            ..Limits::default()
        };
        let streaming_ceiling = Limits {
            timeout_ms: 100,
            ..Limits::default()
        };
        let engine = HandlerEngine::new(sync_ceiling, 16)
            .expect("engine")
            .with_streaming_limits(streaming_ceiling);
        let declares_10s = Limits {
            timeout_ms: 10_000,
            ..Limits::default()
        };
        let err = engine
            .serve_with_limits_streaming(
                "http-200",
                HTTP_200,
                request_path("/loop"),
                no_caps(),
                declares_10s,
            )
            .await
            .expect_err("the streaming lane clamps to its own 100ms ceiling");
        assert!(matches!(err, HandlerError::Timeout), "{err}");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn streaming_ceiling_defaults_to_the_sync_ceiling_until_opted_in() {
    // Back-compat: without opting in, the streaming lane mirrors the sync ceiling.
    let engine = HandlerEngine::new(Limits::default(), 16).expect("engine");
    assert_eq!(engine.streaming_timeout_ms(), Limits::default().timeout_ms);
    assert_eq!(
        engine.streaming_max_concurrency(),
        Limits::default().max_concurrency
    );

    let raised = engine.with_streaming_limits(Limits {
        timeout_ms: 900_000,
        max_concurrency: 64,
        ..Limits::default()
    });
    assert_eq!(raised.streaming_timeout_ms(), 900_000);
    assert_eq!(raised.streaming_max_concurrency(), 64);
}

#[tokio::test(flavor = "multi_thread")]
async fn pooling_allocator_serves_real_components() {
    // The pooling allocator must be sized so a real wasi:http + wasi:keyvalue
    // component instantiates and serves (under-sizing fails instantiation).
    let engine = HandlerEngine::with_pooling(Limits::default(), 16, None).expect("pooling engine");
    let response = engine
        .serve("http-200", HTTP_200, request(), no_caps())
        .await
        .expect("pooled handler serves");
    assert_eq!(response.status(), 200);
    // A second, different component shares the same pool.
    let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
    let granted = Bindings::new("blog").with_keyvalue("blog", kv);
    let response = engine
        .serve("kv-counter", KV_COUNTER, request(), granted)
        .await
        .expect("pooled kv handler serves");
    assert_eq!(response.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn unmetered_fuel_serves_normally() {
    // `fuel: None` (the default) must not trap a normal handler — the engine has
    // `consume_fuel` on, so the store is given the maximum budget.
    let engine = engine();
    let response = engine
        .serve("http-200", HTTP_200, request(), no_caps())
        .await
        .expect("unmetered handler serves");
    assert_eq!(response.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn keyvalue_binding_serves_end_to_end() {
    // A real component imports wasi:keyvalue and the engine satisfies it from a
    // per-site MemoryKv: the counter persists across requests and lands under
    // the site's prefix.
    let engine = engine();
    let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
    let granted = Bindings::new("blog").with_keyvalue("blog", kv.clone());

    for expected in ["hits=1\n", "hits=2\n"] {
        let response = engine
            .serve("kv-counter", KV_COUNTER, request(), granted.clone())
            .await
            .expect("handler serves");
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], expected.as_bytes());
    }

    // The counter is stored under the site prefix, not at the bare key.
    assert_eq!(kv.get("hkv/blog/hits").await.unwrap(), Some(b"2".to_vec()));
    assert_eq!(kv.get("hits").await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn keyvalue_without_grant_surfaces_denied() {
    // Same component, but the capability is not granted: the guest's open()
    // fails and it returns a 500 (deny by default).
    let engine = engine();
    let response = engine
        .serve("kv-counter", KV_COUNTER, request(), no_caps())
        .await
        .expect("handler serves a response");
    assert_eq!(response.status(), 500);
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_component_is_a_compile_error() {
    let engine = engine();
    let err = engine
        .serve("bad", b"not a wasm component", request(), no_caps())
        .await
        .expect_err("garbage rejected");
    assert!(matches!(err, HandlerError::Compile(_)), "{err}");
}

/// A boatramp messaging consumer guest (a `#[consumer]` on boatramp-sdk): exports ONLY the
/// messaging-handler `handle`, counts deliveries in wasi:keyvalue, fails on a `fail` payload. See
/// `examples/handlers/event-consumer`. Regenerate with:
/// ```sh
/// boatramp function build --dir examples/handlers/event-consumer
/// # then copy the built component to crates/boatramp-handlers/tests/fixtures/event-consumer.wasm,
/// # or rebuild every fixture: `just build-fixtures`
/// ```
#[cfg(feature = "messaging")]
const EVENT_CONSUMER: &[u8] = include_bytes!("fixtures/event-consumer.wasm");

#[cfg(feature = "messaging")]
#[tokio::test(flavor = "multi_thread")]
async fn consumer_dispatch_handles_and_counts() {
    // The engine instantiates the consumer world and calls the guest's `handle`.
    let engine = engine();
    let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
    let granted = Bindings::new("blog").with_keyvalue("blog", kv.clone());

    // A normal message is handled (Ok) and counted under the site prefix.
    engine
        .dispatch_message(
            "event-consumer",
            EVENT_CONSUMER,
            "orders/created",
            b"hello",
            granted.clone(),
            Limits::default(),
        )
        .await
        .expect("consumer handles the message");
    assert_eq!(
        kv.get("hkv/blog/delivered/orders/created").await.unwrap(),
        Some(b"1".to_vec())
    );

    // A `fail` payload returns an error → the dispatcher will retry/dead-letter.
    let err = engine
        .dispatch_message(
            "event-consumer",
            EVENT_CONSUMER,
            "orders/created",
            b"fail",
            granted.clone(),
            Limits::default(),
        )
        .await
        .expect_err("fail payload errors");
    // A `fail` payload makes the guest `handle` return a clean `Err` (a controlled failure, NOT a
    // panic), so the dispatcher classifies it `ConsumerError` — the legible terminal-outcome the DLQ
    // reads as `consumer-error`, distinct from the opaque `Trap` a real crash yields.
    assert!(matches!(err, HandlerError::ConsumerError(_)), "{err}");
    // The failed message was not counted.
    assert_eq!(
        kv.get("hkv/blog/delivered/orders/created").await.unwrap(),
        Some(b"1".to_vec())
    );
}

#[cfg(feature = "messaging")]
#[tokio::test(flavor = "multi_thread")]
async fn precompile_consumer_accepts_a_consumer_and_rejects_a_handler() {
    // The activation gate for a `consumers` entry: a real consumer world (exports
    // `messaging-handler`) validates, and a plain `wasi:http` handler is rejected
    // *here* rather than passing the gate and silently under-delivering at drain.
    let engine = engine();
    engine
        .precompile_consumer("event-consumer", EVENT_CONSUMER)
        .expect("a real consumer world validates");
    let err = engine
        .precompile_consumer("http-200", HTTP_200)
        .expect_err("an http handler is not a consumer");
    assert!(matches!(err, HandlerError::Compile(_)), "{err}");
}

#[cfg(feature = "messaging")]
#[tokio::test(flavor = "multi_thread")]
async fn consumer_without_keyvalue_grant_errors() {
    // Deny by default: the consumer needs kv to count; ungranted, its `handle`
    // returns an error (which the dispatcher treats as a failed delivery).
    let engine = engine();
    let err = engine
        .dispatch_message(
            "event-consumer",
            EVENT_CONSUMER,
            "orders/created",
            b"hello",
            no_caps(),
            Limits::default(),
        )
        .await
        .expect_err("ungranted kv -> consumer error");
    // Ungranted kv surfaces to the guest as a WIT error result; its `handle` returns a clean `Err`
    // (a denial, not a crash), so the dispatcher classifies it `ConsumerError`, not `Trap`.
    assert!(matches!(err, HandlerError::ConsumerError(_)), "{err}");
}

/// Consumer-drain isolation (commit c91b4a7f). The ready-set delivery drainer dispatches consumers
/// INLINE on a single loop, so a consumer whose per-message step HANGS wedges ALL steady-state
/// delivery until the node restarts (observed live: a consumer fired only post-restart, never in
/// steady state). The guest invoke is bounded by the wasmtime epoch deadline + fuel, but NEITHER can
/// interrupt a guest SUSPENDED in a host call that never returns — the epoch trap fires only when
/// wasm RESUMES, which it never does. `dispatch_message` adds a wall-clock BACKSTOP
/// (`max(2 × timeout_ms, floor)`) so such a hang is timed out instead of starving the lane.
#[cfg(feature = "messaging")]
mod consumer_drain_isolation {
    use super::*;
    use async_trait::async_trait;
    use boatramp_core::kv::KvError;
    use std::time::{Duration, Instant};

    /// A keyvalue backend whose every operation HANGS FOREVER. The `event-consumer` guest's `handle`
    /// opens its bucket (a pure host-table push — no store call) and then calls `atomics::increment`,
    /// whose host impl calls [`KvStore::get`] — so the guest SUSPENDS inside this host `get` and never
    /// resumes. This is the faithful shape of the live incident: with the guest parked awaiting the
    /// host, the wasm epoch deadline can NEVER fire (there is no wasm to trap), so ONLY the engine's
    /// wall-clock invoke backstop can free the single inline drain loop.
    struct HangingKv;

    #[async_trait]
    impl KvStore for HangingKv {
        async fn get(&self, _key: &str) -> Result<Option<Vec<u8>>, KvError> {
            std::future::pending::<()>().await;
            unreachable!("the hanging kv `get` never returns")
        }
        async fn put(&self, _key: &str, _value: Vec<u8>) -> Result<(), KvError> {
            std::future::pending::<()>().await;
            unreachable!("the hanging kv `put` never returns")
        }
        async fn delete(&self, _key: &str) -> Result<(), KvError> {
            std::future::pending::<()>().await;
            unreachable!("the hanging kv `delete` never returns")
        }
        async fn list_prefix(&self, _prefix: &str) -> Result<Vec<String>, KvError> {
            std::future::pending::<()>().await;
            unreachable!("the hanging kv `list_prefix` never returns")
        }
    }

    /// MUTATION-VERIFIED (the invoke backstop). A consumer whose guest handler hangs IN A HOST CALL is
    /// timed out via the wall-clock backstop (`dispatch_message` returns [`HandlerError::Timeout`])
    /// rather than hanging the inline drain loop forever.
    ///
    /// Why this is a FAITHFUL test of the fix, not an epoch-only one: the guest is suspended awaiting
    /// the hung host `get`, so wasm never resumes and the 100 ms epoch deadline here can never trap —
    /// a CPU-spinning (`loop {}`) guest would instead be caught by the epoch and prove nothing. The
    /// backstop floor is dropped to 500 ms via `with_consumer_invoke_backstop_floor_ms`, so
    /// `max(2 × 100 ms, 500 ms) = 500 ms` fires in well under a second. The whole dispatch is wrapped
    /// in a generous 10 s outer guard so that a REGRESSION surfaces as a clean test FAILURE, not a hung
    /// suite.
    ///
    /// MUTATION CHECK (run to verify): in `engine::dispatch_message`, replace the
    /// `tokio::time::timeout(backstop, …call_handle…)` wrapper with a bare `call_handle(...).await`.
    /// Then this test HANGS past the 10 s guard and the first `.expect` panics. Restore the backstop
    /// and it passes in ~0.5 s. The test ALSO proves the injectable floor is wired: left at the 60 s
    /// default const, the backstop would exceed the 10 s guard and the test would fail even WITH the
    /// fix.
    #[tokio::test(flavor = "multi_thread")]
    async fn hung_host_call_is_backstopped_not_wedged() {
        let engine = engine()
            // A backstop floor well above `2 × timeout_ms` (so the floor — the injectable field under
            // test — is the operative bound), yet short enough to fire sub-second.
            .with_consumer_invoke_backstop_floor_ms(500);
        let kv: Arc<dyn KvStore> = Arc::new(HangingKv);
        let granted = Bindings::new("blog").with_keyvalue("blog", kv);
        // A tight epoch budget that CANNOT help here (the guest never resumes to be trapped), present
        // only to show the backstop — not the epoch — is what frees the loop.
        let limits = Limits {
            timeout_ms: 100,
            ..Limits::default()
        };
        // Compile the consumer BEFORE starting the clock: a cold compile is no part of the backstop
        // and, on a loaded host, can take longer than every bound below (it once did: 20 s).
        engine
            .precompile_consumer("event-consumer", EVENT_CONSUMER)
            .expect("the consumer compiles");

        let started = Instant::now();
        // Outer guard: the backstop must return LONG before this elapses. If the backstop is removed
        // the dispatch hangs forever (epoch parked), this elapses, and `.expect` panics loudly.
        let dispatched = tokio::time::timeout(
            Duration::from_secs(30),
            engine.dispatch_message(
                "event-consumer",
                EVENT_CONSUMER,
                "orders/created",
                b"hello",
                granted,
                limits,
            ),
        )
        .await
        .expect(
            "dispatch_message must return via the invoke backstop; it hung past 10 s — the wall-clock \
             backstop is missing, so a stalled consumer would wedge the whole drain loop",
        );
        let elapsed = started.elapsed();

        let err = dispatched.expect_err("a host-call hang must FAIL the invocation, never succeed");
        assert!(
            matches!(err, HandlerError::Timeout),
            "the backstop must surface as Timeout (the drain loop then nacks/redelivers), got {err:?}"
        );
        // The backstop (500 ms) fires an order of magnitude faster than the 10 s outer guard — proof
        // it was the backstop, not the guard, that freed the loop.
        assert!(
            elapsed < Duration::from_secs(20),
            "the invoke backstop should fire near its 500 ms floor, took {elapsed:?}"
        );
    }
}

/// DIAGNOSTIC (`--ignored`): N concurrent FIRST (cold) serves of the SAME uncached component. If the
/// serve-path compile is single-flighted, exactly ONE cranelift compile runs (`cold_misses == 1`) and
/// the other N-1 share it; if not, all N compile (`cold_misses == N`) — the cold-gallery herd that,
/// with a ~1 MB component on 2 vCPU, stacks into a production ~112 s first reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "diagnostic: prints the cold-compile herd count"]
async fn cold_compile_herd_repro() {
    let engine = std::sync::Arc::new(HandlerEngine::new(Limits::default(), 64).expect("engine"));
    let n = 48usize;
    let start = std::time::Instant::now();
    let mut handles = Vec::new();
    for _ in 0..n {
        let e = engine.clone();
        handles.push(tokio::spawn(async move {
            e.serve("herd-component", HTTP_200, request(), no_caps())
                .await
                .map(|r| r.status().as_u16())
        }));
    }
    let mut ok = 0usize;
    for h in handles {
        if matches!(h.await, Ok(Ok(200))) {
            ok += 1;
        }
    }
    let wall = start.elapsed();
    let cold = engine.instance_stats().request.cold_misses;
    println!("\n==== cold_compile_herd_repro ====");
    println!("N={n} cold concurrent serves  ok={ok}  wall={wall:?}  cold_misses={cold}");
    println!("(single-flighted => cold_misses=1; herd => cold_misses=N={n})\n");
}

/// DIAGNOSTIC (`--ignored`): WARM-component concurrency scaling on a 2-vCPU-emulating runtime
/// (`worker_threads=2`). Reads a REAL component from `$BOATRAMP_REPRO_COMPONENT` (kept OUT of the repo
/// — point it at a scratchpad copy), warms it (compile+cache the `ProxyPre`), then fires N concurrent
/// WARM serves for N in {1,4,8,16,32,48}, printing per-serve wall-clock p50/p99/max + total.
///
/// This reproduces a production warm `/img` symptom with ZERO blob/sql/network: every serve is a pure
/// instantiate+run of the cached component. If per-serve balloons SUPER-linearly with N, the bottleneck
/// is instantiation CPU/memory of the large (~10 MB compiled) component under core starvation — and the
/// "7 s `binding_build_us`" is that dispatch-task PARK, misattributed by the `bindings_us - resolve_us`
/// wall-clock remainder (there is no I/O or lock in the blobstore binding build). A flat/linear curve
/// refutes the instantiation hypothesis. `$BOATRAMP_REPRO_CAP` overrides the engine concurrency cap
/// (default 64, the production `warm_capacity`); set it to ~cores to test the admission-gate fix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "diagnostic: warm large-component concurrency scaling (needs $BOATRAMP_REPRO_COMPONENT)"]
async fn warm_component_concurrency_repro() {
    let Ok(path) = std::env::var("BOATRAMP_REPRO_COMPONENT") else {
        eprintln!(
            "skip: set BOATRAMP_REPRO_COMPONENT=/path/to/component.wasm (and optionally BOATRAMP_REPRO_CAP)"
        );
        return;
    };
    let wasm = std::sync::Arc::new(std::fs::read(&path).expect("read component"));
    let cap: usize = std::env::var("BOATRAMP_REPRO_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    println!(
        "\n==== warm_component_concurrency_repro ({} KB wasm, workers=2, engine_cap={cap}) ====",
        wasm.len() / 1024
    );
    let engine = std::sync::Arc::new(HandlerEngine::new(Limits::default(), cap).expect("engine"));
    // Warm: compile + cache the ProxyPre and pay the first instantiate, so the burst is all-warm.
    let _ = engine.serve("repro", &wasm, request(), no_caps()).await;
    let cold0 = engine.instance_stats().request.cold_misses;

    for n in [1usize, 4, 8, 16, 32, 48] {
        let start = std::time::Instant::now();
        let mut handles = Vec::new();
        for _ in 0..n {
            let e = engine.clone();
            let w = wasm.clone();
            handles.push(tokio::spawn(async move {
                let t = std::time::Instant::now();
                let _ = e.serve("repro", w.as_slice(), request(), no_caps()).await;
                t.elapsed().as_secs_f64() * 1000.0
            }));
        }
        let mut ms = Vec::new();
        for h in handles {
            ms.push(h.await.unwrap());
        }
        let wall = start.elapsed().as_secs_f64() * 1000.0;
        ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p = |q: f64| ms[((ms.len() as f64 - 1.0) * q) as usize];
        println!(
            "N={n:>2}  wall={wall:8.1}ms  per_serve[p50={:8.1} p99={:8.1} max={:8.1}] ms  (per/N={:6.1})",
            p(0.5),
            p(0.99),
            p(1.0),
            wall / n as f64,
        );
    }
    let cold1 = engine.instance_stats().request.cold_misses;
    println!("cold_misses: start={cold0} end={cold1} (warm if unchanged across the bursts)\n");
}

// --- cold-start cap-req 09: AOT artifact round-trip + warm floor ----------------

/// Producer→consumer AOT round-trip: engine A serializes a compiled component; a FRESH
/// engine B (empty cache, as a new replica would be) HYDRATES the artifact and serves it
/// WITHOUT paying a cold compile. This is the portable-artifact invariant (test (b)).
#[tokio::test(flavor = "multi_thread")]
async fn aot_artifact_round_trips_and_skips_compile() {
    let producer = engine();
    let artifact = producer
        .precompile_and_serialize_request("http-200", HTTP_200)
        .expect("serialize artifact");
    assert!(!artifact.is_empty(), "a serialized artifact has bytes");

    // A fresh engine (a new replica) hydrates + serves with no cranelift compile.
    let consumer = engine();
    consumer
        .hydrate_request_artifact("http-200", &artifact)
        .expect("hydrate verified artifact");
    let response = consumer
        .serve("http-200", HTTP_200, request(), no_caps())
        .await
        .expect("hydrated component serves");
    assert_eq!(response.status(), 200);
    let snap = consumer.instance_stats();
    assert_eq!(
        snap.request.cold_misses, 0,
        "a hydrated artifact must skip the cold compile entirely"
    );
    assert_eq!(
        snap.request.warm_hits, 1,
        "the serve is a warm hit off the hydrated cache"
    );
}

/// The engine fingerprint is DETERMINISTIC across two engines built from the same config
/// (so a cluster peer addresses the same artifact), and never the zero sentinel.
#[tokio::test(flavor = "multi_thread")]
async fn artifact_fingerprint_is_stable_and_nonzero() {
    let a = engine();
    let b = engine();
    assert_eq!(
        a.artifact_fingerprint(),
        b.artifact_fingerprint(),
        "same engine config ⇒ same fingerprint (peers agree on the artifact key)"
    );
    assert_ne!(a.artifact_fingerprint(), [0u8; 32]);
}

/// Warm floor (test (c)): a PINNED component survives capacity pressure that would evict
/// it from a bare LRU. With a 1-slot cache + a 1-slot floor, pin `http-200`, churn the LRU
/// with a DIFFERENT component, and confirm `http-200` is still warm and serves as a warm
/// hit — never cold-recompiled.
#[tokio::test(flavor = "multi_thread")]
async fn warm_floor_pins_against_capacity_pressure() {
    let engine = HandlerEngine::new(Limits::default(), 1)
        .expect("engine")
        .with_keep_warm_max(1);
    engine
        .pin_request_component("http-200", HTTP_200)
        .expect("pin");
    assert!(engine.request_component_warm("http-200"), "pinned ⇒ warm");

    // Churn the single LRU slot with a DISTINCT cache key (same bytes, different hash) —
    // this would evict an UNPINNED http-200 from the 1-slot LRU.
    let churn = engine
        .serve("churn-a", HTTP_200, request(), no_caps())
        .await
        .expect("churn component serves");
    assert_eq!(churn.status(), 200);

    // The pin held: http-200 is still warm, and serving it is a warm hit (no cold compile).
    assert!(
        engine.request_component_warm("http-200"),
        "the pinned component survived the LRU churn"
    );
    let warm_before = engine.instance_stats().request.warm_hits;
    let response = engine
        .serve("http-200", HTTP_200, request(), no_caps())
        .await
        .expect("pinned component serves");
    assert_eq!(response.status(), 200);
    let snap = engine.instance_stats();
    assert_eq!(
        snap.request.warm_hits,
        warm_before + 1,
        "the pinned serve is a warm hit"
    );
    // Only the churn component ever cold-compiled on the serve path; the pin kept http-200
    // out of the cold path entirely.
    assert_eq!(
        snap.request.cold_misses, 1,
        "exactly the churn component compiled; the pinned one never cold-started"
    );
}

/// The HTTP lane's commit path for an invocation granted SQL: the guest produces its response
/// before it returns, and its transaction commits only after it returns. The lane holds the response
/// until that commit has run, so (a) a client never sees the response before its write is visible,
/// and (b) a commit that fails turns the handler's `200` into a `500` (and still logs at ERROR +
/// bumps the per-component `commit_failed` data-integrity metric).
#[cfg(feature = "sql")]
mod sql_commit_failure {
    use super::*;
    use async_trait::async_trait;
    use boatramp_core::sql::{SqlBackend, SqlError, SqlRows, SqlTransaction, SqlValue};

    /// The `examples/handlers/sql-counter` guest: opens the default db, inserts a row, and returns
    /// the running count as `200`. Prebuilt + committed so this runs without a wasm toolchain.
    const SQL_COUNTER: &[u8] = include_bytes!("fixtures/sql-counter.wasm");

    /// A SQL backend that serves the counter guest normally (so it responds `200`) but whose
    /// transaction FAILS to commit — modelling a backend that drops/errors at commit time.
    struct FailingCommitBackend;
    struct FailingCommitTx;

    #[async_trait]
    impl SqlBackend for FailingCommitBackend {
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            Ok(Box::new(FailingCommitTx))
        }
    }
    #[async_trait]
    impl SqlTransaction for FailingCommitTx {
        async fn query(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<SqlRows, SqlError> {
            // The guest's `SELECT count(*)` — one integer cell, so the handler responds 200.
            Ok(SqlRows {
                columns: vec!["count".into()],
                rows: vec![vec![SqlValue::Integer(1)]],
            })
        }
        async fn execute(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<u64, SqlError> {
            Ok(1)
        }
        async fn commit(self: Box<Self>) -> Result<(), SqlError> {
            Err(SqlError::Other("commit exploded".into()))
        }
        async fn rollback(self: Box<Self>) -> Result<(), SqlError> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http_lane_answers_500_when_the_commit_fails() {
        let engine = engine();
        let hash = "sql-counter-commitfail";
        let backend: Arc<dyn SqlBackend> = Arc::new(FailingCommitBackend);
        let granted = Bindings::new("blog").with_sql("", backend);
        let response = engine
            .serve(hash, SQL_COUNTER, request(), granted)
            .await
            .expect("the handler serves a response");
        // The handler answered 200, but its write was lost: the held response becomes a 500.
        assert_eq!(
            response.status(),
            500,
            "a failed commit must never be reported as the handler's success"
        );
        let _ = response.into_body().collect().await;
        // The finalize runs on the detached drive task; poll the metric until it lands.
        let mut failures = 0;
        for _ in 0..200 {
            failures = engine
                .instance_stats()
                .component_stats
                .iter()
                .find(|c| c.hash == hash)
                .map(|c| c.commit_failed)
                .unwrap_or(0);
            if failures > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            failures, 1,
            "the lost commit is recorded on the component's commit_failed metric"
        );
    }

    /// A backend that records whether its transaction was committed or rolled back.
    #[derive(Default)]
    struct RecordingBackend {
        committed: Arc<std::sync::atomic::AtomicBool>,
        rolled_back: Arc<std::sync::atomic::AtomicBool>,
    }
    struct RecordingTx {
        committed: Arc<std::sync::atomic::AtomicBool>,
        rolled_back: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait]
    impl SqlBackend for RecordingBackend {
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            Ok(Box::new(RecordingTx {
                committed: self.committed.clone(),
                rolled_back: self.rolled_back.clone(),
            }))
        }
    }
    #[async_trait]
    impl SqlTransaction for RecordingTx {
        async fn query(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<SqlRows, SqlError> {
            Ok(SqlRows {
                columns: vec![],
                rows: vec![],
            })
        }
        async fn execute(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<u64, SqlError> {
            Ok(0)
        }
        async fn commit(self: Box<Self>) -> Result<(), SqlError> {
            self.committed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn rollback(self: Box<Self>) -> Result<(), SqlError> {
            self.rolled_back
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// A guest granted SQL that answers `200` in full and THEN traps must be answered `500` —
    /// never the `200` it produced before trapping. (This guest writes nothing; the rollback of a
    /// real write is the next test.)
    #[tokio::test(flavor = "multi_thread")]
    async fn http_lane_answers_500_when_the_guest_traps_after_responding() {
        let engine = engine();
        let backend = RecordingBackend::default();
        let granted = Bindings::new("blog").with_sql("", Arc::new(backend));
        let response = engine
            .serve(
                "http-200-respond-then-trap",
                HTTP_200,
                request_path("/respond-then-panic"),
                granted,
            )
            .await
            .expect("the lane answers");
        assert_eq!(
            response.status(),
            500,
            "a guest that trapped after responding must not be reported as a success"
        );
        let _ = response.into_body().collect().await;
    }

    /// A guest WRITES through its SQL binding, answers `200` in full, then traps: the write must be
    /// rolled back (never committed) and the held response answered `500`.
    #[tokio::test(flavor = "multi_thread")]
    async fn http_lane_rolls_back_a_write_when_the_guest_traps_after_responding() {
        const SQL_RESPOND_TRAP: &[u8] = include_bytes!("fixtures/sql-respond-trap.wasm");
        let engine = engine();
        let backend = RecordingBackend::default();
        let committed = backend.committed.clone();
        let rolled_back = backend.rolled_back.clone();
        let granted = Bindings::new("blog").with_sql("", Arc::new(backend));
        let response = engine
            .serve("sql-respond-trap", SQL_RESPOND_TRAP, request(), granted)
            .await
            .expect("the lane answers");
        assert_eq!(response.status(), 500, "the held 200 becomes a 500");
        let _ = response.into_body().collect().await;
        // The finalize runs on the drive task, which the gate awaited before answering.
        assert!(
            rolled_back.load(std::sync::atomic::Ordering::SeqCst),
            "the trapped invocation's write is rolled back"
        );
        assert!(
            !committed.load(std::sync::atomic::Ordering::SeqCst),
            "and never committed"
        );
    }

    /// A backend whose commit takes a while, recording when it has landed.
    struct SlowCommitBackend {
        committed: Arc<std::sync::atomic::AtomicBool>,
    }
    struct SlowCommitTx {
        committed: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait]
    impl SqlBackend for SlowCommitBackend {
        async fn begin(&self) -> Result<Box<dyn SqlTransaction>, SqlError> {
            Ok(Box::new(SlowCommitTx {
                committed: self.committed.clone(),
            }))
        }
    }
    #[async_trait]
    impl SqlTransaction for SlowCommitTx {
        async fn query(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<SqlRows, SqlError> {
            Ok(SqlRows {
                columns: vec!["count".into()],
                rows: vec![vec![SqlValue::Integer(1)]],
            })
        }
        async fn execute(&mut self, _sql: &str, _p: &[SqlValue]) -> Result<u64, SqlError> {
            Ok(1)
        }
        async fn commit(self: Box<Self>) -> Result<(), SqlError> {
            // Long enough that a response handed back before the commit is caught every time.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            self.committed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn rollback(self: Box<Self>) -> Result<(), SqlError> {
            Ok(())
        }
    }

    /// Read-after-write: by the time `serve` hands back the response of an invocation that wrote
    /// SQL, its transaction has committed — a client can never see `201 Created` and then miss its
    /// own write on the next request (the race a nightly run caught as an intermittently missing
    /// order). Deterministic: the commit takes 300 ms, so an early hand-back is always observed.
    #[tokio::test(flavor = "multi_thread")]
    async fn http_lane_responds_only_after_the_commit_has_landed() {
        let engine = engine();
        let committed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let backend: Arc<dyn SqlBackend> = Arc::new(SlowCommitBackend {
            committed: committed.clone(),
        });
        let granted = Bindings::new("blog").with_sql("", backend);
        let response = engine
            .serve("sql-counter-slowcommit", SQL_COUNTER, request(), granted)
            .await
            .expect("the handler serves a response");
        assert!(
            committed.load(std::sync::atomic::Ordering::SeqCst),
            "the response was handed back before the invocation's SQL commit had run"
        );
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(
            !body.is_empty(),
            "the buffered body is passed through intact"
        );
    }
}
