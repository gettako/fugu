use std::{sync::Arc, time::Duration};

use tokio::{net::TcpListener, task::JoinSet, time::sleep};

use crate::bench::{Bench, status};

#[tokio::test]
async fn an_allowed_request_reaches_the_backend_clean() {
    let bench = Bench::new().await;
    let headers = "X-Forwarded-For: 192.0.2.1\r\nX-Crowdsec-Appsec-Ip: 1.1.1.1\r\n\
                   X-Crowdsec-Appsec-Other: x\r\nCookie: a=b\r\n";
    let answer = bench
        .send("block", "GET /products?id=1", headers, b"")
        .await;

    assert_eq!(status(&answer), 200);
    assert!(answer.ends_with("backend saw /products?id=1"), "{answer}");
    assert_eq!(bench.backend.header("host"), "shop.test");
    assert_eq!(bench.backend.header("cookie"), "a=b");
    assert_eq!(bench.backend.header("x-forwarded-for"), "192.0.2.1");
    assert_eq!(bench.backend.header("x-fugu-service"), "<none>");
    assert_eq!(bench.backend.header("x-crowdsec-appsec-api-key"), "<none>");

    assert_eq!(bench.engine.header("x-crowdsec-appsec-ip"), "192.0.2.1");
    assert_eq!(
        bench.engine.header("x-crowdsec-appsec-uri"),
        "/products?id=1"
    );
    assert_eq!(bench.engine.header("x-crowdsec-appsec-verb"), "GET");
    assert_eq!(bench.engine.header("x-crowdsec-appsec-host"), "shop.test");
    assert_eq!(bench.engine.header("x-crowdsec-appsec-other"), "<none>");
    assert_eq!(bench.engine.header("x-fugu-service"), "<none>");
    assert_eq!(bench.events().await, "");
}

#[tokio::test]
async fn a_blocked_request_stops_at_fugu() {
    let bench = Bench::new().await;
    let headers = "Cookie: session=hunter2\r\nAuthorization: Bearer hunter2\r\n";
    let answer = bench
        .send("block", "GET /evil?token=hunter2", headers, b"")
        .await;

    assert_eq!(status(&answer), 403);
    assert_eq!(bench.backend.calls(), 0);
    let events = bench.events().await;
    let event: serde_json::Value = serde_json::from_str(events.trim()).unwrap();
    assert_eq!(event["action"], "blocked");
    assert_eq!(event["path"], "/evil");
    assert_eq!(
        event["rules"],
        serde_json::json!([{"name": "native_rule:942100", "variables": ["ARGS.id"]}])
    );
    assert_eq!(event["policy_revision"], 7);
    assert!(answer.contains(event["id"].as_str().unwrap()));
    assert!(!events.contains("hunter2"), "a secret was logged: {events}");
}

#[tokio::test]
async fn monitor_mode_only_reports() {
    let bench = Bench::new().await;
    assert_eq!(bench.get("monitor", "/evil").await, 200);
    assert_eq!(bench.get("monitor", "/slow").await, 200);
    assert_eq!(bench.get("monitor", "/broken").await, 200);
    let events = bench.events().await;
    for action in ["would_block", "engine_timeout", "engine_unavailable"] {
        assert!(events.contains(&format!("\"{action}\"")), "{events}");
    }
}

#[tokio::test]
async fn off_and_allowed_addresses_skip_the_engine() {
    let bench = Bench::new().await;
    assert_eq!(bench.get("off", "/evil").await, 200);
    let from = |ip| format!("X-Forwarded-For: {ip}\r\n");
    let answer = bench
        .send("office", "GET /evil", &from("203.0.113.9"), b"")
        .await;
    assert_eq!(status(&answer), 200);
    assert_eq!(bench.engine.calls(), 0);
    let answer = bench
        .send("office", "GET /evil", &from("192.0.2.9"), b"")
        .await;
    assert_eq!(status(&answer), 403);
}

#[tokio::test]
async fn exclusions_reach_the_engine_for_their_path_and_service_only() {
    let bench = Bench::new().await;
    let forged = "X-Fugu-Exclude: native_rule:1\r\n";
    for (service, path, expected) in [
        ("notes", "/notes/1?a=b", "native_rule:942100"),
        (
            "notes",
            "/notes/new",
            "native_rule:942100,crowdsecurity/some-rule",
        ),
        ("notes", "/login", "<none>"),
        ("notes", "/login?/notes/1", "<none>"),
        ("notes", "/notes/../login", "<none>"),
        ("block", "/notes/1", "<none>"),
    ] {
        bench
            .send(service, &format!("GET {path}"), forged, b"")
            .await;
        let sent = bench.engine.header("x-fugu-exclude");
        assert_eq!(sent, expected, "{service} {path}");
    }
}

/// A slow verdict must neither pass nor, however often it happens, open the circuit breaker.
#[tokio::test]
async fn a_timeout_is_not_a_way_in() {
    let bench = Bench::new().await;
    for _ in 0..5 {
        assert_eq!(bench.get("block", "/slow?evil").await, 503);
    }
    let other = "X-Forwarded-For: 192.0.2.9\r\n";
    let answer = bench.send("block", "GET /evil", other, b"").await;
    assert_eq!(status(&answer), 403);
    assert_eq!(bench.backend.calls(), 0);
    assert!(!bench.events().await.contains("engine_down"));
}

/// CrowdSec goes on with a request after Fugu stopped waiting. Without a limit they pile up there,
/// in its memory and ahead of everybody else.
#[tokio::test]
async fn slow_requests_do_not_pile_up_in_the_engine() {
    let bench = Arc::new(Bench::new().await);
    let flood = async |from: u8, count: usize| {
        let mut requests = JoinSet::new();
        for _ in 0..count {
            let bench = bench.clone();
            let header = format!("X-Forwarded-For: 192.0.2.{from}\r\n");
            requests.spawn(async move { bench.send("block", "GET /slow", &header, b"").await });
        }
        for answer in requests.join_all().await {
            assert_eq!(status(&answer), 503);
        }
    };
    flood(1, 20).await;
    assert_eq!(bench.engine.calls(), 3, "one visitor has more than a share");
    let other = "X-Forwarded-For: 192.0.2.200\r\n";
    let answer = bench.send("block", "GET /", other, b"").await;
    assert_eq!(status(&answer), 200, "another visitor has to wait");

    for visitor in 2..12 {
        flood(visitor, 3).await;
    }
    assert!(bench.engine.calls() <= 17, "{}", bench.engine.calls());

    sleep(Duration::from_millis(2100)).await;
    assert_eq!(bench.get("block", "/evil").await, 403, "a place was lost");
}

#[tokio::test]
async fn a_failing_engine_lets_requests_through_and_recovers() {
    let bench = Bench::new().await;
    for _ in 0..3 {
        assert_eq!(bench.get("block", "/broken").await, 200);
    }
    assert_eq!(bench.get("block", "/").await, 200);
    assert_eq!(bench.engine.calls(), 3, "the breaker did not open");

    sleep(Duration::from_millis(1100)).await;
    assert_eq!(bench.get("block", "/").await, 200);
    assert_eq!(bench.get("block", "/evil").await, 403);
    let events = bench.events().await;
    assert_eq!(events.matches("engine_unavailable").count(), 3);
    assert_eq!(events.matches("engine_down").count(), 1);
    assert!(
        events.contains(r#""action":"engine_up","count":1"#),
        "{events}"
    );
}

#[tokio::test]
async fn a_dead_engine_lets_requests_through() {
    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = gone.local_addr().unwrap();
    drop(gone);
    let bench = Bench::with_engine(Arc::default(), address).await;
    for _ in 0..10 {
        assert_eq!(bench.get("block", "/").await, 200);
    }
    assert!(bench.events().await.contains("engine_down"));
}

/// Failing closed is for services that must never answer an unchecked request.
#[tokio::test]
async fn a_service_that_fails_closed_refuses_while_the_engine_is_down() {
    let bench = Bench::new().await;
    for _ in 0..3 {
        assert_eq!(bench.get("closed", "/broken").await, 503);
    }
    let answer = bench.send("closed", "GET /", "", b"").await;
    assert_eq!(status(&answer), 503, "the open breaker let it through");
    assert!(answer.contains("retry-after"), "{answer}");
    assert!(!answer.contains("<code>"), "an id that is in no log");
    assert_eq!(bench.get("block", "/").await, 200, "another service");
    assert_eq!(bench.get("closed-monitor", "/").await, 200, "monitor mode");
    assert_eq!(bench.backend.calls(), 2);

    sleep(Duration::from_millis(1100)).await;
    assert_eq!(bench.get("closed", "/").await, 200);
    let events = bench.events().await;
    assert_eq!(events.matches("engine_unavailable_blocked").count(), 3);
}

/// Nothing answers at this address, not even with a refusal, as when a container is gone.
#[tokio::test]
async fn an_unreachable_engine_counts_as_down_and_not_as_slow() {
    let bench = Bench::with_engine(Arc::default(), "192.0.2.1:7422".parse().unwrap()).await;
    for _ in 0..5 {
        assert_eq!(bench.get("block", "/").await, 200);
    }
}
