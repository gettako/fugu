use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinSet,
    time::sleep,
};

use crate::bench::{Bench, Seen, engine_with_rules, status};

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
    let headers =
        "User-Agent: sqlmap/1.9\r\nCookie: session=hunter2\r\nAuthorization: Bearer hunter2\r\n";
    let answer = bench
        .send("block", "GET /evil?id=1%27--&token=hunter2", headers, b"")
        .await;

    assert_eq!(status(&answer), 403);
    assert_eq!(bench.backend.calls(), 0);
    let events = bench.events().await;
    let event: serde_json::Value = serde_json::from_str(events.trim()).unwrap();
    assert_eq!(event["action"], "blocked");
    assert_eq!(event["path"], "/evil");
    assert_eq!(event["query"], "id=1%27--&token=***");
    assert_eq!(event["user_agent"], "sqlmap/1.9");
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
    assert_eq!(bench.get("monitor", "/slow?name=ana").await, 200);
    assert_eq!(bench.get("monitor", "/broken?name=ana").await, 200);
    let events = bench.events().await;
    assert!(!events.contains("ana"), "matched nothing: {events}");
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

#[tokio::test]
async fn a_rule_is_skipped_in_one_field_and_nowhere_else() {
    let seen = Arc::<Seen>::default();
    let address = engine_with_rules(seen.clone()).await;
    let bench = Bench::with_engine(seen, address).await;
    let many = format!("/edit?{}id=one", "text=one&".repeat(20));
    for (path, expected, calls) in [
        ("/edit?text=hello", 200, 1),
        ("/edit?text=one", 200, 2),
        ("/edit?text=one-two", 200, 3),
        // The same rule in another field, also behind many of the skipped one.
        ("/edit?text=one&id=one", 403, 1),
        ("/edit?Text=one", 403, 1),
        (many.as_str(), 403, 1),
        // A rule that the first answer says nothing about.
        ("/edit?text=one&id=two", 403, 2),
        ("/edit?id=two", 403, 1),
        ("/other?text=one", 403, 1),
        ("/both?text=one", 200, 2),
        // The second question has no more time than the first left.
        ("/edit?text=one&id=slow", 503, 2),
    ] {
        let before = bench.engine.calls();
        assert_eq!(bench.get("fields", path).await, expected, "{path}");
        assert_eq!(bench.engine.calls() - before, calls, "{path}");
        if path.starts_with("/both") {
            assert_eq!(bench.engine.header("x-fugu-exclude"), "whole,one");
        }
    }
    let events = bench.events().await;
    assert!(
        events.contains(r#""query":"text=one&id=two","#)
            && events.contains(r#"[{"name":"two","variables":["ARGS.id"]}]"#),
        "{events}"
    );
    assert_eq!(events.matches(r#""action":"blocked""#).count(), 6);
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

/// Sends the request three times at once. Nobody gets a verdict in time.
async fn flood(bench: &Arc<Bench>, service: &'static str, line: &str, more: &str, body: &str) {
    let mut requests = JoinSet::new();
    for _ in 0..3 {
        let bench = bench.clone();
        let (line, more, body) = (line.to_owned(), more.to_owned(), body.to_owned());
        requests.spawn(async move { bench.send(service, &line, &more, body.as_bytes()).await });
    }
    for answer in requests.join_all().await {
        assert_eq!(status(&answer), 503);
    }
}

fn from(visitor: usize) -> String {
    format!("X-Forwarded-For: 192.0.2.{visitor}\r\n")
}

/// CrowdSec goes on with a request after Fugu stopped waiting. Without a limit they pile up there,
/// in its memory and ahead of everybody else.
#[tokio::test]
async fn slow_requests_do_not_pile_up_in_the_engine() {
    let bench = Arc::new(Bench::new().await);
    for _ in 0..4 {
        flood(&bench, "block", "GET /slow", &from(1), "").await;
    }
    assert_eq!(bench.engine.calls(), 3, "one visitor has more than a share");
    let answer = bench.send("block", "GET /", &from(200), b"").await;
    assert_eq!(status(&answer), 200, "another visitor has to wait");

    for visitor in 2..8 {
        flood(&bench, "block", "GET /slow", &from(visitor), "").await;
    }
    assert_eq!(bench.engine.calls(), 9, "8 are slow and one was answered");

    sleep(Duration::from_millis(2100)).await;
    assert_eq!(bench.get("block", "/evil").await, 403, "a place was lost");
}

/// A request that gets its place late leaves the engine no time to answer. It would work for nobody.
#[tokio::test]
async fn a_request_that_waited_too_long_is_not_checked() {
    let bench = Arc::new(Bench::new().await);
    for visitor in 1..4 {
        flood(&bench, "block", "GET /slow", &from(visitor), "").await;
    }
    assert_eq!(bench.engine.calls(), 8);
    let started = Instant::now();
    let answer = bench.send("block", "GET /", &from(200), b"").await;
    let waited = started.elapsed();
    assert_eq!(status(&answer), 503);
    assert!(waited < Duration::from_millis(130), "{waited:?}");
    let answer = bench.send("monitor", "GET /", &from(200), b"").await;
    assert_eq!(status(&answer), 200, "monitor mode never refuses");
    assert_eq!(bench.engine.calls(), 8);
}

/// With the strict profile, each kilobyte that the rules read takes milliseconds.
#[tokio::test]
async fn large_requests_leave_places_for_the_others() {
    let long = "a".repeat(2048);
    for (line, more, body) in [
        (
            "POST /slow",
            format!("Content-Length: {}\r\n", long.len()),
            &*long,
        ),
        (&*format!("GET /slow?{long}"), String::new(), ""),
        ("GET /slow", format!("Cookie: {long}\r\n"), ""),
    ] {
        let bench = Arc::new(Bench::with_strict().await);
        for visitor in 1..5 {
            flood(&bench, "strict", line, &(from(visitor) + &more), body).await;
        }
        assert_eq!(bench.engine.calls(), 2, "{line:.12}");
        let answer = bench.send("strict", "GET /", &from(200), b"").await;
        assert_eq!(status(&answer), 200, "{line:.12} holds up a small request");

        // The standard rules are quick, so size does not matter there.
        flood(&bench, "block", line, &(from(9) + &more), body).await;
        assert_eq!(bench.engine.calls(), 6);
    }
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

/// Another engine takes over: the old one closes the connection a request was just sent on.
#[tokio::test]
async fn an_engine_that_hangs_up_is_asked_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = stream.read(&mut request).await;
            });
        }
    });
    let bench = Bench::with_engine(Arc::default(), address).await;
    for _ in 0..6 {
        assert_eq!(bench.get("block", "/evil").await, 403);
    }
    assert!(!bench.events().await.contains("engine_unavailable"));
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
    assert!(!answer.contains("Request ID"), "an id that is in no log");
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

/// A scanner sends the same attack again and again. Each repeat within seconds costs no engine check,
/// and is still refused, logged and counted (gettako/fugu#1).
#[tokio::test]
async fn a_repeated_attack_is_answered_from_the_last_verdict() {
    let bench = Bench::new().await;
    for _ in 0..3 {
        assert_eq!(bench.get("block", "/evil").await, 403);
    }
    assert_eq!(bench.engine.calls(), 1);
    let events = bench.events().await;
    let events: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 3);
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event["action"], "blocked");
        assert_eq!(event["rules"][0]["name"], "native_rule:942100");
        assert_eq!(event["engine_ms"].is_null(), i > 0, "{event}");
    }
    assert_eq!(bench.get("monitor", "/evil").await, 200);
    assert_eq!(bench.get("monitor", "/evil").await, 200);
    assert_eq!(bench.engine.calls(), 2, "another service asks for itself");
    assert_eq!(bench.events().await.matches("would_block").count(), 2);
}

/// Only the very same request gets the remembered verdict, and only a refusal is remembered.
#[tokio::test]
async fn only_the_same_refused_request_skips_the_engine() {
    let bench = Bench::new().await;
    let send = |line: &'static str, more: String, body: &'static [u8]| {
        let bench = &bench;
        async move { status(&bench.send("block", line, &more, body).await) }
    };
    assert_eq!(
        send("POST /evil", from(1) + "Content-Length: 1\r\n", b"a").await,
        403
    );
    assert_eq!(bench.engine.calls(), 1);
    for (line, more, body) in [
        (
            "POST /evil",
            from(2) + "Content-Length: 1\r\n",
            b"a" as &[u8],
        ),
        ("POST /evil", from(1) + "Content-Length: 1\r\n", b"b"),
        ("POST /evil?x", from(1) + "Content-Length: 1\r\n", b"a"),
        ("PUT /evil", from(1) + "Content-Length: 1\r\n", b"a"),
        (
            "POST /evil",
            from(1) + "Content-Length: 1\r\nX-A: 1\r\n",
            b"a",
        ),
    ] {
        let before = bench.engine.calls();
        assert_eq!(send(line, more.clone(), body).await, 403);
        assert_eq!(bench.engine.calls(), before + 1, "{line} {more:?} {body:?}");
    }
    assert_eq!(send("GET /", from(1), b"").await, 200);
    assert_eq!(send("GET /", from(1), b"").await, 200);
    assert_eq!(bench.backend.calls(), 2);
    assert_eq!(
        bench.engine.calls(),
        8,
        "an allowed request is asked about every time"
    );
}

#[tokio::test]
async fn a_new_policy_forgets_the_remembered_verdicts() {
    let bench = Bench::new().await;
    assert_eq!(bench.get("block", "/evil").await, 403);
    let policy = r#"{"revision": 8, "services": {
        "block": {"backend": "http://127.0.0.1:1", "mode": "block"}}}"#;
    bench
        .handle
        .apply(serde_json::from_str(policy).unwrap())
        .unwrap();
    assert_eq!(bench.get("block", "/evil").await, 403);
    assert_eq!(bench.engine.calls(), 2);
}

#[tokio::test]
async fn a_blocked_path_or_user_agent_stops_before_the_engine() {
    let bench = Bench::new().await;
    let backend = "http://127.0.0.1:1";
    let policy = format!(
        r#"{{"revision": 8, "rules": [
            {{"id": "01AGENT", "action": "deny", "service": "block", "any": [[{{"field": "user_agent", "is": "contains", "values": ["sqlmap"]}}]]}},
            {{"id": "01PATH", "action": "deny", "service": "block", "any": [[{{"field": "path", "is": "below", "values": ["/wp-admin"]}}]]}},
            {{"id": "01MON", "action": "deny", "service": "monitor", "any": [[{{"field": "path", "is": "below", "values": ["/wp-admin"]}}]]}}],
            "services": {{
            "block": {{"backend": "{backend}", "mode": "block", "ban": "4h"}},
            "monitor": {{"backend": "{backend}", "mode": "monitor"}},
            "ban": {{"backend": "{backend}", "mode": "block"}}}}}}"#
    );
    bench
        .handle
        .apply(serde_json::from_str(&policy).unwrap())
        .unwrap();
    let calls = bench.engine.calls();
    // More than start a ban. A crawler that follows old links is no attacker.
    for _ in 0..12 {
        let answer = bench
            .send("block", "POST /wp-admin/x?token=hunter2", "", b"abc")
            .await;
        assert_eq!(status(&answer), 403);
    }
    let agent = "User-Agent: SQLMap/1.9\r\n";
    let answer = bench.send("block", "GET /", agent, b"").await;
    assert_eq!(status(&answer), 403);
    assert_eq!(bench.get("monitor", "/wp-admin").await, 502, "passes");
    assert_eq!(bench.engine.calls(), calls, "the engine is not asked");
    assert_eq!(bench.get("block", "/").await, 502, "not banned");
    assert_eq!(bench.get("ban", "/wp-admin").await, 502, "another service");

    let events = bench.events().await;
    assert!(!events.contains("hunter2"), "{events}");
    let events: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &serde_json::Value| event["rules"].is_array())
        .collect();
    assert_eq!(events.len(), 14);
    assert_eq!(events[0]["action"], "blocked");
    assert_eq!(events[0]["status"], 403);
    assert_eq!(events[0]["query"], "token=***");
    assert_eq!(events[0]["rules"][0]["name"], "fugu:01PATH");
    assert_eq!(events[12]["rules"][0]["name"], "fugu:01AGENT");
    assert_eq!(events[12]["user_agent"], "SQLMap/1.9");
    assert_eq!(events[13]["action"], "would_block");
}

#[tokio::test]
async fn an_address_on_a_list_is_refused_unless_nobody_knows_it() {
    let bench = Bench::new().await;
    let policy = |list: &str| {
        let text = format!(
            r#"{{"revision": 8, "trusted_proxies": ["192.0.2.0/24"],
            "lists": {{"{list}": "AYDigdgM/wE"}},
            "rules": [{{"id": "01LIST", "action": "deny", "service": "block",
                "any": [[{{"field": "ip", "is": "list", "not": true, "values": ["home"]}}]]}}],
            "services": {{"block": {{"backend": "http://127.0.0.1:1", "mode": "block"}}}}}}"#
        );
        serde_json::from_str(&text).unwrap()
    };
    let missing = bench.handle.apply(policy("other")).unwrap_err();
    assert!(missing.contains("home"), "{missing}");
    bench.handle.apply(policy("home")).unwrap();
    for (ip, expected) in [
        ("203.0.113.7", 502),
        ("198.51.100.7", 403),
        ("192.0.2.1", 502),
    ] {
        let from = format!("X-Forwarded-For: {ip}\r\n");
        let answer = bench.send("block", "GET /", &from, b"").await;
        assert_eq!(status(&answer), expected, "{ip}");
    }
    assert!(!bench.events().await.contains("01LIST"));
}

#[tokio::test]
async fn trying_strict_only_writes_to_the_log() {
    let bench = Bench::with_strict().await;
    let agent = "User-Agent: Mozilla/5.0\r\n";
    // More than the ten in a minute that a ban takes.
    for _ in 0..12 {
        let answer = bench
            .send("strict-tried", "GET /subtle?q=a&token=hunter2", agent, b"")
            .await;
        assert_eq!(status(&answer), 200);
    }
    assert_eq!(bench.get("strict-tried", "/evil").await, 403, "standard");
    assert_eq!(bench.get("strict-tried", "/fine").await, 200);
    assert_eq!(bench.get("strict-tried", "/broken").await, 200);
    sleep(Duration::from_millis(100)).await;

    let events = bench.events().await;
    let lines: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let of = |action: &str| lines.iter().filter(|l| l["action"] == action).count();
    assert_eq!(of("strict_would_block"), 12, "{events}");
    assert_eq!(of("blocked"), 1, "{events}");
    assert_eq!(of("banned"), 0, "{events}");
    let event = lines
        .iter()
        .find(|l| l["action"] == "strict_would_block")
        .unwrap();
    assert_eq!(event["path"], "/subtle");
    assert_eq!(event["query"], "q=a&token=***");
    assert_eq!(event["user_agent"], "Mozilla/5.0");
    assert_eq!(event["rules"][0]["name"], "native_rule:942100");
    assert!(event.get("status").is_none());
}

#[tokio::test]
async fn trying_strict_does_not_keep_a_visitor_waiting() {
    let bench = Bench::with_strict().await;
    let started = Instant::now();
    assert_eq!(bench.get("strict-tried", "/late").await, 200);
    assert!(started.elapsed() < Duration::from_millis(150));
    sleep(Duration::from_millis(300)).await;
    let events = bench.events().await;
    assert!(events.contains(r#""action":"strict_timeout""#), "{events}");
}

#[tokio::test]
async fn trying_strict_takes_exclusions_and_ends() {
    let bench = Bench::with_strict().await;
    assert_eq!(bench.get("strict-tried", "/notes/subtle").await, 200);
    sleep(Duration::from_millis(50)).await;
    assert_eq!(bench.engine.calls(), 2);
    let sent = bench.engine.header("x-fugu-exclude");
    assert_eq!(sent, "native_rule:942100");

    assert_eq!(bench.get("strict-tried-before", "/subtle").await, 200);
    sleep(Duration::from_millis(50)).await;
    assert_eq!(bench.engine.calls(), 3, "only the standard profile");
}

#[tokio::test]
async fn trying_strict_reports_long_text_without_a_check() {
    let bench = Bench::with_strict().await;
    let body = vec![b'a'; fugu::TEXT_LIMIT + 1];
    let headers = format!(
        "Content-Length: {}\r\nContent-Type: application/json\r\n",
        body.len()
    );
    let answer = bench
        .send("strict-tried", "POST /form", &headers, &body)
        .await;
    assert_eq!(status(&answer), 200);
    assert_eq!(bench.backend.body().len(), body.len());
    assert_eq!(bench.engine.calls(), 1, "only the standard profile");
    let events = bench.events().await;
    assert!(
        events.contains(r#""action":"strict_body_too_large""#),
        "{events}"
    );
}
