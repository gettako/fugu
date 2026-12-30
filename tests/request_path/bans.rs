use std::time::Duration;

use tokio::time::sleep;

use crate::bench::{Bench, status};

/// Ten matches from one address, as one visitor sends them.
async fn attack(bench: &Bench, service: &str, from: &str) {
    for _ in 0..10 {
        bench
            .send(service, "GET /evil?token=hunter2", from, b"")
            .await;
    }
}

#[tokio::test]
async fn ten_attacks_ban_an_address_from_that_service_only() {
    let bench = Bench::new().await;
    let from = "X-Forwarded-For: 192.0.2.1\r\n";
    let get = async |service: &str, from: &str| {
        let answer = bench.send(service, "GET /", from, b"").await;
        (status(&answer), answer)
    };
    for _ in 0..9 {
        bench
            .send("ban", "GET /evil?token=hunter2", from, b"")
            .await;
    }
    assert_eq!(get("ban", from).await.0, 200, "nine are not enough");
    bench
        .send("ban", "GET /evil?token=hunter2", from, b"")
        .await;

    let calls = bench.engine.calls();
    let (code, page) = get("ban", from).await;
    assert_eq!(code, 403);
    assert_eq!(
        bench.engine.calls(),
        calls,
        "a banned request is not inspected"
    );
    let forged = "X-Forwarded-For: 192.0.2.99, 192.0.2.1\r\n";
    assert_eq!(get("ban", forged).await.0, 403);
    assert_eq!(get("block", from).await.0, 200, "another service");
    let other = "X-Forwarded-For: 192.0.2.2\r\n";
    assert_eq!(get("ban", other).await.0, 200, "another address");

    let events = bench.events().await;
    assert!(!events.contains("hunter2"), "a secret was logged: {events}");
    let events: Vec<serde_json::Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 11, "ten matches and one ban");
    assert_eq!(events[10]["action"], "banned");
    assert_eq!(events[10]["client_ip"], "192.0.2.1");
    assert_eq!(events[10]["detail"], "192.0.2.1 for 240 minutes");
    assert!(page.contains(events[10]["id"].as_str().unwrap()));
    assert!(page.contains("Your address is blocked for now"), "{page}");
    assert!(page.contains("Blocked until"), "{page}");
}

#[tokio::test]
async fn only_block_mode_and_visitors_are_banned() {
    let bench = Bench::new().await;
    let from = "X-Forwarded-For: 192.0.2.1\r\n";
    for service in ["would-ban", "block"] {
        attack(&bench, service, from).await;
        let answer = bench.send(service, "GET /", from, b"").await;
        assert_eq!(status(&answer), 200, "{service}");
    }
    // An allowed address, and a trusted proxy that named no visitor.
    for from in [
        "X-Forwarded-For: 203.0.113.5\r\n",
        "X-Forwarded-For: 198.51.100.5\r\n",
    ] {
        attack(&bench, "ban", from).await;
        let answer = bench.send("ban", "GET /", from, b"").await;
        assert_eq!(status(&answer), 200, "{from}");
    }
    let events = bench.events().await;
    assert_eq!(events.matches("\"would_ban\"").count(), 1, "{events}");
    assert_eq!(events.matches("\"banned\"").count(), 0, "{events}");
}

/// Otherwise a busy or broken engine would lock honest visitors out.
#[tokio::test]
async fn timeouts_and_engine_errors_do_not_count_towards_a_ban() {
    let bench = Bench::new().await;
    for _ in 0..10 {
        assert_eq!(bench.get("ban", "/broken").await, 200);
    }
    sleep(Duration::from_millis(1100)).await; // the circuit closes again
    assert_eq!(bench.get("ban", "/").await, 200);
    for _ in 0..10 {
        assert_eq!(bench.get("ban", "/slow").await, 503);
    }
    assert!(!bench.events().await.contains("banned"));
}

#[tokio::test]
async fn a_changed_ban_setting_lifts_the_bans() {
    let bench = Bench::new().await;
    let from = "X-Forwarded-For: 192.0.2.1\r\n";
    let backend = "http://127.0.0.1:1";
    let apply = |ban: &str| {
        let policy = format!(
            r#"{{"revision": 8, "services": {{
                "ban": {{"backend": "{backend}", "mode": "block"{ban}}}}}}}"#
        );
        bench.handle.apply(serde_json::from_str(&policy).unwrap())
    };
    attack(&bench, "ban", from).await;
    apply(r#", "ban": "4h""#).unwrap();
    let answer = bench.send("ban", "GET /", from, b"").await;
    assert_eq!(status(&answer), 403, "an unrelated change keeps the ban");
    apply("").unwrap();
    apply(r#", "ban": "4h""#).unwrap();
    let answer = bench.send("ban", "GET /", from, b"").await;
    assert_eq!(status(&answer), 502, "the ban is gone, the backend too");
}

#[tokio::test]
async fn the_policy_bans_and_lifts_an_address() {
    let bench = Bench::new().await;
    let v4 = "X-Forwarded-For: 192.0.2.1\r\n";
    let v6 = "X-Forwarded-For: 2001:db8::1\r\n";
    let get = async |service: &str, from: &str| {
        let answer = bench.send(service, "GET /", from, b"").await;
        (status(&answer), answer)
    };
    let apply = |more: &str| {
        let service = |name: &str, settings: &str| {
            format!(r#""{name}": {{"backend": "http://127.0.0.1:1", {settings}{more}}}"#)
        };
        let policy = format!(
            r#"{{"revision": 8, "trusted_proxies": ["192.0.2.200/32", "127.0.0.0/8"],
                "rules": [{{"id": "01ALLOW", "action": "allow", "service": "allow", "any": [[{{"field": "ip", "is": "in", "values": ["192.0.2.0/24"]}}]]}}],
                "services": {{{}, {}, {}, {}}}}}"#,
            service("ban", r#""mode": "block", "ban": "4h""#),
            service("block", r#""mode": "block""#),
            service("allow", r#""mode": "block""#),
            service("monitor", r#""mode": "monitor""#),
        );
        bench.handle.apply(serde_json::from_str(&policy).unwrap())
    };

    // By the policy alone, so also right after a start.
    let list = r#", "bans": [
        {"id": "01HAND", "address": "192.0.2.1", "until": 4102444800},
        {"id": "01SIX", "address": "2001:db8::", "until": 4102444800},
        {"id": "01PROXY", "address": "192.0.2.200", "until": 4102444800}]"#;
    apply(list).unwrap();
    let calls = bench.engine.calls();
    for service in ["ban", "block"] {
        let (code, page) = get(service, v4).await;
        assert_eq!(code, 403, "{service}");
        assert!(page.contains("01HAND"), "{page}");
        assert_eq!(get(service, v6).await.0, 403, "{service}");
    }
    assert_eq!(bench.engine.calls(), calls, "not inspected");
    let other = "X-Forwarded-For: 192.0.2.2\r\n";
    assert_eq!(get("block", other).await.0, 502, "another address");
    assert_eq!(get("monitor", v4).await.0, 502, "monitor refuses nobody");
    assert_eq!(get("allow", v4).await.0, 502, "allow comes first");
    let proxy = "X-Forwarded-For: 192.0.2.200\r\n";
    assert_eq!(get("block", proxy).await.0, 502, "a proxy is many visitors");
    apply("").unwrap();
    assert_eq!(get("block", v4).await.0, 502, "gone from the policy");

    // One that Fugu began.
    attack(&bench, "ban", v4).await;
    attack(&bench, "ban", other).await;
    let events = bench.events().await;
    let id = events
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|e| e["action"] == "banned" && e["client_ip"] == "192.0.2.1")
        .unwrap()["id"]
        .clone();
    apply(r#", "lifted": ["01OTHER"]"#).unwrap();
    assert_eq!(get("ban", v4).await.0, 403, "another ban was lifted");
    let lift = format!(r#", "lifted": [{id}]"#);
    apply(&lift).unwrap();
    assert_eq!(get("ban", v4).await.0, 502, "lifted");
    assert_eq!(get("ban", other).await.0, 403, "the other one stays");
    attack(&bench, "ban", v4).await;
    apply(&lift).unwrap();
    assert_eq!(
        get("ban", v4).await.0,
        403,
        "a new ban is not the lifted one"
    );
}

#[tokio::test]
async fn a_network_is_banned_from_all_services_and_the_first_rule_decides() {
    let bench = Bench::new().await;
    let from = |ip: &str| format!("X-Forwarded-For: {ip}\r\n");
    let get = async |service: &str, ip: &str| {
        let answer = bench.send(service, "GET /", &from(ip), b"").await;
        (status(&answer), answer)
    };
    let service = |name: &str, mode: &str| {
        format!(r#""{name}": {{"backend": "http://127.0.0.1:1", "mode": "{mode}"}}"#)
    };
    let policy = format!(
        r#"{{"revision": 8, "trusted_proxies": ["192.0.2.200/32", "127.0.0.0/8"],
            "rules": [
                {{"id": "01HOME", "action": "allow", "any": [[{{"field": "ip", "is": "in", "values": ["192.0.2.7/32"]}}]]}},
                {{"id": "01WATCH", "action": "watch", "any": [[{{"field": "ip", "is": "in", "values": ["192.0.2.8/32"]}}]]}},
                {{"id": "01NET", "action": "deny", "any": [[{{"field": "ip", "is": "in", "values": ["192.0.2.0/24"]}}]]}},
                {{"id": "01ENV", "action": "deny", "any": [[{{"field": "path", "is": "below", "values": ["/.env"]}}]]}}],
            "services": {{{}, {}, {}, {}}}}}"#,
        service("ban", "block"),
        service("block", "block"),
        service("monitor", "monitor"),
        service("off", "off"),
    );
    bench
        .handle
        .apply(serde_json::from_str(&policy).unwrap())
        .unwrap();

    for service in ["ban", "block"] {
        let (code, page) = get(service, "192.0.2.1").await;
        assert_eq!(code, 403, "{service}");
        assert!(page.contains("01NET") && !page.contains("Blocked until"));
        assert_eq!(get(service, "192.0.3.1").await.0, 502, "outside of it");
        assert_eq!(get(service, "192.0.2.200").await.0, 502, "a proxy");
    }
    assert_eq!(get("monitor", "192.0.2.1").await.0, 502);
    assert_eq!(get("off", "192.0.2.1").await.0, 502);

    // The later rules match this one too.
    let calls = bench.engine.calls();
    let answer = bench
        .send("block", "GET /.env", &from("192.0.2.7"), b"")
        .await;
    assert_eq!(status(&answer), 502, "allowed");
    assert_eq!(bench.engine.calls(), calls);
    // This one is let in too, but its attacks are reported.
    let attack = "GET /evil";
    let answer = bench.send("block", attack, &from("192.0.2.8"), b"").await;
    assert_eq!(status(&answer), 502, "watched");
    // Bans have no event, so only the counts tell that they work.
    let health = "GET /healthz HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    assert_eq!(status(&bench.raw(health.as_bytes()).await), 204);
    let events = bench.events().await;
    assert!(!events.contains("\"blocked\""), "{events}");
    assert_eq!(events.matches("\"would_block\"").count(), 1, "{events}");
    let counts = r#""action":"rule_matches","matches":{"01HOME":1,"01NET":3,"01WATCH":1}"#;
    assert!(events.contains(counts), "{events}");
}
