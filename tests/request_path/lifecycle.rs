use std::time::Duration;

use tokio::{net::TcpStream, time::sleep};

use crate::bench::{Bench, status};

#[tokio::test]
async fn a_policy_that_cannot_be_applied_changes_nothing() {
    let bench = Bench::new().await;
    for strict in [r#""profile":"strict""#, r#""try_strict_until":4102444800"#] {
        let policy =
            format!(r#"{{"revision":8,"services":{{"block":{{"backend":"http://a",{strict}}}}}}}"#);
        let policy = serde_json::from_str(&policy).unwrap();
        assert!(bench.handle.apply(policy).is_err(), "{strict}");
    }
    assert_eq!(bench.get("block", "/evil").await, 403);

    let empty = serde_json::from_str(r#"{"revision":9,"services":{}}"#).unwrap();
    bench.handle.apply(empty).unwrap();
    assert_eq!(bench.get("block", "/").await, 421);
}

#[tokio::test]
async fn stopping_fails_the_health_check_before_the_listener_closes() {
    let mut bench = Bench::new().await;
    bench.stop.take().unwrap().send(()).unwrap();
    sleep(Duration::from_millis(100)).await;
    let health = "GET /healthz HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    assert_eq!(status(&bench.raw(health.as_bytes()).await), 503);
    assert_eq!(bench.get("block", "/").await, 200);
    sleep(Duration::from_secs(4)).await;
    assert!(TcpStream::connect(bench.fugu).await.is_err());
}

#[tokio::test]
async fn a_missing_backend_gives_502() {
    let bench = Bench::new().await;
    let policy = r#"{"revision":8,"services":{"a":{"backend":"http://127.0.0.1:1"}}}"#;
    bench
        .handle
        .apply(serde_json::from_str(policy).unwrap())
        .unwrap();
    let json = "Accept: application/json\r\n";
    let answer = bench.send("a", "GET /", json, b"").await;
    assert_eq!(status(&answer), 502);
    assert!(answer.contains(r#""state":"unreachable""#), "{answer}");
    assert!(bench.events().await.contains("backend_error"));
}
