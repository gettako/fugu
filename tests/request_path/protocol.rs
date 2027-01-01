use std::sync::Arc;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::bench::{Bench, Seen, backend, status};

#[tokio::test]
async fn an_upgrade_header_does_not_hide_the_body() {
    let bench = Bench::new().await;
    let headers = "Upgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 4\r\n";
    let answer = bench.send("block", "POST /", headers, b"evil").await;
    assert_eq!(status(&answer), 403);
}

#[tokio::test]
async fn only_websocket_upgrades_pass() {
    let bench = Bench::new().await;
    let headers = "Upgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAA\r\n";
    let answer = bench.send("block", "GET /", headers, b"").await;
    assert_eq!(status(&answer), 200);
    for name in ["upgrade", "http2-settings", "connection"] {
        assert_eq!(bench.backend.header(name), "<none>", "{name}");
    }
}

#[tokio::test]
async fn websockets_are_tunnelled_after_the_verdict() {
    let bench = Bench::new().await;
    let handshake = |path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: shop.test\r\nX-Fugu-Service: block\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\n\r\n"
        )
    };
    let mut buffer = [0; 1024];

    let mut stream = TcpStream::connect(bench.fugu).await.unwrap();
    stream
        .write_all(handshake("/chat").as_bytes())
        .await
        .unwrap();
    let n = stream.read(&mut buffer).await.unwrap();
    assert!(buffer[..n].starts_with(b"HTTP/1.1 101"));
    for message in [b"halo", b"fugu"] {
        stream.write_all(message).await.unwrap();
        stream.read_exact(&mut buffer[..4]).await.unwrap();
        assert_eq!(&buffer[..4], message);
    }

    let mut stream = TcpStream::connect(bench.fugu).await.unwrap();
    stream
        .write_all(handshake("/evil").as_bytes())
        .await
        .unwrap();
    let n = stream.read(&mut buffer).await.unwrap();
    assert!(buffer[..n].starts_with(b"HTTP/1.1 403"));
    assert_eq!(bench.backend.calls(), 1);
}

#[tokio::test]
async fn the_client_address_cannot_be_forged() {
    let bench = Bench::new().await;
    for (forwarded, expected) in [
        ("X-Forwarded-For: 1.1.1.1, 192.0.2.5\r\n", "192.0.2.5"),
        (
            "X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 192.0.2.5\r\n",
            "192.0.2.5",
        ),
        (
            "X-Forwarded-For: 1.1.1.1, 192.0.2.5, 198.51.100.7\r\n",
            "192.0.2.5",
        ),
        ("X-Forwarded-For: junk, 198.51.100.7\r\n", "198.51.100.7"),
        ("X-Forwarded-For: ::ffff:192.0.2.5\r\n", "192.0.2.5"),
        ("X-Forwarded-For: 1.1.1.1, junk\r\n", "127.0.0.1"),
        ("", "127.0.0.1"),
    ] {
        bench.send("block", "GET /", forwarded, b"").await;
        let seen = bench.engine.header("x-crowdsec-appsec-ip");
        assert_eq!(seen, expected, "{forwarded}");
    }
}

#[tokio::test]
async fn the_engine_sees_the_path_the_backend_gets() {
    let bench = Bench::new().await;
    for path in ["/caf\u{e9}?evil", "/a/%2e%2e/evil", "//evil"] {
        let code = bench.get("block", path).await;
        assert!([400, 403].contains(&code), "{path} gave {code}");
    }
    let answer = bench
        .send("block", "GET http://other.test/evil", "", b"")
        .await;
    assert_eq!(status(&answer), 403);
    assert_eq!(
        status(&bench.send("block", "OPTIONS *", "", b"").await),
        400
    );
    assert_eq!(bench.backend.calls(), 0);
}

#[tokio::test]
async fn a_request_must_name_one_known_service() {
    let bench = Bench::new().await;
    assert_eq!(bench.get("unknown", "/").await, 421);
    for request in [
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-Fugu-Service: off\r\nX-Fugu-Service: block\r\n\r\n",
    ] {
        assert_eq!(status(&bench.raw(request.as_bytes()).await), 421);
    }
    assert_eq!(bench.backend.calls(), 0);
}

#[tokio::test]
async fn a_route_can_name_the_backends() {
    let bench = Bench::new().await;
    let (one, two) = (Arc::<Seen>::default(), Arc::<Seen>::default());
    let (a, b) = (backend(one.clone()).await, backend(two.clone()).await);
    let route = format!("X-Fugu-Backend: http://{a} http://{b}\r\n");
    for _ in 0..4 {
        let answer = bench.send("routed", "GET /x", &route, b"").await;
        assert!(answer.ends_with("backend saw /x"), "{answer}");
    }
    assert_eq!((one.calls(), two.calls()), (2, 2));
    assert_eq!(one.header("x-fugu-backend"), "<none>");
    assert_eq!(bench.engine.header("x-fugu-backend"), "<none>");

    let answer = bench.send("routed", "GET /evil", &route, b"").await;
    assert_eq!(status(&answer), 403);
}

/// A backend outside Tako often serves many names, and does not know the one the visitor used.
#[tokio::test]
async fn a_route_can_name_the_host_for_the_backend() {
    let bench = Bench::new().await;
    let seen = Arc::<Seen>::default();
    let address = backend(seen.clone()).await;
    let route = format!("X-Fugu-Backend: host=panel.test:8080 http://{address}\r\n");
    let answer = bench.send("routed", "GET /x", &route, b"").await;
    assert_eq!(status(&answer), 200);
    assert_eq!(seen.header("host"), "panel.test:8080");
    assert_eq!(
        bench.engine.header("x-crowdsec-appsec-host"),
        "shop.test",
        "the check sees what the visitor sent"
    );

    // The name needs no DNS when the route gives its address.
    let port = address.port();
    let route =
        format!("X-Fugu-Backend: host=panel.test:{port} http://127.0.0.1@panel.test:{port}\r\n");
    let answer = bench.send("routed", "GET /x", &route, b"").await;
    assert_eq!(status(&answer), 200);
    assert_eq!(seen.header("host"), format!("panel.test:{port}"));

    // Without TLS on the other side, nothing may go out in the clear.
    let route = format!("X-Fugu-Backend: https://{address}\r\n");
    let answer = bench.send("routed", "GET /x", &route, b"").await;
    assert_eq!((status(&answer), seen.calls()), (502, 2));
}

#[tokio::test]
async fn a_backend_in_the_policy_cannot_be_overruled() {
    let bench = Bench::new().await;
    let other = Arc::<Seen>::default();
    let route = format!(
        "X-Fugu-Backend: http://{}\r\n",
        backend(other.clone()).await
    );
    let answer = bench.send("block", "GET /", &route, b"").await;
    assert_eq!(status(&answer), 200);
    assert_eq!((bench.backend.calls(), other.calls()), (1, 0));
}

#[tokio::test]
async fn a_route_with_a_wrong_backend_is_refused() {
    let bench = Bench::new().await;
    for route in [
        "",
        "X-Fugu-Backend: \r\n",
        "X-Fugu-Backend: ftp://a\r\n",
        "X-Fugu-Backend: http://a/path\r\n",
        "X-Fugu-Backend: http://name@a\r\n",
        "X-Fugu-Backend: host=a\r\n",
        "X-Fugu-Backend: host=a/b http://127.0.0.1:1\r\n",
        "X-Fugu-Backend: host= http://127.0.0.1:1\r\n",
        "X-Fugu-Backend: http://127.0.0.1:1 host=a\r\n",
        "X-Fugu-Backend: http://127.0.0.1:1 nonsense/\r\n",
        "X-Fugu-Backend: http://a\r\nX-Fugu-Backend: http://b\r\n",
    ] {
        let answer = bench.send("routed", "GET /", route, b"").await;
        assert_eq!(status(&answer), 421, "{route:?}");
    }
    assert!(
        bench
            .events()
            .await
            .contains("routed: no backend in the route")
    );
}

/// Fugu's own health check must not hide a backend's `/healthz`.
#[tokio::test]
async fn health_answers_only_without_a_service() {
    let bench = Bench::new().await;
    let health = "GET /healthz HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    assert_eq!(status(&bench.raw(health.as_bytes()).await), 204);
    let answer = bench.send("block", "GET /healthz", "", b"").await;
    assert!(answer.ends_with("backend saw /healthz"), "{answer}");
}
