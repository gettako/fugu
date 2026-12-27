use std::time::Duration;

use fugu::{BODY_LIMIT, TEXT_LIMIT};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

use crate::bench::{Bench, status};

/// Closing on a sender that is still busy makes Traefik report a 502 instead of the refusal.
#[tokio::test]
async fn a_refused_upload_can_be_sent_to_its_end() {
    const LENGTH: usize = 20_000_000;
    let bench = Bench::new().await;
    let mut stream = TcpStream::connect(bench.fugu).await.unwrap();
    let head = format!(
        "POST /evil HTTP/1.1\r\nHost: shop.test\r\nX-Fugu-Service: block\r\n\
         Content-Length: {LENGTH}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let first = vec![b'a'; BODY_LIMIT * 2];
    stream.write_all(&first).await.unwrap();

    let mut buffer = [0; 4096];
    let n = stream.read(&mut buffer).await.unwrap();
    assert!(buffer[..n].starts_with(b"HTTP/1.1 403"));
    let rest = vec![b'a'; LENGTH - first.len()];
    stream.write_all(&rest).await.expect("Fugu hung up");
}

#[tokio::test]
async fn a_body_is_inspected_up_to_the_limit_and_arrives_whole() {
    let bench = Bench::new().await;
    let mut body = vec![b'a'; BODY_LIMIT];
    body[BODY_LIMIT - 4..].copy_from_slice(b"evil");
    assert_eq!(bench.post("block", &body).await, 403);
    assert_eq!(bench.backend.calls(), 0);

    body.fill(b'a');
    assert_eq!(bench.post("block", &body).await, 200);
    assert_eq!(bench.events().await.matches("body_truncated\"").count(), 1);

    let long: Vec<u8> = (0..BODY_LIMIT * 5).map(|i| i as u8).collect();
    assert_eq!(bench.post("block", &long).await, 200);
    assert_eq!(bench.engine.body(), long[..BODY_LIMIT]);
    assert!(bench.backend.body() == long, "the body changed on the way");
    assert_eq!(
        bench.backend.header("content-length"),
        long.len().to_string()
    );
    assert!(
        bench
            .events()
            .await
            .contains(r#""action":"body_truncated""#)
    );
}

#[tokio::test]
async fn long_text_is_refused_with_the_strict_profile() {
    let bench = Bench::with_strict().await;
    let send = async |service: &str, kind: &str, length: usize| {
        let headers = format!("Content-Length: {length}\r\nContent-Type: {kind}\r\n");
        let body = vec![b'a'; length];
        bench.send(service, "POST /form", &headers, &body).await
    };
    const FORM: &str = "application/x-www-form-urlencoded";
    assert_eq!(status(&send("strict", FORM, TEXT_LIMIT).await), 200);
    assert_eq!(bench.engine.body().len(), TEXT_LIMIT);
    let asked = bench.engine.calls();
    for kind in [
        FORM,
        "Application/JSON; charset=utf-8",
        "application/vnd.api+json",
        "text/plain",
        "application/soap+xml",
        "image/png\r\nContent-Type: application/json",
    ] {
        let answer = send("strict", kind, TEXT_LIMIT + 1).await;
        assert_eq!(status(&answer), 413, "{kind}");
        assert!(answer.contains("too large"), "{answer}");
    }
    let chunk = format!("{:x}\r\n{}\r\n0\r\n\r\n", 40_000, "a".repeat(40_000));
    let headers = format!("Transfer-Encoding: chunked\r\nContent-Type: {FORM}\r\n");
    let answer = bench
        .send("strict", "POST /", &headers, chunk.as_bytes())
        .await;
    assert_eq!(status(&answer), 413, "chunked");
    assert_eq!(bench.engine.calls(), asked, "the engine was asked");
    assert_eq!(bench.backend.calls(), 1);

    let upload = "multipart/form-data; boundary=text/json";
    assert_eq!(status(&send("strict", upload, BODY_LIMIT).await), 200);
    assert_eq!(bench.engine.body().len(), BODY_LIMIT);
    assert_eq!(status(&send("block", FORM, BODY_LIMIT).await), 200);
    assert_eq!(bench.engine.body().len(), BODY_LIMIT, "standard");

    assert_eq!(
        status(&send("strict-monitor", FORM, 100_000).await),
        200,
        "monitor mode"
    );
    assert_eq!(bench.backend.body().len(), 100_000);
    let events = bench.events().await;
    let count = |action: &str| events.matches(&format!(r#""action":"{action}""#)).count();
    assert_eq!(count("body_too_large_blocked"), 7);
    assert_eq!(count("body_too_large"), 1);
}

/// Unfinished uploads are cheap to send and cost memory for as long as they last.
#[tokio::test]
async fn one_visitor_cannot_take_the_memory_from_others() {
    let bench = Bench::new().await;
    let upload = async |service: &str, from: u8| {
        let mut stream = TcpStream::connect(bench.fugu).await.unwrap();
        let head = format!(
            "POST /form HTTP/1.1\r\nHost: shop.test\r\nX-Fugu-Service: {service}\r\n\
             X-Forwarded-For: 192.0.2.{from}\r\nConnection: close\r\n\
             Content-Length: {BODY_LIMIT}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let most = vec![b'a'; BODY_LIMIT - 1];
        stream.write_all(&most).await.unwrap();
        stream
    };
    let finish = async |mut stream: TcpStream| {
        // It may have been refused already.
        let _ = stream.write_all(b"a").await;
        let mut answer = Vec::new();
        let read = timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await;
        read.expect("no answer within 5 s").ok();
        status(&String::from_utf8_lossy(&answer))
    };
    let mut open = Vec::new();
    for _ in 0..80 {
        open.push(upload("block", 1).await);
    }
    sleep(Duration::from_millis(300)).await;

    assert_eq!(
        finish(upload("block", 1).await).await,
        503,
        "over the limit"
    );
    assert_eq!(
        finish(upload("block", 2).await).await,
        200,
        "another visitor"
    );
    assert_eq!(
        finish(upload("monitor", 1).await).await,
        200,
        "monitor mode"
    );
    assert_eq!(finish(upload("off", 1).await).await, 200, "nothing is held");
    assert_eq!(bench.backend.body().len(), BODY_LIMIT);
    let get = bench.send("block", "GET /", "X-Forwarded-For: 192.0.2.1\r\n", b"");
    assert_eq!(status(&get.await), 200, "no body");

    let events = bench.events().await;
    assert!(
        events.contains(r#""action":"memory_full_blocked""#),
        "{events}"
    );
    assert!(
        events.contains(r#""action":"memory_full","service":"monitor""#),
        "{events}"
    );

    drop(open);
    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        finish(upload("block", 1).await).await,
        200,
        "memory is back"
    );
}

#[tokio::test]
async fn a_chunked_body_is_inspected_and_arrives_whole() {
    let bench = Bench::new().await;
    let chunked = |parts: &[&[u8]]| {
        let mut body = Vec::new();
        for part in parts {
            body.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            body.extend_from_slice(part);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");
        body
    };
    let headers = "Transfer-Encoding: chunked\r\n";
    let answer = bench
        .send("block", "POST /", headers, &chunked(&[b"ev", b"il"]))
        .await;
    assert_eq!(status(&answer), 403);

    let part = vec![b'x'; 50_000];
    for method in ["POST", "GET"] {
        let answer = bench
            .send(
                "block",
                &format!("{method} /"),
                headers,
                &chunked(&[part.as_slice(); 6]),
            )
            .await;
        assert_eq!(status(&answer), 200);
        assert_eq!(bench.backend.body().len(), 300_000, "{method}");
    }
}

/// With both framing headers the body is chunked, for the engine and the backend alike.
#[tokio::test]
async fn ambiguous_framing_cannot_hide_a_request() {
    let bench = Bench::new().await;
    let answer = bench
        .send(
            "block",
            "POST /",
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
            b"4\r\nevil\r\n0\r\n\r\n",
        )
        .await;
    assert!([400, 403].contains(&status(&answer)), "{answer}");
    let answer = bench
        .send(
            "block",
            "POST /",
            "Content-Length: 4\r\nContent-Length: 9\r\n",
            b"goodevil!",
        )
        .await;
    assert_eq!(status(&answer), 400);
    assert_eq!(bench.backend.calls(), 0);
}
