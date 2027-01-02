//! Fugu between a fake engine and a fake backend.

use std::{
    convert::Infallible,
    future::Future,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use fugu::{
    Engines, Fugu,
    engine::Engine,
    log::Log,
    policy::{Policy, Profile},
    serve,
};
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Request, Response, StatusCode, body::Incoming, header::HeaderValue,
    server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};

pub async fn http<F, R>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> R + Clone + Send + 'static,
    R: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let handler = handler.clone();
            tokio::spawn(
                http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request| {
                            let answer = handler(request);
                            async move { Ok::<_, Infallible>(answer.await) }
                        }),
                    )
                    .with_upgrades(),
            );
        }
    });
    address
}

pub fn answer(status: u16, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = StatusCode::from_u16(status).unwrap();
    response
}

/// As CrowdSec answers with `crowdsec/fugu.yaml`.
pub const ENGINE_BLOCKS: &str = r#"{"action":"fugu:[{\"name\":\"native_rule:942100\",\"variables\":[\"ARGS.id\"]}]","http_status":403}"#;

#[derive(Default)]
pub struct Seen {
    calls: AtomicUsize,
    last: Mutex<Option<(HeaderMap, Bytes)>>,
}

impl Seen {
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn header(&self, name: &str) -> String {
        let last = self.last.lock().unwrap();
        let (headers, _) = last.as_ref().expect("no request arrived");
        headers.get(name).map_or("<none>".into(), |value| {
            String::from_utf8_lossy(value.as_bytes()).into_owned()
        })
    }

    pub fn body(&self) -> Bytes {
        self.last.lock().unwrap().as_ref().unwrap().1.clone()
    }

    pub async fn record(&self, request: Request<Incoming>) -> (HeaderMap, Bytes) {
        let (parts, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().unwrap() = Some((parts.headers.clone(), body.clone()));
        (parts.headers, body)
    }
}

#[derive(Clone, Default)]
pub struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub struct Bench {
    pub fugu: SocketAddr,
    pub handle: Arc<Fugu>,
    pub engine: Arc<Seen>,
    pub backend: Arc<Seen>,
    pub lines: Lines,
    pub stop: Option<oneshot::Sender<()>>,
}

/// The engine blocks "evil", stalls on "slow" and fails on "broken", in the URI or the body. At
/// `/strict` it also blocks "subtle" and is late with "late".
pub async fn engine(seen: Arc<Seen>) -> SocketAddr {
    http(move |request| {
        let seen = seen.clone();
        async move {
            let strict = request.uri().path() == "/strict";
            let (headers, body) = seen.record(request).await;
            let mut text = headers["x-crowdsec-appsec-uri"].as_bytes().to_vec();
            text.extend_from_slice(&body);
            let has = |word: &str| text.windows(word.len()).any(|w| w == word.as_bytes());
            if has("slow") {
                sleep(Duration::from_secs(2)).await;
            }
            if strict && has("late") {
                sleep(Duration::from_millis(200)).await;
            }
            match () {
                () if strict && has("subtle") => answer(403, ENGINE_BLOCKS),
                () if has("broken") => answer(500, ""),
                () if has("evil") => answer(403, ENGINE_BLOCKS),
                () => answer(200, r#"{"action":"allow","http_status":200}"#),
            }
        }
    })
    .await
}

/// Has the rules `one`, `two` and `slow`, which look for their name in the query. Like a virtual
/// patch, the first that matches ends the check, so nothing says that the next would match too.
pub async fn engine_with_rules(seen: Arc<Seen>) -> SocketAddr {
    http(move |request| {
        let seen = seen.clone();
        async move {
            let (headers, _) = seen.record(request).await;
            let uri = headers["x-crowdsec-appsec-uri"].to_str().unwrap();
            let query = uri.split_once('?').map_or("", |(_, query)| query);
            let excluded = headers
                .get("x-fugu-exclude")
                .map_or("", |names| names.to_str().unwrap());
            for rule in ["one", "slow", "two"] {
                let fields: Vec<String> = query
                    .split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .filter(|(_, value)| value.contains(rule))
                    .map(|(name, _)| format!("ARGS.{name}"))
                    .collect();
                if fields.is_empty() || excluded.split(',').any(|name| name == rule) {
                    continue;
                }
                if rule == "slow" {
                    sleep(Duration::from_secs(2)).await;
                }
                let rules = serde_json::json!([{"name": rule, "variables": fields}]);
                let action = format!("fugu:{rules}");
                let body = serde_json::json!({"action": action, "http_status": 403});
                return answer(403, body.to_string());
            }
            answer(200, r#"{"action":"allow","http_status":200}"#)
        }
    })
    .await
}

pub async fn backend(seen: Arc<Seen>) -> SocketAddr {
    http(move |mut request| {
        let seen = seen.clone();
        async move {
            if request.headers().contains_key("sec-websocket-key") {
                let upgrade = hyper::upgrade::on(&mut request);
                seen.record(request).await;
                tokio::spawn(async move {
                    let mut stream = TokioIo::new(upgrade.await.unwrap());
                    let mut buffer = [0; 64];
                    while let Ok(n @ 1..) = stream.read(&mut buffer).await {
                        stream.write_all(&buffer[..n]).await.unwrap();
                    }
                });
                let mut response = answer(101, "");
                let headers = response.headers_mut();
                headers.insert("connection", HeaderValue::from_static("Upgrade"));
                headers.insert("upgrade", HeaderValue::from_static("websocket"));
                return response;
            }
            let uri = request.uri().to_string();
            seen.record(request).await;
            answer(200, format!("backend saw {uri}"))
        }
    })
    .await
}

impl Bench {
    pub async fn new() -> Self {
        let seen = Arc::<Seen>::default();
        let address = engine(seen.clone()).await;
        Self::with_engine(seen, address).await
    }

    /// With the services `strict` and `strict-monitor` too.
    pub async fn with_strict() -> Self {
        let seen = Arc::<Seen>::default();
        let address = engine(seen.clone()).await;
        Self::start(seen, address, true).await
    }

    pub async fn with_engine(engine: Arc<Seen>, engine_address: SocketAddr) -> Self {
        Self::start(engine, engine_address, false).await
    }

    async fn start(engine: Arc<Seen>, engine_address: SocketAddr, strict: bool) -> Self {
        let backend_seen = Arc::<Seen>::default();
        let backend_address = backend(backend_seen.clone()).await;
        let mut policy: Policy = serde_json::from_str(
            &r#"{"revision": 7, "trusted_proxies": ["198.51.100.0/24"], "rules": [
                {"id": "01BAN", "action": "allow", "service": "ban", "any": [[{"field": "ip", "is": "in", "values": ["203.0.113.0/24"]}]]},
                {"id": "01OFFICE", "action": "allow", "service": "office", "any": [[{"field": "ip", "is": "in", "values": ["203.0.113.0/24"]}]]}],
            "services": {
                "block": {"backend": "http://B", "mode": "block"},
                "strict": {"backend": "http://B", "mode": "block", "profile": "strict"},
                "strict-monitor": {"backend": "http://B", "profile": "strict"},
                "strict-tried": {"backend": "http://B", "mode": "block", "ban": "4h", "try_strict_until": 4102444800,
                    "exclusions": [{"path": "/notes/*", "rule": "native_rule:942100"}]},
                "strict-tried-before": {"backend": "http://B", "mode": "block", "try_strict_until": 1600000000},
                "monitor": {"backend": "http://B"},
                "closed": {"backend": "http://B", "mode": "block", "fail_closed": true},
                "closed-monitor": {"backend": "http://B", "fail_closed": true},
                "notes": {"backend": "http://B", "mode": "block", "exclusions": [
                    {"path": "/notes/*", "rule": "native_rule:942100"},
                    {"path": "/notes/new", "rule": "crowdsecurity/some-rule"}]},
                "fields": {"backend": "http://B", "mode": "block", "exclusions": [
                    {"path": "/edit", "rule": "one", "field": "ARGS.text"},
                    {"path": "/edit", "rule": "two", "field": "ARGS.text"},
                    {"path": "/both", "rule": "whole"},
                    {"path": "/both", "rule": "one", "field": "ARGS.text"}]},
                "ban": {"backend": "http://B", "mode": "block", "ban": "4h"},
                "would-ban": {"backend": "http://B", "ban": "4h"},
                "off": {"backend": "http://B", "mode": "off"},
                "routed": {"mode": "block"},
                "office": {"backend": "http://B", "mode": "block"}
            }}"#
            .replace("//B", &format!("//{backend_address}")),
        )
        .unwrap();

        if !strict {
            policy
                .services
                .retain(|name, _| !name.starts_with("strict"));
        }

        let lines = Lines::default();
        let log = Arc::new(Log::new(lines.clone()));
        let ask = |profile, path| {
            Engine::new(
                profile,
                format!("http://{engine_address}/{path}").parse().unwrap(),
                HeaderValue::from_static("secret-key"),
                log.clone(),
            )
        };
        let engines = Engines {
            standard: ask(Profile::Standard, ""),
            strict: strict.then(|| Arc::new(ask(Profile::Strict, "strict"))),
        };
        let handle = Arc::new(Fugu::new(policy, engines, log).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fugu = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(serve(listener, handle.clone(), async {
            let _ = stopped.await;
        }));
        Self {
            fugu,
            handle,
            engine,
            backend: backend_seen,
            lines,
            stop: Some(stop),
        }
    }

    /// Sends the bytes as they are and returns the whole answer.
    pub async fn raw(&self, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(self.fugu).await.unwrap();
        // Fugu may refuse a request before it has read all of it.
        let _ = stream.write_all(request).await;
        let mut answer = Vec::new();
        let read = timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await;
        read.expect("no answer within 5 s").ok();
        String::from_utf8_lossy(&answer).into_owned()
    }

    pub async fn send(&self, service: &str, line: &str, headers: &str, body: &[u8]) -> String {
        let mut request = format!(
            "{line} HTTP/1.1\r\nHost: shop.test\r\nX-Fugu-Service: {service}\r\n\
             Connection: close\r\n{headers}\r\n"
        )
        .into_bytes();
        request.extend_from_slice(body);
        self.raw(&request).await
    }

    pub async fn get(&self, service: &str, path: &str) -> u16 {
        status(&self.send(service, &format!("GET {path}"), "", b"").await)
    }

    pub async fn post(&self, service: &str, body: &[u8]) -> u16 {
        let length = format!("Content-Length: {}\r\n", body.len());
        status(&self.send(service, "POST /form", &length, body).await)
    }

    pub async fn events(&self) -> String {
        sleep(Duration::from_millis(50)).await; // the writer has its own thread
        String::from_utf8(self.lines.0.lock().unwrap().clone()).unwrap()
    }
}

pub fn status(answer: &str) -> u16 {
    let code = answer.split(' ').nth(1);
    code.and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("not an HTTP answer: {answer:?}"))
}
