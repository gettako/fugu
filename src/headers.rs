//! What the headers of a request say, and which of them go on to the backend.

use std::net::IpAddr;

use hyper::{
    HeaderMap, Request, Version,
    body::Body,
    header::{self, HeaderName, HeaderValue},
};

use crate::policy::{self, Policy};

/// Walks `X-Forwarded-For` from the end Traefik wrote, past trusted proxies only. Everything
/// further left is whatever the visitor claims.
pub fn client_ip(headers: &HeaderMap, peer: IpAddr, policy: &Policy) -> IpAddr {
    let mut client = peer;
    for line in headers.get_all("x-forwarded-for").iter().rev() {
        for entry in line.to_str().unwrap_or_default().rsplit(',') {
            let Ok(ip) = entry.trim().parse::<IpAddr>() else {
                return client;
            };
            client = ip.to_canonical();
            if !policy::contains(&policy.trusted_proxies, client) {
                return client;
            }
        }
    }
    client
}

/// Whether the body is text, a form, JSON or XML, which the engine reads word by word. It is lenient,
/// because the engine is: it takes `application/json-like` for JSON too.
pub fn is_text(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONTENT_TYPE).iter().any(|value| {
        let value = value.as_bytes().to_ascii_lowercase();
        let has = |word: &[u8]| value.windows(word.len()).any(|part| part == word);
        // The boundary of an upload may hold any word.
        !value.trim_ascii_start().starts_with(b"multipart/")
            && [&b"text/"[..], b"urlencoded", b"json", b"xml"]
                .into_iter()
                .any(has)
    })
}

/// WebSocket is the only upgrade that passes. Others, `h2c` above all, would open a tunnel for
/// more requests that nobody inspects.
pub fn is_websocket(headers: &HeaderMap) -> bool {
    let mut upgrades = headers.get_all(header::UPGRADE).iter();
    let websocket = upgrades
        .next()
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"));
    websocket && upgrades.next().is_none() && connection_tokens(headers).any(|t| t == "upgrade")
}

pub fn ask_for_websocket(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

fn connection_tokens(headers: &HeaderMap) -> impl Iterator<Item = String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
}

pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = connection_tokens(headers)
        .filter_map(|token| token.parse().ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "expect", // hyper has already answered it
        "http2-settings",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// States the length of the body anew, so the backend cannot read it differently.
pub fn frame(request: &mut Request<impl Body>) {
    let length = request.body().size_hint().exact();
    let headers = request.headers_mut();
    match length {
        Some(0) => {}
        Some(length) => {
            headers.insert(header::CONTENT_LENGTH, length.into());
        }
        None => {
            headers.remove(header::CONTENT_LENGTH);
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }
    }
    *request.version_mut() = Version::HTTP_11;
}
