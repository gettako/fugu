//! JSON lines on stdout, written by a thread of their own so a slow reader cannot stall requests.

use std::{
    collections::BTreeMap,
    io::Write,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{SyncSender, sync_channel},
    },
    thread,
};

use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{rules::Rule, took::Times};

const QUEUE: usize = 1024;

/// One line. It must never hold a body, a cookie or an auth header.
#[derive(Default, Serialize)]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub ts: String,
    pub action: &'static str,
    #[serde(flatten)]
    pub request: Option<RequestInfo>,
    /// Only of a request that matched a rule, and as `shown` makes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Goes with the query. It tells a browser from a scanner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// The two of `checks`, which is about many requests and names none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub took_ms: Option<Times>,
    /// Of `rule_matches`: how many requests each rule of the operator decided, by its id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches: Option<BTreeMap<String, u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Serialize)]
pub struct RequestInfo {
    pub service: String,
    pub policy_revision: u64,
    pub client_ip: IpAddr,
    pub method: String,
    pub host: String,
    pub path: String,
    pub body_inspected_bytes: usize,
    pub body_truncated: bool,
}

const MAX_QUERY: usize = 2048;
pub const MAX_USER_AGENT: usize = 512;

/// A query as the log may hold it: without the values of parameters that look like credentials, and
/// not endless.
pub fn shown(query: &str) -> String {
    let mut out = String::new();
    for (i, pair) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((name, _)) if is_credential(name) => {
                out.push_str(name);
                out.push_str("=***");
            }
            _ => out.push_str(pair),
        }
        if out.len() > MAX_QUERY {
            return cut(out, MAX_QUERY);
        }
    }
    out
}

pub fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        text.truncate(text.floor_char_boundary(max));
        text.push('…');
    }
    text
}

fn is_credential(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let name = name.replace("%5f", "_").replace("%2d", "-");
    matches!(
        name.as_str(),
        "auth" | "code" | "key" | "otp" | "pin" | "sid" | "sig" | "state"
    ) || [
        "passw",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "session",
        "signature",
        "apikey",
        "api_key",
        "api-key",
        "jwt",
        "authorization",
        "credential",
    ]
    .iter()
    .any(|part| name.contains(part))
}

pub struct Log {
    lines: SyncSender<String>,
    dropped: AtomicU64,
}

impl Log {
    pub fn new(mut out: impl Write + Send + 'static) -> Self {
        let (lines, queue) = sync_channel::<String>(QUEUE);
        thread::spawn(move || {
            for line in queue {
                // Nothing is left to report to when stdout is gone.
                let _ = out.write_all(line.as_bytes()).and_then(|()| out.flush());
            }
        });
        Self {
            lines,
            dropped: AtomicU64::new(0),
        }
    }

    pub fn write(&self, event: Event) {
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            let notice = Event {
                action: "events_dropped",
                count: Some(dropped),
                ..Event::default()
            };
            if !self.send(notice) {
                self.dropped.fetch_add(dropped, Ordering::Relaxed);
            }
        }
        if !self.send(event) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A line about Fugu itself rather than about a request.
    pub fn note(&self, action: &'static str, detail: impl Into<String>) {
        self.write(Event {
            action,
            detail: Some(detail.into()),
            ..Event::default()
        });
    }

    fn send(&self, mut event: Event) -> bool {
        event.ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("the current time fits RFC 3339");
        let mut line = serde_json::to_string(&event).expect("an event is plain data");
        line.push('\n');
        self.lines.try_send(line).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_keeps_the_attack_and_loses_credentials() {
        for (query, expected) in [
            ("id=1%27%20OR%201=1", "id=1%27%20OR%201=1"),
            ("a&b=&=c", "a&b=&=c"),
            (
                "q=<script>&reset_token=abc=&user%5BPassword%5D=x&API%5FKey=y",
                "q=<script>&reset_token=***&user%5BPassword%5D=***&API%5FKey=***",
            ),
            (
                "code=1&postcode=2&auth=3&author=4",
                "code=***&postcode=2&auth=***&author=4",
            ),
        ] {
            assert_eq!(shown(query), expected);
        }
    }

    #[test]
    fn a_long_query_is_cut_between_characters() {
        let cut = shown(&format!("a={}&token=secret", "é".repeat(MAX_QUERY)));
        assert!(cut.len() <= MAX_QUERY + '…'.len_utf8(), "{}", cut.len());
        assert!(cut.ends_with("é…"), "{cut}");
    }
}
