//! JSON lines on stdout, written by a thread of their own so a slow reader cannot stall requests.

use std::{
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

use crate::rules::Rule;

const QUEUE: usize = 1024;

/// One line. It must never hold a body, a query value, a cookie or an auth header.
#[derive(Default, Serialize)]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub ts: String,
    pub action: &'static str,
    #[serde(flatten)]
    pub request: Option<RequestInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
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
