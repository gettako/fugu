//! Asks CrowdSec AppSec for a verdict: https://docs.crowdsec.net/docs/appsec/protocol

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    HeaderMap, Method, Request, StatusCode, Uri, Version,
    header::{self, HeaderName, HeaderValue},
};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioTimer},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

use crate::{
    ban::who,
    connect::Connector,
    log::{Event, Log},
    policy::Profile,
    rules::{self, Rule},
};

/// How long a request may wait for its verdict.
pub const BUDGET: Duration = Duration::from_millis(150);
/// Shorter than the budget, so an engine that is gone counts as down and not as slow.
const CONNECT: Duration = Duration::from_millis(75);
const MAX_ANSWER: usize = 64 * 1024;

/// The engine goes on with a request after nobody waits for it any more, and keeps the others in its
/// memory. So only this many are with it, and the rest wait here.
const AT_ONCE: usize = 8;
/// How long a request may wait for its place. Half of the budget is left for the engine: with less,
/// a full queue makes it work on answers that come too late for everybody.
const QUEUE: Duration = Duration::from_millis(75);
/// With the strict profile, the engine needs milliseconds for each kilobyte of these requests. Only a
/// few are with it at once, so they cannot take the places of all others.
const LARGE: usize = 2048;
const LARGE_AT_ONCE: usize = 2;
/// One less than the engine works on at the same time, so one visitor cannot stop it for all others.
const PER_VISITOR: usize = 3;
/// Requests that wait to be looked at without a visitor who waits. Beyond it they are left out.
const LOOKS: usize = 32;
/// When to stop counting on an answer.
const LOST: Duration = Duration::from_secs(30);

/// Names rules that `crowdsec/fugu.yaml` takes out for the request.
const EXCLUDE: &str = "x-fugu-exclude";

const FAILURES_TO_OPEN: u32 = 3;
const OPEN_FOR: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub enum Verdict {
    Allow,
    /// With the rules that matched, as far as the engine names them.
    Block(Vec<Rule>),
    /// The engine is there but did not answer in time.
    Timeout,
    /// The engine is down or answered with an error.
    Unavailable(String),
    /// The engine was down a moment ago and was not asked.
    Skipped,
}

pub struct Question<'a> {
    pub client_ip: IpAddr,
    pub method: &'a Method,
    pub uri: &'a str,
    pub version: Version,
    /// The headers for the backend, without hop-by-hop ones.
    pub headers: &'a HeaderMap,
    pub body: Bytes,
    /// Names of rules to skip, separated by commas.
    pub exclude: String,
    /// Names of rules, each with a field where it does not apply.
    pub exclude_fields: Vec<(String, String)>,
}

impl Question<'_> {
    /// Bytes in the parts that many rules read. The other headers take little time.
    fn size(&self) -> usize {
        let cookies = self.headers.get_all(header::COOKIE).iter();
        self.uri.len() + self.body.len() + cookies.map(HeaderValue::len).sum::<usize>()
    }
}

pub struct Engine {
    name: &'static str,
    uri: Uri,
    key: HeaderValue,
    client: Client<Connector, Full<Bytes>>,
    breaker: Mutex<Breaker>,
    places: Arc<Places>,
    looks: Arc<Semaphore>,
    /// One at a time, so they hardly slow down the requests of visitors.
    looking: tokio::sync::Mutex<()>,
    log: Arc<Log>,
}

struct Places {
    all: Arc<Semaphore>,
    /// Only with the strict profile.
    large: Option<Arc<Semaphore>>,
    visitors: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
}

/// A request's place with the engine. It is given back on drop.
struct Place {
    places: Arc<Places>,
    visitor: IpAddr,
    own: Option<Arc<Semaphore>>,
    held: Vec<OwnedSemaphorePermit>,
}

impl Places {
    async fn take(self: &Arc<Self>, ip: IpAddr, size: usize) -> Place {
        let visitor = who(ip);
        let own = self
            .visitors
            .lock()
            .unwrap()
            .entry(visitor)
            .or_insert_with(|| Arc::new(Semaphore::new(PER_VISITOR)))
            .clone();
        let mut place = Place {
            places: self.clone(),
            visitor,
            own: Some(own.clone()),
            held: Vec::with_capacity(3),
        };
        let large = self.large.clone().filter(|_| size >= LARGE);
        for places in [Some(own), large, Some(self.all.clone())]
            .into_iter()
            .flatten()
        {
            let permit = places.acquire_owned().await.expect("never closed");
            place.held.push(permit);
        }
        place
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.held.clear();
        let mut visitors = self.places.visitors.lock().unwrap();
        self.own = None;
        // Everyone else who holds or waits for a place has a reference too.
        if visitors
            .get(&self.visitor)
            .is_some_and(|own| Arc::strong_count(own) == 1)
        {
            visitors.remove(&self.visitor);
        }
    }
}

#[derive(Default)]
struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
    skipped: u64,
}

impl Engine {
    pub fn new(profile: Profile, uri: Uri, key: HeaderValue, log: Arc<Log>) -> Self {
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(Connector::new(CONNECT));
        let (name, large) = match profile {
            Profile::Standard => ("standard", None),
            Profile::Strict => ("strict", Some(Arc::new(Semaphore::new(LARGE_AT_ONCE)))),
        };
        Self {
            name,
            uri,
            key,
            client,
            breaker: Mutex::default(),
            places: Arc::new(Places {
                all: Arc::new(Semaphore::new(AT_ONCE)),
                large,
                visitors: Mutex::default(),
            }),
            looks: Arc::new(Semaphore::new(LOOKS)),
            looking: tokio::sync::Mutex::default(),
            log,
        }
    }

    pub async fn ask(&self, mut question: Question<'_>) -> Verdict {
        if self.is_open() {
            return Verdict::Skipped;
        }
        // Never ask about a URI other than the real one: the answer would be for another request.
        let Ok(uri) = HeaderValue::from_bytes(question.uri.as_bytes()) else {
            return Verdict::Block(Vec::new());
        };
        // A timeout never counts as a failure. If it did, a few slow requests would open the
        // breaker and let everything after them through.
        let verdict = timeout(BUDGET, async {
            let place = self.places.take(question.client_ip, question.size());
            let Ok(place) = timeout(QUEUE, place).await else {
                return Verdict::Timeout;
            };
            let fields = std::mem::take(&mut question.exclude_fields);
            let call = judge(self.client.clone(), self.request(question, uri), fields);
            // On its own, because the place is taken until the engine is done.
            let answer = tokio::spawn(async move {
                let verdict = timeout(LOST, call).await;
                drop(place);
                verdict.unwrap_or(Verdict::Timeout)
            });
            answer
                .await
                .unwrap_or_else(|e| Verdict::Unavailable(e.to_string()))
        })
        .await
        .unwrap_or(Verdict::Timeout);
        match verdict {
            Verdict::Allow | Verdict::Block(_) => self.succeeded(),
            Verdict::Unavailable(_) => self.failed(),
            Verdict::Timeout | Verdict::Skipped => {}
        }
        verdict
    }

    /// A place to wait for `look`, or `None` when too many wait.
    pub fn may_look(&self) -> Option<OwnedSemaphorePermit> {
        self.looks.clone().try_acquire_owned().ok()
    }

    /// Asks for a verdict that decides nothing, and says how long the engine took. Its failures do not
    /// count, and it has the time that the engine needs.
    pub async fn look(&self, mut question: Question<'_>) -> (Verdict, Duration) {
        let Ok(uri) = HeaderValue::from_bytes(question.uri.as_bytes()) else {
            return (Verdict::Block(Vec::new()), Duration::ZERO);
        };
        let _one = self.looking.lock().await;
        let _place = self.places.take(question.client_ip, question.size()).await;
        let fields = std::mem::take(&mut question.exclude_fields);
        let started = Instant::now();
        let call = judge(self.client.clone(), self.request(question, uri), fields);
        let verdict = timeout(LOST, call).await.unwrap_or(Verdict::Timeout);
        (verdict, started.elapsed())
    }

    fn request(&self, q: Question<'_>, uri: HeaderValue) -> Request<Full<Bytes>> {
        let mut headers = q.headers.clone();
        // The visitor must not be able to speak to the engine in Fugu's name.
        let forged: Vec<HeaderName> = headers
            .keys()
            .filter(|name| {
                let name = name.as_str();
                name.starts_with("x-crowdsec-") || name.starts_with("x-fugu-")
            })
            .cloned()
            .collect();
        for name in forged {
            headers.remove(name);
        }
        // They describe the original body, which may be longer than the inspected part.
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::TRANSFER_ENCODING);

        let mut set = |name: &'static str, value: HeaderValue| {
            headers.insert(HeaderName::from_static(name), value);
        };
        let copy = |name| q.headers.get(name).cloned();
        let empty = || HeaderValue::from_static("");
        set("x-crowdsec-appsec-api-key", self.key.clone());
        set("x-crowdsec-appsec-ip", text(&q.client_ip.to_string()));
        set("x-crowdsec-appsec-uri", uri);
        set("x-crowdsec-appsec-verb", text(q.method.as_str()));
        set(
            "x-crowdsec-appsec-host",
            copy(header::HOST).unwrap_or_else(empty),
        );
        set(
            "x-crowdsec-appsec-user-agent",
            copy(header::USER_AGENT).unwrap_or_else(empty),
        );
        if !q.exclude.is_empty() {
            set(EXCLUDE, text(&q.exclude));
        }
        let version = if q.version == Version::HTTP_10 {
            "10"
        } else {
            "11"
        };
        set(
            "x-crowdsec-appsec-http-version",
            HeaderValue::from_static(version),
        );

        let mut request = Request::new(Full::new(q.body.clone()));
        *request.method_mut() = if q.body.is_empty() {
            Method::GET
        } else {
            Method::POST
        };
        *request.uri_mut() = self.uri.clone();
        *request.headers_mut() = headers;
        request
    }

    fn is_open(&self) -> bool {
        let mut breaker = self.breaker.lock().unwrap();
        let open = breaker
            .open_until
            .is_some_and(|until| Instant::now() < until);
        breaker.skipped += u64::from(open);
        open
    }

    fn failed(&self) {
        let mut breaker = self.breaker.lock().unwrap();
        breaker.failures += 1;
        if breaker.failures >= FAILURES_TO_OPEN {
            breaker.open_until = Some(Instant::now() + OPEN_FOR);
        }
        if breaker.failures == FAILURES_TO_OPEN {
            self.log.note("engine_down", self.name);
        }
    }

    fn succeeded(&self) {
        let breaker = std::mem::take(&mut *self.breaker.lock().unwrap());
        if breaker.failures >= FAILURES_TO_OPEN {
            self.log.write(Event {
                action: "engine_up",
                count: Some(breaker.skipped),
                detail: Some(format!(
                    "{}: count is the requests nobody checked",
                    self.name
                )),
                ..Event::default()
            });
        }
    }
}

/// The engine can only take a whole rule out. So a request that a rule blocks for excluded fields
/// alone is asked about again without that rule: the others may not have been tried yet.
async fn judge(
    client: Client<Connector, Full<Bytes>>,
    mut request: Request<Full<Bytes>>,
    fields: Vec<(String, String)>,
) -> Verdict {
    if fields.is_empty() {
        return call(client, request).await;
    }
    let mut excluded: Vec<String> = Vec::new();
    loop {
        let verdict = call(client.clone(), request.clone()).await;
        let Verdict::Block(rules) = &verdict else {
            return verdict;
        };
        let before = excluded.len();
        for rule in rules {
            let of_rule: Vec<&str> = fields
                .iter()
                .filter(|(name, _)| *name == rule.name)
                .map(|(_, field)| field.as_str())
                .collect();
            // A rule can be there more than once, so all of its entries have to agree.
            if !excluded.contains(&rule.name)
                && rules
                    .iter()
                    .all(|r| r.name != rule.name || r.is_only_in(&of_rule))
            {
                excluded.push(rule.name.clone());
            }
        }
        if excluded.len() == before {
            return verdict;
        }
        let mut names = excluded[before..].join(",");
        if let Some(old) = request.headers().get(EXCLUDE) {
            names = format!("{},{names}", old.to_str().expect("checked rule names"));
        }
        request.headers_mut().insert(EXCLUDE, text(&names));
    }
}

async fn call(client: Client<Connector, Full<Bytes>>, request: Request<Full<Bytes>>) -> Verdict {
    let mut answer = client.request(request.clone()).await;
    // An engine that stops for another closes connections that a request was just sent on. The new
    // one answers. Asking twice changes nothing.
    if answer.as_ref().is_err_and(|e| !e.is_connect()) {
        answer = client.request(request).await;
    }
    let answer = match answer {
        Ok(answer) => answer,
        Err(e) if e.is_connect() => return Verdict::Unavailable("cannot connect".into()),
        Err(e) => return Verdict::Unavailable(e.to_string()),
    };
    let status = answer.status();
    // Reading the answer lets the connection be used again. The status alone decides.
    let answer = Limited::new(answer.into_body(), MAX_ANSWER).collect().await;
    match status {
        StatusCode::OK => Verdict::Allow,
        StatusCode::FORBIDDEN => {
            Verdict::Block(answer.map_or_else(|_| Vec::new(), |a| rules::parse(&a.to_bytes())))
        }
        other => Verdict::Unavailable(format!("status {}", other.as_u16())),
    }
}

/// For a method, an address or checked rule names, which are always valid header values.
fn text(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).expect("plain ASCII")
}
