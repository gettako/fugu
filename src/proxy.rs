//! The path every protected request takes.

use std::{
    cell::OnceCell,
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use http_body_util::{Either, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri,
    body::{Body, Bytes, Incoming},
    header::{self, HeaderName, HeaderValue},
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tokio::{io::copy_bidirectional, net::TcpListener, sync::watch, time::timeout};
use ulid::Ulid;

use crate::{
    ban::{self, Bans},
    body::{self, Replay, drain},
    budget::Budget,
    connect::Connector,
    custom::{self, Action, Matches, Seen},
    engine::{self, Engine, Question, Verdict},
    headers::{ask_for_websocket, client_ip, frame, is_text, is_websocket, strip_hop_by_hop},
    log::{self, Event, Log, RequestInfo},
    page::{self, Visitor, Why},
    policy::{self, Mode, Policy, Profile, Service},
    recent::{self, Recent},
    rules::Rule,
    took::Took,
};

/// Set by Traefik to say which service a request is for.
pub const SERVICE_HEADER: &str = "x-fugu-service";
/// Set by the route too, when the policy names no backend: one or more addresses to take turns with,
/// and `host=` with the name they know themselves by when that is not the one the visitor used.
pub const BACKEND_HEADER: &str = "x-fugu-backend";

/// The time a visitor has to send the part of the body that is inspected, and again for the rest
/// of a refused one.
const READ_BODY: Duration = Duration::from_secs(60);
/// The same without memory for it: enough for a visitor who is nearly done to see the refusal.
const DRAIN_IN_HASTE: Duration = Duration::from_secs(1);
/// The most memory for reading from a connection. The headers of a request must fit in it.
pub const READ_BUFFER: usize = 32 * 1024;
/// Longer than the 90 seconds Traefik keeps an idle connection, so Traefik closes it first.
const IDLE_CONNECTION: Duration = Duration::from_secs(120);
/// Shorter than the 5 seconds after which Node.js, a common backend, closes an idle connection.
const IDLE_BACKEND: Duration = Duration::from_secs(4);
/// How long `/healthz` fails before the listener closes, so Traefik switches to the fallback first.
const DRAIN: Duration = Duration::from_secs(3);
const FINISH: Duration = Duration::from_secs(5);

type Reply = Response<Either<Full<Bytes>, Incoming>>;

/// Why the engine is not asked.
enum Unchecked {
    MemoryFull,
    TooLarge,
}

pub struct Engines {
    pub standard: Engine,
    pub strict: Option<Arc<Engine>>,
}

pub struct Fugu {
    policy: RwLock<Arc<Policy>>,
    engines: Engines,
    backends: Client<Connector, Replay>,
    bans: Bans,
    recent: Recent,
    took: Took,
    matches: Matches,
    budget: Arc<Budget>,
    log: Arc<Log>,
    draining: AtomicBool,
    turn: AtomicUsize,
}

impl Fugu {
    pub fn new(policy: Policy, engines: Engines, log: Arc<Log>) -> Result<Self, String> {
        check(&policy, &engines)?;
        Ok(Self {
            policy: RwLock::new(Arc::new(policy)),
            engines,
            backends: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(IDLE_BACKEND)
                .build(Connector::new(Duration::from_secs(5))),
            bans: Bans::default(),
            recent: Recent::default(),
            took: Took::default(),
            matches: Matches::default(),
            budget: Arc::default(),
            log,
            draining: AtomicBool::new(false),
            turn: AtomicUsize::new(0),
        })
    }

    /// Replaces the policy, or keeps the current one when the new one cannot be applied. A service
    /// whose `mode` or `ban` changes starts with no bans of its own, and no verdict is remembered.
    pub fn apply(&self, policy: Policy) -> Result<(), String> {
        check(&policy, &self.engines)?;
        let new = Arc::new(policy);
        let old = std::mem::replace(&mut *self.policy.write().unwrap(), new.clone());
        self.recent.clear();
        self.bans.retain(|name, id| {
            let settings = |policy: &Policy| policy.services.get(name).map(|s| (s.mode, s.ban));
            let lifted = |id| {
                new.services
                    .get(name)
                    .is_some_and(|s| s.lifted.contains(id))
            };
            settings(&old) == settings(&new) && !id.is_some_and(lifted)
        });
        Ok(())
    }

    async fn handle(&self, mut request: Request<Incoming>, peer: IpAddr) -> Reply {
        let mut names = request.headers().get_all(SERVICE_HEADER).iter();
        let name = match (names.next(), names.next()) {
            // Traefik's health check is the only caller that names no service.
            (None, _) if request.uri().path() == "/healthz" => {
                // It comes every second, so nothing has to run in the background.
                if let Some(matches) = self.matches.report(Instant::now()) {
                    self.log.write(Event {
                        action: "rule_matches",
                        matches: Some(matches),
                        ..Event::default()
                    });
                }
                return plain(if self.draining.load(Ordering::Relaxed) {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::NO_CONTENT
                });
            }
            (Some(name), None) => name.to_str().unwrap_or_default().to_owned(),
            _ => return plain(StatusCode::MISDIRECTED_REQUEST),
        };
        let policy = self.policy.read().unwrap().clone();
        let Some(service) = policy.services.get(&name) else {
            return plain(StatusCode::MISDIRECTED_REQUEST);
        };
        let Some(path) = request.uri().path_and_query().cloned() else {
            return plain(StatusCode::BAD_REQUEST);
        };
        if request.method() == Method::CONNECT || !path.as_str().starts_with('/') {
            return plain(StatusCode::BAD_REQUEST);
        }

        let backend = match &service.backend {
            Some(backend) => Some((backend.clone(), None)),
            None => self.routed(request.headers()),
        };
        let Some((backend, host)) = backend else {
            self.log
                .note("backend_error", format!("{name}: no backend in the route"));
            return plain(StatusCode::MISDIRECTED_REQUEST);
        };

        let client_ip = client_ip(request.headers(), peer, &policy);
        // A proxy's own address stands for many visitors.
        let proxy = policy::contains(&policy.trusted_proxies, client_ip);
        let rule = (service.mode != Mode::Off)
            .then(|| {
                let sent = |name| lossy(request.headers().get(name));
                let seen = Seen {
                    ip: client_ip,
                    lists: &policy.lists,
                    proxy,
                    method: request.method().as_str(),
                    host: &sent(header::HOST),
                    path: path.path(),
                    user_agent: &sent(header::USER_AGENT),
                    parts: OnceCell::new(),
                };
                custom::find(&policy.rules, &name, &seen)
            })
            .flatten();
        if let Some(rule) = rule {
            self.matches.add(&rule.id);
        }
        let mode = match rule.map(|rule| rule.action) {
            Some(Action::Allow) => Mode::Off,
            Some(Action::Watch) => Mode::Monitor,
            Some(Action::Deny) | None => service.mode,
        };
        let inspect = mode != Mode::Off;
        let refused = rule.filter(|rule| rule.action == Action::Deny);
        let visitor = Visitor::new(client_ip, request.headers(), policy.branding);
        let one_visitor = inspect && !proxy && rule.is_none_or(|rule| rule.action == Action::Deny);
        let ban = service.ban.filter(|_| one_visitor);
        let banned = || {
            ban.and_then(|_| self.bans.find(&name, client_ip, Instant::now()))
                .or_else(|| service.shuts_out(client_ip).filter(|_| one_visitor))
                .map(|(id, left)| (id, Some(left)))
        };
        if mode == Mode::Block {
            let denied = refused.filter(|rule| rule.is_ban());
            let denied = denied.map(|rule| (rule.id.clone(), rule.left()));
            if let Some((id, left)) = denied.or_else(banned) {
                return self.refuse(Why::Banned(left), &id, &visitor, request.into_body());
            }
        }
        let websocket = is_websocket(request.headers());
        let upgrade = websocket.then(|| hyper::upgrade::on(&mut request));
        strip_hop_by_hop(request.headers_mut());
        request.headers_mut().remove(SERVICE_HEADER);
        request.headers_mut().remove(BACKEND_HEADER);

        let (parts, body) = request.into_parts();
        let agent = || lossy(parts.headers.get(header::USER_AGENT));
        // Bans are not logged, or whoever is banned could fill the log.
        let refused = refused.filter(|rule| !rule.is_ban());
        let body = if let Some(rule) = refused {
            let id = Ulid::generate().to_string();
            let block = mode == Mode::Block;
            self.log.write(Event {
                id: Some(id.clone()),
                action: if block { "blocked" } else { "would_block" },
                request: Some(RequestInfo {
                    service: name.clone(),
                    policy_revision: policy.revision,
                    client_ip,
                    method: parts.method.to_string(),
                    host: lossy(parts.headers.get(header::HOST)),
                    path: path.path().to_owned(),
                    body_inspected_bytes: 0,
                    body_truncated: false,
                }),
                query: path.query().map(log::shown),
                user_agent: parts
                    .headers
                    .contains_key(header::USER_AGENT)
                    .then(|| log::cut(agent(), log::MAX_USER_AGENT)),
                status: block.then(|| Why::Blocked.status().as_u16()),
                rules: vec![Rule {
                    name: format!("fugu:{}", rule.id),
                    variables: Vec::new(),
                    cut: false,
                }],
                ..Event::default()
            });
            if block {
                return self.refuse(Why::Blocked, &id, &visitor, body);
            }
            Replay::stream(body)
        } else if inspect {
            let size =
                |(name, value): (&HeaderName, &HeaderValue)| name.as_str().len() + value.len();
            let share = self
                .budget
                .share(client_ip, parts.headers.iter().map(size).sum());
            let short = service.profile == Profile::Strict && is_text(&parts.headers);
            let limit = if short { body::TEXT_LIMIT } else { body::LIMIT };
            let Ok(Ok(body)) = timeout(READ_BODY, Replay::read(body, share, limit)).await else {
                return plain(StatusCode::REQUEST_TIMEOUT);
            };
            let inspected = body.inspected();
            let info = RequestInfo {
                service: name.clone(),
                policy_revision: policy.revision,
                client_ip,
                method: parts.method.to_string(),
                host: lossy(parts.headers.get(header::HOST)),
                path: path.path().to_owned(),
                body_inspected_bytes: inspected.len(),
                body_truncated: body.truncated(),
            };
            let unchecked = if body.full() {
                Some(Unchecked::MemoryFull)
            } else if short && body.truncated() {
                Some(Unchecked::TooLarge)
            } else {
                None
            };
            if let Some(why) = unchecked {
                if let Some((why, id)) = self.pass_over(why, mode, info) {
                    return self.refuse(why, &id, &visitor, body.into_rest());
                }
            } else {
                let also_strict = rule.is_none() && service.tries_strict();
                let question = Question {
                    client_ip,
                    method: &parts.method,
                    uri: path.as_str(),
                    version: parts.version,
                    headers: &parts.headers,
                    body: inspected,
                    exclude: service.excluded(path.path()),
                    exclude_fields: service.excluded_fields(path.path()),
                };
                if let Some((why, id)) = self
                    .judge(service, mode, ban, also_strict, question, info)
                    .await
                {
                    return self.refuse(why, &id, &visitor, body.into_rest());
                }
            }
            body
        } else {
            Replay::stream(body)
        };

        let mut forward = Request::new(body);
        *forward.method_mut() = parts.method;
        *forward.headers_mut() = parts.headers;
        let mut target = backend.into_parts();
        target.path_and_query = Some(path);
        *forward.uri_mut() = Uri::from_parts(target).expect("a checked backend and a checked path");
        if let Some(host) = host {
            forward.headers_mut().insert(header::HOST, host);
        }
        frame(&mut forward);
        if websocket {
            ask_for_websocket(forward.headers_mut());
        }
        self.forward(forward, upgrade, &name, &visitor).await
    }

    /// The next of the backends the route names, and the `Host` it wants. One wrong word makes the
    /// whole list wrong.
    fn routed(&self, headers: &HeaderMap) -> Option<(Uri, Option<HeaderValue>)> {
        let mut lines = headers.get_all(BACKEND_HEADER).iter();
        let (Some(line), None) = (lines.next(), lines.next()) else {
            return None;
        };
        let line = line.to_str().ok()?.trim_ascii();
        let (host, backends) = match line.strip_prefix("host=") {
            Some(rest) => {
                let (host, backends) = rest.split_once(' ')?;
                host.parse::<Authority>().ok()?;
                (Some(HeaderValue::from_str(host).ok()?), backends)
            }
            None => (None, line),
        };
        let backends: Option<Vec<Uri>> = backends
            .split_ascii_whitespace()
            .map(policy::parse_backend)
            .collect();
        let mut backends = backends.filter(|list| !list.is_empty())?;
        let turn = self.turn.fetch_add(1, Ordering::Relaxed) % backends.len();
        Some((backends.swap_remove(turn), host))
    }

    /// Returns the reason and id of the refusal, or `None` when the request may pass. The id is empty
    /// when the log has no line for it.
    async fn judge(
        &self,
        service: &Service,
        mode: Mode,
        ban: Option<Duration>,
        also_strict: bool,
        question: Question<'_>,
        info: RequestInfo,
    ) -> Option<(Why, String)> {
        let engine = match service.profile {
            Profile::Standard => &self.engines.standard,
            Profile::Strict => self
                .engines
                .strict
                .as_deref()
                .expect("checked with the policy"),
        };
        let started = Instant::now();
        let (uri, headers, body) = (question.uri, question.headers, question.body.clone());
        let request = recent::Request {
            service: &info.service,
            client_ip: question.client_ip,
            method: question.method,
            uri,
            version: question.version,
            headers,
            body: &body,
        };
        // No request is hashed while nothing was refused in the last seconds.
        let key = (!self.recent.is_empty(started)).then(|| self.recent.key(&request));
        let remembered = key.and_then(|key| self.recent.find(key, started));
        let asked = remembered.is_none();
        let mut verdict = match remembered {
            Some(rules) => Verdict::Block(rules),
            None => engine.ask(question).await,
        };
        if !matches!(verdict, Verdict::Skipped) {
            let now = Instant::now();
            for (service, times) in self.took.add(&info.service, now - started, now) {
                self.log.write(Event {
                    action: "checks",
                    service: Some(service),
                    took_ms: Some(times),
                    ..Event::default()
                });
            }
        }
        let rules = match &mut verdict {
            Verdict::Block(rules) if asked => {
                let key = key.unwrap_or_else(|| self.recent.key(&request));
                self.recent.keep(key, rules.clone(), Instant::now());
                std::mem::take(rules)
            }
            Verdict::Block(rules) => std::mem::take(rules),
            _ => Vec::new(),
        };
        if also_strict && matches!(verdict, Verdict::Allow) {
            self.try_strict(service, &request, body.clone(), info.clone());
        }
        let block = mode == Mode::Block;
        let closed = block && service.fail_closed;
        // Honest requests that are logged for another reason keep theirs to themselves.
        let query = uri
            .split_once('?')
            .filter(|_| matches!(verdict, Verdict::Block(_)))
            .map(|(_, query)| log::shown(query));
        let user_agent = headers
            .get(header::USER_AGENT)
            .filter(|_| matches!(verdict, Verdict::Block(_)))
            .map(|value| log::cut(lossy(Some(value)), log::MAX_USER_AGENT));
        let ban = ban.filter(|_| matches!(verdict, Verdict::Block(_)));
        let (action, refusal, detail) = match verdict {
            Verdict::Block(_) if block => ("blocked", Some(Why::Blocked), None),
            Verdict::Block(_) => ("would_block", None, None),
            // Letting a slow request through would make padding the body a way in.
            Verdict::Timeout if block => ("engine_timeout_blocked", Some(Why::Unchecked), None),
            Verdict::Timeout => ("engine_timeout", None, None),
            Verdict::Unavailable(why) if closed => (
                "engine_unavailable_blocked",
                Some(Why::Unchecked),
                Some(why),
            ),
            Verdict::Unavailable(why) => ("engine_unavailable", None, Some(why)),
            Verdict::Allow if info.body_truncated => ("body_truncated", None, None),
            // Skipped requests are counted and reported once the engine is back.
            Verdict::Skipped if closed => {
                return Some((Why::Unchecked, String::new()));
            }
            Verdict::Allow | Verdict::Skipped => return None,
        };
        let id = Ulid::generate().to_string();
        let banned = ban.map(|length| (length, info.clone()));
        self.log.write(Event {
            id: Some(id.clone()),
            action,
            request: Some(info),
            query,
            user_agent,
            status: refusal.map(|why| why.status().as_u16()),
            rules,
            // Missing when the verdict is the one the engine gave the same request a moment ago.
            engine_ms: asked.then(|| started.elapsed().as_millis() as u64),
            detail,
            ..Event::default()
        });
        if let Some((length, info)) = banned {
            self.count(block, length, info);
        }
        refusal.map(|why| (why, id))
    }

    /// Logs what the strict profile would refuse, while the request goes on.
    fn try_strict(
        &self,
        service: &Service,
        request: &recent::Request<'_>,
        body: Bytes,
        info: RequestInfo,
    ) {
        let log = self.log.clone();
        let report = move |action, rules, query, user_agent, took: Option<Duration>| {
            log.write(Event {
                id: Some(Ulid::generate().to_string()),
                action,
                request: Some(info),
                query,
                user_agent,
                rules,
                engine_ms: took.map(|took| took.as_millis() as u64),
                ..Event::default()
            });
        };
        if is_text(request.headers) && body.len() > body::TEXT_LIMIT {
            return report("strict_body_too_large", Vec::new(), None, None, None);
        }
        let Some(engine) = self.engines.strict.clone() else {
            return;
        };
        let Some(wait) = engine.may_look() else {
            return;
        };
        let (headers, uri) = (request.headers.clone(), request.uri.to_owned());
        let (client_ip, version) = (request.client_ip, request.version);
        let method = request.method.clone();
        let path = uri.split_once('?').map_or(&*uri, |(path, _)| path);
        let exclude = service.excluded(path);
        let exclude_fields = service.excluded_fields(path);
        tokio::spawn(async move {
            let question = Question {
                client_ip,
                method: &method,
                uri: &uri,
                version,
                headers: &headers,
                body,
                exclude,
                exclude_fields,
            };
            let (verdict, took) = engine.look(question).await;
            drop(wait);
            match verdict {
                Verdict::Block(rules) => {
                    let query = uri.split_once('?').map(|(_, query)| log::shown(query));
                    let agent = headers.get(header::USER_AGENT);
                    let agent =
                        agent.map(|value| log::cut(lossy(Some(value)), log::MAX_USER_AGENT));
                    report("strict_would_block", rules, query, agent, Some(took));
                }
                // With a visitor who waits, it would have been refused by then.
                Verdict::Allow if took > engine::BUDGET => {
                    report("strict_timeout", Vec::new(), None, None, Some(took));
                }
                _ => {}
            }
        });
    }

    /// Reports a request that the engine is not asked about, and refuses it in block mode.
    fn pass_over(&self, why: Unchecked, mode: Mode, info: RequestInfo) -> Option<(Why, String)> {
        let id = Ulid::generate().to_string();
        let block = mode == Mode::Block;
        let (refusal, blocked, passed) = match why {
            Unchecked::MemoryFull => (Why::Unchecked, "memory_full_blocked", "memory_full"),
            Unchecked::TooLarge => (Why::TooLarge, "body_too_large_blocked", "body_too_large"),
        };
        let refusal = block.then_some(refusal);
        self.log.write(Event {
            id: Some(id.clone()),
            action: if block { blocked } else { passed },
            request: Some(RequestInfo {
                body_inspected_bytes: 0,
                ..info
            }),
            status: refusal.map(|why| why.status().as_u16()),
            ..Event::default()
        });
        refusal.map(|why| (why, id))
    }

    /// Answers with the block page.
    fn refuse(&self, why: Why, id: &str, visitor: &Visitor, rest: Incoming) -> Reply {
        if !rest.is_end_stream() {
            // Closing on a sender that is still busy would lose the refusal on the way.
            let mut share = self.budget.share(visitor.ip, 0);
            let patience = if share.hold(0) {
                READ_BODY
            } else {
                DRAIN_IN_HASTE
            };
            tokio::spawn(async move {
                let _ = timeout(patience, drain(rest)).await;
                drop(share);
            });
        }
        answer(why, id, visitor)
    }

    /// Counts a match towards a ban of the visitor.
    fn count(&self, block: bool, length: Duration, info: RequestInfo) {
        let id = Ulid::generate().to_string();
        let (service, ip) = (&info.service, info.client_ip);
        if self.bans.hit(service, ip, length, &id, Instant::now()) {
            let size = if ban::who(ip).is_ipv6() { "/64" } else { "" };
            self.log.write(Event {
                id: Some(id),
                action: if block { "banned" } else { "would_ban" },
                detail: Some(format!(
                    "{}{size} for {} minutes",
                    ban::who(ip),
                    length.as_secs() / 60
                )),
                request: Some(info),
                ..Event::default()
            });
        }
    }

    async fn forward(
        &self,
        request: Request<Replay>,
        upgrade: Option<OnUpgrade>,
        name: &str,
        visitor: &Visitor,
    ) -> Reply {
        let mut response = match self.backends.request(request).await {
            Ok(response) => response,
            Err(e) => {
                self.log.note("backend_error", format!("{name}: {e}"));
                return answer(Why::Unreachable, "", visitor);
            }
        };
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(upgrade) = upgrade else {
                self.log
                    .note("backend_error", format!("{name}: upgrade nobody asked for"));
                return plain(StatusCode::BAD_GATEWAY);
            };
            let backend = hyper::upgrade::on(&mut response);
            tokio::spawn(tunnel(upgrade, backend));
            strip_hop_by_hop(response.headers_mut());
            ask_for_websocket(response.headers_mut());
        } else {
            strip_hop_by_hop(response.headers_mut());
        }
        response.map(Either::Right)
    }
}

/// Serves until `stop` resolves, then lets Traefik move away and finishes what is in flight.
pub async fn serve(listener: TcpListener, fugu: Arc<Fugu>, stop: impl Future<Output = ()>) {
    // Every connection holds a receiver, so the sender also knows when the last one is gone.
    let (closing, _) = watch::channel(());
    let mut server = http1::Builder::new();
    server
        .timer(TokioTimer::new())
        .header_read_timeout(IDLE_CONNECTION)
        .max_buf_size(READ_BUFFER);

    let drained = async {
        stop.await;
        fugu.draining.store(true, Ordering::Relaxed);
        tokio::time::sleep(DRAIN).await;
    };
    tokio::pin!(drained);
    loop {
        let (stream, peer): (_, SocketAddr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    fugu.log.note("accept_error", e.to_string());
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = &mut drained => break,
        };
        // Only a delay is lost when this fails.
        let _ = stream.set_nodelay(true);
        let handler = fugu.clone();
        let connection = server
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |request| {
                    let fugu = handler.clone();
                    async move { Ok::<_, Infallible>(fugu.handle(request, peer.ip()).await) }
                }),
            )
            .with_upgrades();
        let mut closed = closing.subscribe();
        tokio::spawn(async move {
            tokio::pin!(connection);
            // An error here is a peer that went away or did not speak HTTP.
            tokio::select! {
                _ = connection.as_mut() => {}
                _ = closed.changed() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }
    drop(listener);
    closing.send_replace(());
    let _ = timeout(FINISH, closing.closed()).await;
}

fn check(policy: &Policy, engines: &Engines) -> Result<(), String> {
    if policy.needs_strict() && engines.strict.is_none() {
        return Err("the policy uses the strict profile, but no strict engine is set".into());
    }
    for name in policy.rules.iter().flat_map(custom::Rule::lists) {
        if !policy.lists.contains_key(name) {
            return Err(format!("a rule takes the list {name:?}, which is missing"));
        }
    }
    Ok(())
}

async fn tunnel(visitor: OnUpgrade, backend: OnUpgrade) {
    if let (Ok(visitor), Ok(backend)) = tokio::join!(visitor, backend) {
        // An error is one side hanging up, which ends a tunnel anyway.
        let _ = copy_bidirectional(&mut TokioIo::new(visitor), &mut TokioIo::new(backend)).await;
    }
}

fn lossy(value: Option<&HeaderValue>) -> String {
    value.map_or_else(String::new, |v| {
        String::from_utf8_lossy(v.as_bytes()).into_owned()
    })
}

fn answer(why: Why, id: &str, visitor: &Visitor) -> Reply {
    page::answer(why, id, visitor).map(|page| Either::Left(Full::new(Bytes::from(page))))
}

fn plain(status: StatusCode) -> Reply {
    let mut response = Response::new(Either::Left(Full::default()));
    *response.status_mut() = status;
    response
}
