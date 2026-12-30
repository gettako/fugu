//! What a visitor sees when Fugu answers instead of the service.

use std::{net::IpAddr, time::Duration};

use hyper::{
    HeaderMap, Response, StatusCode,
    header::{self, HeaderValue},
};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Built by `page/build.sh`.
const PAGE: &str = include_str!("page.html");

const MISTAKE: &str = "If this is a mistake, send these details to the site owner.";
const LATER: &str = "Try again in a moment.";

#[derive(Clone, Copy)]
pub enum Why {
    Blocked,
    /// Shut out for this much longer, or for good.
    Banned(Option<Duration>),
    TooLarge,
    Unchecked,
    /// The service does not answer.
    Unreachable,
}

impl Why {
    pub fn status(self) -> StatusCode {
        match self {
            Self::Blocked | Self::Banned(_) => StatusCode::FORBIDDEN,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unchecked => StatusCode::SERVICE_UNAVAILABLE,
            Self::Unreachable => StatusCode::BAD_GATEWAY,
        }
    }

    /// The name for programs, the title and the hint.
    fn text(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Blocked => ("blocked", "This request was blocked", MISTAKE),
            Self::Banned(left) => (
                "banned",
                match left {
                    Some(_) => "Your address is blocked for now",
                    None => "Your address is blocked",
                },
                "Many of its requests looked like attacks, or the owner of this site banned it.",
            ),
            Self::TooLarge => ("too_large", "This request is too large", MISTAKE),
            Self::Unchecked => ("unchecked", "This request could not be checked", LATER),
            Self::Unreachable => ("unreachable", "This site is not answering", LATER),
        }
    }
}

/// Who gets the answer, and in which form.
pub struct Visitor {
    pub ip: IpAddr,
    host: Option<HeaderValue>,
    json: bool,
    branding: bool,
}

impl Visitor {
    pub fn new(ip: IpAddr, headers: &HeaderMap, branding: bool) -> Self {
        Self {
            ip,
            host: headers.get(header::HOST).cloned(),
            json: wants_json(headers),
            branding,
        }
    }

    /// The domain asked for, unless it holds anything a domain cannot.
    fn domain(&self) -> Option<String> {
        let host = self.host.as_ref()?.to_str().ok()?;
        let domain = host.split_once(':').map_or(host, |(domain, _port)| domain);
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
        (!domain.is_empty() && domain.bytes().all(plain)).then(|| domain.to_ascii_lowercase())
    }
}

/// Whether JSON is asked for ahead of HTML.
fn wants_json(headers: &HeaderMap) -> bool {
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let place = |kind| accept.and_then(|accept| accept.find(kind));
    match (place("application/json"), place("text/html")) {
        (Some(json), Some(html)) => json < html,
        (json, _) => json.is_some(),
    }
}

#[derive(Serialize)]
struct Answer<'a> {
    status: u16,
    state: &'a str,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    until: Option<String>,
}

/// The answer never says which rule matched. The id is empty when the log has no line for it.
pub fn answer(why: Why, id: &str, visitor: &Visitor) -> Response<String> {
    let (state, title, hint) = why.text();
    let unreachable = matches!(why, Why::Unreachable);
    let now = OffsetDateTime::now_utc();
    let answer = Answer {
        status: why.status().as_u16(),
        state,
        error: format!("{title}. {hint}"),
        domain: visitor.domain().filter(|_| unreachable),
        ip: (!unreachable).then(|| visitor.ip.to_string()),
        request_id: (!id.is_empty()).then_some(id),
        time: unreachable.then(|| second(now)),
        until: match why {
            Why::Banned(left) => left.map(|left| second(now + left)),
            _ => None,
        },
    };

    let (kind, body) = if visitor.json {
        let json = serde_json::to_string(&answer).expect("only text and a number");
        ("application/json", json)
    } else {
        let page = html(&answer, title, hint, visitor.branding);
        ("text/html; charset=utf-8", page)
    };
    let mut response = Response::new(body);
    *response.status_mut() = why.status();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let retry = match why {
        Why::Banned(left) => left.map(|left| left.as_secs() + 1),
        Why::Unchecked | Why::Unreachable => Some(5),
        Why::Blocked | Why::TooLarge => None,
    };
    if let Some(seconds) = retry {
        headers.insert(header::RETRY_AFTER, seconds.into());
    }
    response
}

/// None of the values can hold markup, so none is escaped.
fn html(answer: &Answer, title: &str, hint: &str, branding: bool) -> String {
    let mut rows = format!("<div><dt>Status</dt><dd>{}</dd></div>", answer.status);
    for (label, value) in [
        ("Domain", answer.domain.as_deref()),
        ("Your IP", answer.ip.as_deref()),
        ("Request ID", answer.request_id),
        ("Time", answer.time.as_deref()),
        ("Blocked until", answer.until.as_deref()),
    ] {
        if let Some(value) = value {
            rows += &format!("<div><dt>{label}</dt><dd>{value}</dd></div>");
        }
    }
    let page = PAGE
        .replace("{title}", title)
        .replace("{hint}", hint)
        .replace("{rows}", &rows);
    if branding {
        return page;
    }
    let (before, rest) = page.split_once("<!--credit-->").expect("in the page");
    let (_, after) = rest.split_once("<!--/credit-->").expect("in the page");
    format!("{before}{after}")
}

/// Nobody needs a fraction of a second here.
fn second(time: OffsetDateTime) -> String {
    let time = time.replace_nanosecond(0).unwrap_or(time);
    time.format(&Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Why; 5] = [
        Why::Blocked,
        Why::Banned(Some(Duration::from_secs(1800))),
        Why::TooLarge,
        Why::Unchecked,
        Why::Unreachable,
    ];

    fn visitor(host: &str, accept: &str) -> Visitor {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, host.parse().unwrap());
        headers.insert(header::ACCEPT, accept.parse().unwrap());
        Visitor::new(IpAddr::from([192, 0, 2, 7]), &headers, true)
    }

    #[test]
    fn the_page_is_filled_in_and_loads_nothing() {
        for why in ALL {
            let page = answer(why, "01TEST", &visitor("shop.test:8443", "text/html")).into_body();
            assert_eq!(page.matches(why.text().1).count(), 2, "{page}");
            assert!(page.contains(&format!("<dd>{}</dd>", why.status().as_u16())));
            assert!(page.contains("<dd>01TEST</dd>"), "{page}");
            let unreachable = matches!(why, Why::Unreachable);
            assert_eq!(page.contains("<dd>shop.test</dd>"), unreachable);
            assert_eq!(page.contains("<dd>192.0.2.7</dd>"), !unreachable);
            for left in ["{title}", "{hint}", "{rows}", "{style}", "{iosevka}"] {
                assert!(!page.contains(left), "{left}");
            }
            // The visitor may be able to reach no other host.
            for loads in ["<script", "<link", "src=", "@import"] {
                assert!(!page.contains(loads), "{loads}");
            }
            assert_eq!(page.matches("url(").count(), 2);
            assert_eq!(page.matches("url(data:font/woff2;base64,").count(), 2);
            // The one link does not tell Tako which site it was on.
            assert_eq!(page.matches("href=").count(), 1);
            assert!(page.contains(r#"href="https://gettako.dev" rel="noreferrer""#));
        }
    }

    #[test]
    fn a_program_gets_json() {
        let ask = |why, id| {
            let response = answer(why, id, &visitor("shop.test", "application/json, */*"));
            assert_eq!(response.headers()["content-type"], "application/json");
            serde_json::from_str::<serde_json::Value>(response.body()).unwrap()
        };
        let blocked = serde_json::json!({
            "status": 403,
            "state": "blocked",
            "error": "This request was blocked. If this is a mistake, send these details to the site owner.",
            "ip": "192.0.2.7",
            "request_id": "01TEST",
        });
        assert_eq!(ask(Why::Blocked, "01TEST"), blocked);
        assert!(ask(Why::Banned(Some(Duration::from_secs(60))), "01TEST")["until"].is_string());
        let for_good = ask(Why::Banned(None), "01TEST");
        assert!(for_good.get("until").is_none(), "{for_good}");
        let unreachable = ask(Why::Unreachable, "");
        assert_eq!(unreachable["domain"], "shop.test");
        assert!(unreachable["time"].is_string());
        assert!(unreachable.get("request_id").is_none(), "an empty id");
    }

    #[test]
    fn a_browser_gets_html() {
        for accept in ["text/html,application/json;q=0.9", "*/*"] {
            let response = answer(Why::Blocked, "", &visitor("shop.test", accept));
            assert_eq!(
                response.headers()["content-type"],
                "text/html; charset=utf-8"
            );
            assert!(!response.body().contains("Request ID"), "an empty id");
        }
    }

    #[test]
    fn a_host_with_markup_is_not_shown() {
        let page = answer(Why::Unreachable, "", &visitor("<b>x</b>.test", "text/html"));
        assert!(!page.body().contains("<b>"));
        assert!(!page.body().contains("<dt>Domain"));
    }

    #[test]
    fn the_credit_can_be_left_out() {
        let mut visitor = visitor("shop.test", "text/html");
        visitor.branding = false;
        let page = answer(Why::Blocked, "", &visitor).into_body();
        assert!(!page.contains("Tako") && !page.contains("href="), "{page}");
        assert!(page.contains("</footer>"));
    }

    #[test]
    fn a_ban_says_when_to_come_back() {
        let why = Why::Banned(Some(Duration::from_secs(1800)));
        let response = answer(why, "", &visitor("shop.test", "text/html"));
        assert_eq!(response.headers()["retry-after"], "1801");
    }
}
