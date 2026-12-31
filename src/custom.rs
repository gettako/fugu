//! The rules an operator wrote: who gets in unchecked, and what is refused before the engine is asked.

use std::{
    cell::OnceCell,
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ipnet::IpNet;
use serde::Deserialize;

use crate::{exclusion::stays_below, list::List, policy};

/// The first rule that matches a request decides.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(deserialize_with = "policy::id")]
    pub id: String,
    pub action: Action,
    /// Without it, the rule is for all services.
    service: Option<String>,
    /// In seconds since 1970. Without it, for good.
    until: Option<u32>,
    /// It matches when every condition of one of these groups does.
    #[serde(deserialize_with = "groups")]
    any: Vec<Vec<Condition>>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Never refused or inspected.
    Allow,
    /// Never refused, but inspected and reported as in monitor mode.
    Watch,
    Deny,
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "Raw")]
struct Condition {
    not: bool,
    test: Test,
}

#[derive(Debug)]
enum Test {
    Ip(Vec<IpNet>),
    /// The names of lists.
    List(Vec<String>),
    Path(Is, Vec<String>),
    UserAgent(Is, Vec<String>),
    Host(Is, Vec<String>),
    Method(Vec<String>),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Is {
    /// In one of these networks.
    In,
    /// On one of these lists.
    List,
    Equal,
    Contains,
    /// This path or one below it.
    Below,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    field: String,
    is: Is,
    #[serde(default)]
    not: bool,
    values: Vec<String>,
}

impl TryFrom<Raw> for Condition {
    type Error = String;

    fn try_from(raw: Raw) -> Result<Self, String> {
        let Raw {
            field,
            is,
            not,
            values,
        } = raw;
        if values.is_empty() || values.iter().any(|value| value.trim().is_empty()) {
            return Err(format!("a condition on {field} has an empty value"));
        }
        let lower = || values.iter().map(|value| value.to_lowercase()).collect();
        let test = match (field.as_str(), is) {
            ("ip", Is::In) => {
                let nets = values.iter().map(|value| {
                    value
                        .parse::<IpNet>()
                        .map_err(|_| format!("{value:?} must look like 203.0.113.0/24"))
                });
                Test::Ip(nets.collect::<Result<_, _>>()?)
            }
            ("ip", Is::List) => Test::List(values),
            ("path", Is::Equal | Is::Below) => {
                for value in &values {
                    let everything = is == Is::Below && parts(value).is_empty();
                    if !value.starts_with('/') || value.contains(['*', '?', '#']) || everything {
                        return Err(format!("path {value:?} must look like /wp-admin"));
                    }
                }
                Test::Path(is, values)
            }
            ("path", Is::Contains) => Test::Path(is, values),
            ("user_agent", Is::Equal | Is::Contains) => Test::UserAgent(is, lower()),
            ("host", Is::Equal | Is::Contains) => Test::Host(is, lower()),
            ("method", Is::Equal) => Test::Method(values),
            _ => return Err(format!("a condition on {field} cannot use {is:?}")),
        };
        Ok(Self { not, test })
    }
}

fn groups<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Vec<Condition>>, D::Error> {
    let groups = Vec::<Vec<Condition>>::deserialize(d)?;
    // An empty group would match everything.
    if groups.is_empty() || groups.iter().any(Vec::is_empty) {
        return Err(serde::de::Error::custom("a rule needs a condition"));
    }
    Ok(groups)
}

const REPORT_EVERY: Duration = Duration::from_secs(10);

/// How many requests each rule decided, by its id, since the last report.
#[derive(Default)]
pub struct Matches(Mutex<(BTreeMap<String, u32>, Option<Instant>)>);

impl Matches {
    pub fn add(&self, id: &str) {
        let counts = &mut self.0.lock().unwrap().0;
        if let Some(count) = counts.get_mut(id) {
            *count = count.saturating_add(1);
        } else {
            counts.insert(id.to_owned(), 1);
        }
    }

    /// Returns what was counted, unless there is nothing or the last report was a moment ago.
    pub fn report(&self, now: Instant) -> Option<BTreeMap<String, u32>> {
        let (counts, last) = &mut *self.0.lock().unwrap();
        if counts.is_empty() || last.is_some_and(|last| now - last < REPORT_EVERY) {
            return None;
        }
        *last = Some(now);
        Some(std::mem::take(counts))
    }
}

/// What the conditions look at.
pub struct Seen<'a> {
    pub ip: IpAddr,
    pub lists: &'a HashMap<String, List>,
    /// The address is a proxy's, which stands for many visitors.
    pub proxy: bool,
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub user_agent: &'a str,
    /// `path` as the most lenient backend reads it, once a condition asks for it.
    pub parts: OnceCell<Vec<String>>,
}

pub fn find<'a>(rules: &'a [Rule], service: &str, seen: &Seen<'_>) -> Option<&'a Rule> {
    rules.iter().find(|rule| {
        rule.service.as_deref().is_none_or(|name| name == service)
            && rule.left() != Some(Duration::ZERO)
            && rule.any.iter().any(|group| {
                let deny = rule.action == Action::Deny;
                group.iter().all(|condition| condition.holds(seen, deny))
            })
    })
}

impl Rule {
    /// How much longer it counts, or `None` for good.
    pub fn left(&self) -> Option<Duration> {
        let until = UNIX_EPOCH + Duration::from_secs(self.until?.into());
        Some(until.duration_since(SystemTime::now()).unwrap_or_default())
    }

    /// Whether it looks at nothing but the address, so that it is a ban.
    pub fn is_ban(&self) -> bool {
        let ip = |condition: &Condition| matches!(condition.test, Test::Ip(_) | Test::List(_));
        self.action == Action::Deny && self.any.iter().flatten().all(ip)
    }

    /// The names of the lists it takes.
    pub fn lists(&self) -> impl Iterator<Item = &String> {
        let conditions = self.any.iter().flatten();
        conditions.flat_map(|condition| match &condition.test {
            Test::List(names) => names.as_slice(),
            _ => &[],
        })
    }
}

impl Condition {
    fn holds(&self, seen: &Seen<'_>, deny: bool) -> bool {
        // Whoever is behind a proxy may be on the list or not.
        if seen.proxy && matches!(self.test, Test::List(_)) {
            return false;
        }
        // In doubt a request is refused, and never let in.
        self.test.holds(seen, deny != self.not) != self.not
    }
}

impl Test {
    /// `wide` also takes what only some backends read this way.
    fn holds(&self, seen: &Seen<'_>, wide: bool) -> bool {
        match self {
            Self::Ip(nets) => policy::contains(nets, seen.ip) && !(wide && seen.proxy),
            Self::List(names) => names
                .iter()
                .any(|name| seen.lists.get(name).is_some_and(|l| l.contains(seen.ip))),
            Self::Path(is, values) => values.iter().any(|value| {
                if wide {
                    seen.may_be(*is, value)
                } else {
                    seen.is_surely(*is, value)
                }
            }),
            Self::UserAgent(is, values) => text(*is, values, seen.user_agent),
            Self::Host(is, values) => {
                let host = match seen.host.rsplit_once(':') {
                    Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
                    _ => seen.host,
                };
                text(*is, values, host.trim_end_matches('.'))
            }
            Self::Method(values) => values.iter().any(|value| value == seen.method),
        }
    }
}

/// The values are in lower case already.
fn text(is: Is, values: &[String], sent: &str) -> bool {
    let sent = sent.to_lowercase();
    values.iter().any(|value| match is {
        Is::Contains => sent.contains(value),
        _ => sent == *value,
    })
}

impl Seen<'_> {
    fn may_be(&self, is: Is, value: &str) -> bool {
        let asked = self.parts.get_or_init(|| parts(self.path));
        match is {
            Is::Below => asked.starts_with(&parts(value)),
            Is::Contains => {
                let value = value.to_lowercase();
                format!("/{}", asked.join("/")).contains(&value)
                    || self.path.to_lowercase().contains(&value)
            }
            _ => *asked == parts(value),
        }
    }

    fn is_surely(&self, is: Is, value: &str) -> bool {
        let plain = self.path.strip_prefix('/').is_some_and(stays_below);
        plain
            && match is {
                Is::Below => {
                    let value = value.trim_end_matches('/');
                    self.path
                        .strip_prefix(value)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                }
                Is::Contains => self.path.contains(value),
                _ => self.path == value,
            }
    }
}

/// The page that the most lenient backend would show for a path. `/x/..//WP-Admin;a/%2e/` is
/// `/wp-admin` there.
fn parts(path: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    for part in decoded(path).split(['/', '\\']) {
        match part.split(';').next().unwrap_or_default() {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part.to_lowercase()),
        }
    }
    parts
}

fn decoded(path: &str) -> String {
    let mut out = Vec::with_capacity(path.len());
    let mut rest = path.as_bytes();
    while let [first, after @ ..] = rest {
        let digit = |i: usize| after.get(i).and_then(|b| char::from(*b).to_digit(16));
        match (first, digit(0), digit(1)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                rest = &after[2..];
            }
            _ => {
                out.push(*first);
                rest = after;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;

    #[test]
    fn matches_are_reported_together_and_not_too_often() {
        let (matches, start) = (Matches::default(), Instant::now());
        assert_eq!(matches.report(start), None);
        for id in ["01A", "01B", "01A"] {
            matches.add(id);
        }
        let counts = |list: &[(&str, u32)]| {
            Some(list.iter().map(|(id, n)| ((*id).to_owned(), *n)).collect())
        };
        assert_eq!(matches.report(start), counts(&[("01A", 2), ("01B", 1)]));
        matches.add("01B");
        assert_eq!(matches.report(start + REPORT_EVERY / 2), None);
        assert_eq!(matches.report(start + REPORT_EVERY), counts(&[("01B", 1)]));
        assert_eq!(matches.report(start + 2 * REPORT_EVERY), None);
    }

    /// A rule with one group of these conditions.
    fn rule(action: &str, conditions: &str) -> Result<Rule, serde_json::Error> {
        serde_json::from_str(&format!(
            r#"{{"id":"01A","action":"{action}","any":[[{conditions}]]}}"#
        ))
    }

    static NO_LISTS: LazyLock<HashMap<String, List>> = LazyLock::new(HashMap::new);

    fn seen(path: &str) -> Seen<'_> {
        Seen {
            ip: "203.0.113.7".parse().unwrap(),
            lists: &NO_LISTS,
            proxy: false,
            method: "GET",
            host: "Shop.example.com:443",
            path,
            user_agent: "SQLMap/1.9",
            parts: OnceCell::new(),
        }
    }

    fn matches(rule: Result<Rule, serde_json::Error>, seen: &Seen<'_>) -> bool {
        find(&[rule.unwrap()], "shop", seen).is_some()
    }

    const DISGUISES: [&str; 12] = [
        "/WP-Admin",
        "//wp-admin",
        "/x/../wp-admin",
        "/./wp-admin",
        "/%77p-admin",
        "/x/%2e%2e/wp-admin",
        "/wp-admin;a=1/x",
        "/x/..\\wp-admin",
        "/wp-admin//x",
        "/wp-admin/%2e/x",
        "/wp-admin/a;b",
        "/wp-admin/%252e",
    ];

    #[test]
    fn a_denied_path_is_found_in_any_disguise() {
        let below = r#"{"field":"path","is":"below","values":["/wp-admin","/.env"]}"#;
        let plain = ["/wp-admin", "/wp-admin/", "/wp-admin/setup.php", "/%2Eenv"];
        for path in DISGUISES.iter().chain(&plain) {
            assert!(matches(rule("deny", below), &seen(path)), "{path}");
        }
        for path in [
            "/",
            "/wp-admins",
            "/wp",
            "/blog/wp-admin",
            "/env",
            "/wp-admin/../shop",
            "/%",
            "/%zz",
            "/%ff",
        ] {
            assert!(!matches(rule("deny", below), &seen(path)), "{path}");
        }
        let equal = r#"{"field":"path","is":"equal","values":["/login"]}"#;
        assert!(matches(rule("deny", equal), &seen("/x/../LOGIN/")));
        assert!(!matches(rule("deny", equal), &seen("/login/x")));
        let part = r#"{"field":"path","is":"contains","values":[".PHP"]}"#;
        assert!(matches(rule("deny", part), &seen("/a%2ephp/b")));
        assert!(!matches(rule("deny", part), &seen("/php")));
    }

    #[test]
    fn a_disguise_never_lets_a_request_in() {
        for (is, value) in [("below", "/wp-admin"), ("contains", "wp-admin")] {
            let is =
                |not| format!(r#"{{"field":"path","is":"{is}","not":{not},"values":["{value}"]}}"#);
            for path in DISGUISES {
                assert!(!matches(rule("allow", &is(false)), &seen(path)), "{path}");
            }
            // Everything but this path is refused.
            for path in [
                "/x/../wp-admin",
                "/wp-admin/../x",
                "/wp-admin/%2e%2e/x",
                "/x",
            ] {
                assert!(matches(rule("deny", &is(true)), &seen(path)), "{path}");
            }
            // Everything but this path is allowed.
            for path in ["/wp-admin/a", "/x/../wp-admin", "/%77p-admin"] {
                assert!(!matches(rule("allow", &is(true)), &seen(path)), "{path}");
            }
            assert!(matches(rule("allow", &is(false)), &seen("/wp-admin/a%20b")));
            assert!(!matches(rule("deny", &is(true)), &seen("/wp-admin/a")));
            assert!(matches(rule("allow", &is(true)), &seen("/x")));
        }
    }

    #[test]
    fn all_conditions_of_one_group_have_to_hold() {
        let text = |ip: &str| {
            format!(
                r#"{{"id":"01A","action":"deny","any":[
                [{{"field":"ip","is":"in","not":true,"values":["{ip}"]}},
                 {{"field":"path","is":"below","values":["/admin"]}}],
                [{{"field":"method","is":"equal","values":["TRACE","GET"]}},
                 {{"field":"host","is":"equal","values":["shop.EXAMPLE.com"]}},
                 {{"field":"user_agent","is":"contains","values":["nikto","SQLmap"]}},
                 {{"field":"path","is":"equal","values":["/both"]}}]]}}"#
            )
        };
        let matches = |ip: &str, path: &str| matches(serde_json::from_str(&text(ip)), &seen(path));
        assert!(matches("198.51.100.0/24", "/admin"));
        assert!(!matches("203.0.113.0/24", "/admin"));
        assert!(!matches("198.51.100.0/24", "/"));
        assert!(matches("203.0.113.0/24", "/both"));
    }

    #[test]
    fn the_first_rule_of_the_service_that_still_counts_decides() {
        let one = |id: &str, action: &str, more: &str| -> Rule {
            serde_json::from_str(&format!(
                r#"{{"id":"{id}","action":"{action}"{more},"any":[[{{"field":"ip","is":"in","values":["203.0.113.0/24"]}}]]}}"#
            ))
            .unwrap()
        };
        let rules = [
            one("01A", "deny", r#","until":1600000000"#),
            one("01B", "deny", r#","service":"blog""#),
            one("01C", "watch", r#","until":4102444800"#),
            one("01D", "deny", ""),
        ];
        let found = |rules, service| find(rules, service, &seen("/")).map(|rule| &*rule.id);
        assert_eq!(found(&rules, "shop"), Some("01C"));
        assert_eq!(found(&rules, "blog"), Some("01B"));
        assert_eq!(found(&rules[..2], "shop"), None);
        assert!(rules[3].is_ban() && !rules[2].is_ban());
        assert_eq!(rules[3].left(), None);
        let proxy = Seen {
            proxy: true,
            ..seen("/")
        };
        assert!(find(&rules[3..], "shop", &proxy).is_none(), "many visitors");
    }

    #[test]
    fn a_rule_takes_the_addresses_of_named_lists() {
        // 203.0.113.0/24 and 2001:db8::/48, then 198.51.100.7
        let lists = r#""lists":{"a":"AYDigdgM/wGAgICAgLfDgCD//wM","b":"AYfIzbEMAA"}"#;
        let policy = |action: &str, condition: &str| {
            serde_json::from_str::<policy::Policy>(&format!(
                r#"{{"revision":1,{lists},"services":{{}},"rules":[{{"id":"01A","action":"{action}",
                "any":[[{{"field":"ip","is":"list",{condition}}}]]}}]}}"#
            ))
        };
        let hits = |action: &str, condition: &str, ip: &str, proxy: bool| {
            let policy = policy(action, condition).unwrap();
            let seen = Seen {
                ip: ip.parse().unwrap(),
                lists: &policy.lists,
                proxy,
                ..seen("/")
            };
            find(&policy.rules, "shop", &seen).is_some()
        };
        let (inside, outside) = (r#""values":["b","a"]"#, r#""not":true,"values":["a"]"#);
        for ip in [
            "203.0.113.0",
            "203.0.113.255",
            "198.51.100.7",
            "2001:db8::1",
        ] {
            assert!(hits("deny", inside, ip, false), "{ip}");
        }
        for ip in [
            "203.0.114.0",
            "203.0.112.255",
            "198.51.100.8",
            "2001:db8:1::",
        ] {
            assert!(!hits("deny", inside, ip, false), "{ip}");
            assert!(hits("deny", outside, ip, false), "{ip}");
        }
        assert!(hits("deny", inside, "::ffff:203.0.113.7", false));
        // Nobody knows who is behind a proxy.
        for (condition, ip) in [(inside, "203.0.113.7"), (outside, "192.0.2.1")] {
            assert!(!hits("deny", condition, ip, true), "{ip}");
            assert!(!hits("allow", condition, ip, true), "{ip}");
        }
        assert!(policy("deny", inside).unwrap().rules[0].is_ban());
    }

    #[test]
    fn mistakes_are_refused() {
        for condition in [
            "",
            r#"{"field":"ip","is":"in","values":[]}"#,
            r#"{"field":"ip","is":"in","values":["203.0.113.7"]}"#,
            r#"{"field":"ip","is":"in","values":["203.0.113.0/33"]}"#,
            r#"{"field":"ip","is":"equal","values":["203.0.113.0/24"]}"#,
            r#"{"field":"path","is":"in","values":["/a"]}"#,
            r#"{"field":"path","is":"below","values":["/"]}"#,
            r#"{"field":"path","is":"below","values":["/a","//"]}"#,
            r#"{"field":"path","is":"below","values":["/.."]}"#,
            r#"{"field":"path","is":"below","values":["wp-admin"]}"#,
            r#"{"field":"path","is":"below","values":["/a/*"]}"#,
            r#"{"field":"path","is":"equal","values":["/a?b"]}"#,
            r#"{"field":"user_agent","is":"contains","values":[" "]}"#,
            r#"{"field":"user_agent","is":"below","values":["abc"]}"#,
            r#"{"field":"method","is":"contains","values":["GE"]}"#,
            r#"{"field":"country","is":"equal","values":["ID"]}"#,
            r#"{"field":"path","is":"equal","values":["/a"],"or":1}"#,
        ] {
            assert!(rule("deny", condition).is_err(), "{condition}");
        }
        let fine = r#"{"field":"path","is":"equal","values":["/"]}"#;
        assert!(rule("deny", fine).is_ok());
        assert!(rule("block", fine).is_err());
        for bad in [
            r#"{"id":"01A","action":"deny","any":[]}"#,
            r#"{"id":"<b>","action":"deny","any":[[{"field":"path","is":"equal","values":["/"]}]]}"#,
        ] {
            assert!(serde_json::from_str::<Rule>(bad).is_err(), "{bad}");
        }
    }
}
