//! What to protect and how, read from a local JSON file.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hyper::Uri;
use ipnet::IpNet;
use serde::Deserialize;

use crate::{
    ban::who,
    exclusion::Exclusion,
    refusal::{Agent, Path as BlockedPath},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: u64,
    /// Proxies in front of Traefik, such as a CDN. Their `X-Forwarded-For` entries are skipped.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    /// Names Tako on the pages for visitors.
    #[serde(default = "yes")]
    pub branding: bool,
    /// Addresses that no service refuses or inspects. They come before all bans.
    #[serde(default)]
    pub allow: Vec<IpNet>,
    /// Networks that every service in block mode shuts out.
    #[serde(default)]
    pub bans: Vec<Banned>,
    pub services: HashMap<String, Service>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Where the service is. Without it, the route says so in `X-Fugu-Backend`.
    #[serde(default, deserialize_with = "backend")]
    pub backend: Option<Uri>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub profile: Profile,
    /// Addresses that skip the engine.
    #[serde(default)]
    pub allow: Vec<IpNet>,
    /// Rules that do not apply to a path.
    #[serde(default)]
    pub exclusions: Vec<Exclusion>,
    /// How long an address is shut out after many matches. Without it, never.
    #[serde(default, deserialize_with = "length")]
    pub ban: Option<Duration>,
    /// Addresses to shut out until a given time, whatever they send.
    #[serde(default, deserialize_with = "shut_out")]
    pub bans: HashMap<IpAddr, ShutOut>,
    /// The ids of bans that end now, though Fugu began them itself.
    #[serde(default)]
    pub lifted: HashSet<String>,
    /// Paths that are refused without asking the engine, with all below them.
    #[serde(default)]
    pub block_paths: Vec<BlockedPath>,
    /// The same for parts of a user agent.
    #[serde(default)]
    pub block_agents: Vec<Agent>,
    /// Refuses requests while the engine is down, in block mode.
    #[serde(default)]
    pub fail_closed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Banned {
    #[serde(deserialize_with = "ban_id")]
    id: String,
    network: IpNet,
    /// In seconds since 1970. Without it, for good.
    until: Option<u32>,
}

#[derive(Debug, PartialEq)]
pub struct ShutOut {
    pub id: String,
    pub until: SystemTime,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    #[default]
    Monitor,
    Block,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Standard,
    Strict,
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        serde_json::from_slice(&text).map_err(|e| format!("parse {}: {e}", path.display()))
    }

    /// The ban on this address in all services that lasts longest, and how much longer. That is `None`
    /// for one without an end.
    pub fn shuts_out(&self, ip: IpAddr) -> Option<(String, Option<Duration>)> {
        let (ip, now) = (ip.to_canonical(), SystemTime::now());
        self.bans
            .iter()
            .filter(|ban| ban.network.contains(&ip))
            .filter_map(|ban| match ban.until {
                None => Some((ban, None)),
                Some(until) => {
                    let until = UNIX_EPOCH + Duration::from_secs(until.into());
                    let left = until.duration_since(now).ok()?;
                    (!left.is_zero()).then_some((ban, Some(left)))
                }
            })
            .max_by_key(|(_, left)| left.unwrap_or(Duration::MAX))
            .map(|(ban, left)| (ban.id.clone(), left))
    }

    pub fn needs_strict(&self) -> bool {
        self.services
            .values()
            .any(|s| s.mode != Mode::Off && s.profile == Profile::Strict)
    }
}

impl Service {
    /// The id of the ban the policy holds against this address, and how much longer it lasts.
    pub fn shuts_out(&self, ip: IpAddr) -> Option<(String, Duration)> {
        let ban = self.bans.get(&who(ip))?;
        let left = ban.until.duration_since(SystemTime::now()).ok()?;
        (!left.is_zero()).then(|| (ban.id.clone(), left))
    }

    /// The rules to skip in single fields of this path.
    pub fn excluded_fields(&self, path: &str) -> Vec<(String, String)> {
        self.exclusions
            .iter()
            .filter(|exclusion| exclusion.covers(path))
            .filter_map(|e| Some((e.rule.clone(), e.field.clone()?)))
            .collect()
    }

    /// The rules to skip for all of this path, separated by commas.
    pub fn excluded(&self, path: &str) -> String {
        let rules: Vec<&str> = self
            .exclusions
            .iter()
            .filter(|exclusion| exclusion.field.is_none() && exclusion.covers(path))
            .map(|exclusion| exclusion.rule.as_str())
            .collect();
        rules.join(",")
    }
}

pub fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    nets.iter().any(|net| net.contains(&ip))
}

fn yes() -> bool {
    true
}

fn backend<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Uri>, D::Error> {
    let text = String::deserialize(d)?;
    parse_backend(&text).map(Some).ok_or_else(|| {
        serde::de::Error::custom(format!("backend {text:?} must look like http://host:port"))
    })
}

pub fn parse_backend(text: &str) -> Option<Uri> {
    let uri: Uri = text.parse().ok()?;
    let plain = uri.scheme_str() == Some("http") && uri.path() == "/" && uri.query().is_none();
    plain.then_some(uri)
}

/// Reads the bans, and keeps the longest for each address.
fn shut_out<'de, D: serde::Deserializer<'de>>(d: D) -> Result<HashMap<IpAddr, ShutOut>, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Line {
        id: String,
        address: IpAddr,
        /// In seconds since 1970.
        until: u32,
    }
    let mut bans = HashMap::new();
    for Line { id, address, until } in Vec::<Line>::deserialize(d)? {
        check_id(&id).map_err(serde::de::Error::custom)?;
        let until = UNIX_EPOCH + Duration::from_secs(until.into());
        let address = who(address);
        if bans
            .get(&address)
            .is_none_or(|kept: &ShutOut| kept.until < until)
        {
            bans.insert(address, ShutOut { id, until });
        }
    }
    Ok(bans)
}

/// The visitor sees it on the page.
fn check_id(id: &str) -> Result<(), String> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(format!("the id {id:?} of a ban must be letters and digits"));
    }
    Ok(())
}

fn ban_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let id = String::deserialize(d)?;
    check_id(&id).map_err(serde::de::Error::custom)?;
    Ok(id)
}

/// Reads `30m` or `4h`.
fn length<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
    let text = String::deserialize(d)?;
    let minutes = |number: &str, unit: u64| {
        let digits = number.bytes().all(|b| b.is_ascii_digit());
        let number = number.parse::<u16>().ok().filter(|n| digits && *n > 0)?;
        Some(Duration::from_secs(60 * unit * u64::from(number)))
    };
    let length = match (text.strip_suffix('m'), text.strip_suffix('h')) {
        (Some(number), _) => minutes(number, 1),
        (_, Some(number)) => minutes(number, 60),
        _ => None,
    };
    length
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom(format!("ban {text:?} must look like 30m or 4h")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<Policy, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn a_new_service_starts_in_monitor_mode() {
        let policy =
            parse(r#"{"revision":1,"services":{"a":{"backend":"http://app:3000"}}}"#).unwrap();
        assert_eq!(policy.services["a"].mode, Mode::Monitor);
        assert_eq!(policy.services["a"].profile, Profile::Standard);
        assert_eq!(policy.services["a"].ban, None);
    }

    #[test]
    fn a_ban_has_a_length() {
        for (text, minutes) in [("1m", 1), ("30m", 30), ("4h", 240), ("65535h", 3_932_100)] {
            let json = format!(
                r#"{{"revision":1,"services":{{"a":{{"backend":"http://app","ban":"{text}"}}}}}}"#
            );
            let length = Duration::from_secs(minutes * 60);
            assert_eq!(parse(&json).unwrap().services["a"].ban, Some(length));
        }
    }

    #[test]
    fn mistakes_are_refused() {
        for service in [
            r#"{"backend":"https://app"}"#,
            r#"{"backend":"http://app/path"}"#,
            r#"{"backend":"app:3000"}"#,
            r#"{"backend":"http://app","mode":"blok"}"#,
            r#"{"backend":"http://app","fail_closed":"yes"}"#,
            r#"{"backend":"http://app","allow":["10.0.0.0/99"]}"#,
            r#"{"backend":"http://app","ban":true}"#,
            r#"{"backend":"http://app","ban":""}"#,
            r#"{"backend":"http://app","ban":"4"}"#,
            r#"{"backend":"http://app","ban":"h"}"#,
            r#"{"backend":"http://app","ban":"0h"}"#,
            r#"{"backend":"http://app","ban":"+4h"}"#,
            r#"{"backend":"http://app","ban":"-4h"}"#,
            r#"{"backend":"http://app","ban":"65536h"}"#,
        ] {
            let json = format!(r#"{{"revision":1,"services":{{"a":{service}}}}}"#);
            assert!(parse(&json).is_err(), "accepted {service}");
        }
    }

    #[test]
    fn bans_name_an_address_or_its_ipv6_network() {
        let bans = |list: &str| {
            let json = format!(
                r#"{{"revision":1,"services":{{"a":{{"bans":[{list}],"lifted":["01A"]}}}}}}"#
            );
            parse(&json).map(|mut policy| policy.services.remove("a").unwrap())
        };
        let service = bans(
            r#"{"id":"01B","address":"203.0.113.7","until":4102444800},
               {"id":"01C","address":"2001:db8::1","until":4102444800},
               {"id":"01D","address":"2001:db8::2","until":4102444700},
               {"id":"01E","address":"203.0.113.8","until":1600000000}"#,
        )
        .unwrap();
        let id = |ip: &str| service.shuts_out(ip.parse().unwrap()).map(|(id, _)| id);
        assert_eq!(id("203.0.113.7").as_deref(), Some("01B"));
        assert_eq!(id("::ffff:203.0.113.7").as_deref(), Some("01B"));
        assert_eq!(id("2001:db8::ffff").as_deref(), Some("01C"), "the longest");
        assert_eq!(id("203.0.113.8"), None, "over");
        assert_eq!(id("203.0.113.9"), None);
        assert!(service.lifted.contains("01A"));
        for bad in [
            r#"{"id":"01B","address":"203.0.113.0/24","until":4102444800}"#,
            r#"{"id":"<b>","address":"203.0.113.7","until":4102444800}"#,
            r#"{"id":"","address":"203.0.113.7","until":4102444800}"#,
            r#"{"id":"01B","address":"203.0.113.7","until":-1}"#,
            r#"{"id":"01B","address":"203.0.113.7"}"#,
        ] {
            assert!(bans(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_network_is_banned_for_a_time_or_for_good() {
        let policy = parse(
            r#"{"revision":1,"services":{},"bans":[
                {"id":"01A","network":"203.0.113.0/24","until":4102444800},
                {"id":"01B","network":"203.0.113.7/32"},
                {"id":"01C","network":"198.51.100.0/24","until":1600000000},
                {"id":"01D","network":"2001:db8::/32"}]}"#,
        )
        .unwrap();
        let ban = |ip: &str| policy.shuts_out(ip.parse().unwrap());
        assert!(matches!(ban("203.0.113.1"), Some((id, Some(_))) if id == "01A"));
        assert!(matches!(ban("::ffff:203.0.113.1"), Some((id, _)) if id == "01A"));
        assert_eq!(
            ban("203.0.113.7"),
            Some(("01B".into(), None)),
            "the longest"
        );
        assert_eq!(ban("198.51.100.1"), None, "over");
        assert_eq!(ban("203.0.114.1"), None);
        assert_eq!(ban("2001:db8:ffff::1"), Some(("01D".into(), None)));
        for bad in [
            r#"{"id":"01A","network":"203.0.113.7"}"#,
            r#"{"id":"01A","network":"203.0.113.0/33"}"#,
            r#"{"id":"<b>","network":"203.0.113.0/24"}"#,
            r#"{"id":"01A","network":"203.0.113.0/24","until":-1}"#,
            r#"{"id":"01A","network":"203.0.113.0/24","for":"1h"}"#,
        ] {
            let json = format!(r#"{{"revision":1,"services":{{}},"bans":[{bad}]}}"#);
            assert!(parse(&json).is_err(), "{bad}");
        }
    }
}
