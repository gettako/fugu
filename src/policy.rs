//! What to protect and how, read from a local JSON file.

use std::{collections::HashMap, net::IpAddr, path::Path, time::Duration};

use hyper::Uri;
use ipnet::IpNet;
use serde::Deserialize;

use crate::exclusion::Exclusion;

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
    /// Refuses requests while the engine is down, in block mode.
    #[serde(default)]
    pub fail_closed: bool,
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

    pub fn needs_strict(&self) -> bool {
        self.services
            .values()
            .any(|s| s.mode != Mode::Off && s.profile == Profile::Strict)
    }
}

impl Service {
    /// The rules to skip for this path, separated by commas.
    pub fn excluded(&self, path: &str) -> String {
        let rules: Vec<&str> = self
            .exclusions
            .iter()
            .filter(|exclusion| exclusion.covers(path))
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
}
