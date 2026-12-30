//! Requests that a service refuses by their path or user agent, before the engine is asked.

use serde::Deserialize;

use crate::rules::Rule;

/// A path and everything below it, as the parts between its slashes.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Path(Vec<String>);

/// A part of a user agent, in lower case.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct Agent(String);

impl TryFrom<String> for Path {
    type Error = String;

    fn try_from(path: String) -> Result<Self, String> {
        let parts = parts(&path);
        if !path.starts_with('/') || path.contains(['*', '?', '#']) || parts.is_empty() {
            return Err(format!("blocked path {path:?} must look like /wp-admin"));
        }
        Ok(Self(parts))
    }
}

impl TryFrom<String> for Agent {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        // Shorter ones are in the names of honest browsers.
        if text.trim().len() < 3 {
            return Err(format!("blocked user agent {text:?} is too short"));
        }
        Ok(Self(text.trim().to_ascii_lowercase()))
    }
}

/// What refuses this request, as an event names it.
pub fn find(
    paths: &[Path],
    agents: &[Agent],
    path: &str,
    agent: impl FnOnce() -> String,
) -> Option<Rule> {
    let named = |name: &str| Rule {
        name: name.to_owned(),
        variables: Vec::new(),
        cut: false,
    };
    if !paths.is_empty() {
        let asked = parts(path);
        if paths.iter().any(|blocked| asked.starts_with(&blocked.0)) {
            return Some(named("fugu:path"));
        }
    }
    if !agents.is_empty() {
        let agent = agent().to_ascii_lowercase();
        if agents.iter().any(|blocked| agent.contains(&blocked.0)) {
            return Some(named("fugu:user_agent"));
        }
    }
    None
}

/// The page that the most lenient backend would show for a path. `/x/..//WP-Admin;a/%2e/` is
/// `/wp-admin` there. An exclusion does the opposite, because a mistake there lets something pass.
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
    use super::*;

    fn path(text: &str) -> Result<Path, String> {
        Path::try_from(text.to_owned())
    }

    fn agent(text: &str) -> Result<Agent, String> {
        Agent::try_from(text.to_owned())
    }

    #[test]
    fn a_path_covers_itself_and_what_is_below_in_any_disguise() {
        let paths = [path("/wp-admin").unwrap(), path("/.env").unwrap()];
        let refused = |asked: &str| find(&paths, &[], asked, String::new).map(|rule| rule.name);
        for asked in [
            "/wp-admin",
            "/wp-admin/",
            "/wp-admin/setup.php",
            "/WP-Admin",
            "//wp-admin",
            "/x/../wp-admin",
            "/./wp-admin",
            "/%77p-admin",
            "/x/%2e%2e/wp-admin",
            "/wp-admin;a=1/x",
            "/x/..\\wp-admin",
            "/.env",
            "/%2Eenv",
        ] {
            assert_eq!(refused(asked).as_deref(), Some("fugu:path"), "{asked}");
        }
        for asked in [
            "/",
            "/wp-admins",
            "/wp",
            "/blog/wp-admin",
            "/.environment",
            "/env",
            "/wp-admin/../shop",
            "/%",
            "/%zz",
            "/%ff",
        ] {
            assert_eq!(refused(asked), None, "{asked}");
        }
    }

    #[test]
    fn a_user_agent_is_found_by_a_part_of_it() {
        let agents = [agent(" SQLmap ").unwrap()];
        let refused = |sent: &str| find(&[], &agents, "/", || sent.into()).map(|rule| rule.name);
        assert_eq!(refused("sqlmap/1.9").as_deref(), Some("fugu:user_agent"));
        assert_eq!(refused("x SQLMAP").as_deref(), Some("fugu:user_agent"));
        assert_eq!(refused("Mozilla/5.0"), None);
        assert_eq!(refused(""), None);
    }

    #[test]
    fn mistakes_are_refused() {
        for text in ["", "/", "//", "/..", "wp-admin", "/a/*", "/a?b", "/a#b"] {
            assert!(path(text).is_err(), "{text}");
        }
        for text in ["", "  ", "ab", " ab "] {
            assert!(agent(text).is_err(), "{text}");
        }
    }
}
