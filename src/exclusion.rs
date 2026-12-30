//! Rules that are switched off for one path of one service, or for one field on it.

use serde::Deserialize;

use crate::rules::names_a_field;

/// Read from `{"path": "/notes/*", "rule": "native_rule:942100"}`, with an optional
/// `"field": "ARGS.content"`.
#[derive(Debug, Deserialize)]
#[serde(try_from = "Raw")]
pub struct Exclusion {
    path: String,
    /// The path ended in `/*`, so it stands for everything below it.
    below: bool,
    pub rule: String,
    /// As an event names it. The rule still applies to everything else in the request.
    pub field: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    path: String,
    rule: String,
    field: Option<String>,
}

impl TryFrom<Raw> for Exclusion {
    type Error = String;

    fn try_from(Raw { path, rule, field }: Raw) -> Result<Self, String> {
        let (start, below) = match path.strip_suffix('*') {
            Some(start) if start.ends_with('/') => (start, true),
            _ => (path.as_str(), false),
        };
        if !start.starts_with('/') || start.contains(['*', '?', '#']) {
            return Err(format!("path {path:?} must look like /notes or /notes/*"));
        }
        // CrowdSec gets the names in one header, separated by commas.
        let valid = match rule.strip_prefix("native_rule:") {
            Some(id) => id.parse::<u32>().is_ok(),
            None => {
                !rule.is_empty()
                    && rule
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-./".contains(&b))
            }
        };
        if !valid {
            return Err(format!("rule {rule:?} is not a name from an event"));
        }
        if let Some(field) = field.as_deref().filter(|field| !names_a_field(field)) {
            return Err(format!("field {field:?} must look like ARGS.content"));
        }
        Ok(Self {
            path: start.to_owned(),
            below,
            rule,
            field,
        })
    }
}

impl Exclusion {
    /// `path` is as the visitor sent it.
    pub fn covers(&self, path: &str) -> bool {
        if self.below {
            path.strip_prefix(&self.path).is_some_and(stays_below)
        } else {
            path == self.path
        }
    }
}

/// Whether every backend reads this as a path below the one before it. `/notes/../login` and its
/// disguises must not carry an exclusion for `/notes/*` to another page.
pub fn stays_below(rest: &str) -> bool {
    let lower = rest.to_ascii_lowercase();
    !rest.contains(['\\', ';'])
        && !["%2e", "%2f", "%5c", "%3b", "%25", "%00"]
            .iter()
            .any(|code| lower.contains(code))
        && !rest.starts_with('/')
        && !rest.contains("//")
        && !rest.split('/').any(|part| part == "." || part == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exclusion(path: &str, rule: &str) -> Result<Exclusion, serde_json::Error> {
        serde_json::from_value(serde_json::json!({"path": path, "rule": rule}))
    }

    #[test]
    fn a_path_covers_itself_only() {
        let notes = exclusion("/notes", "native_rule:942100").unwrap();
        assert!(notes.covers("/notes"));
        for path in ["/", "/notes/", "/notes/1", "/notesx", "/Notes", "/a/notes"] {
            assert!(!notes.covers(path), "{path}");
        }
    }

    #[test]
    fn a_star_covers_what_is_below() {
        let notes = exclusion("/notes/*", "native_rule:942100").unwrap();
        for path in [
            "/notes/",
            "/notes/1",
            "/notes/1/edit",
            "/notes/a%20b.html",
            "/notes/.x",
        ] {
            assert!(notes.covers(path), "{path}");
        }
        for path in ["/notes", "/notesx/1", "/login"] {
            assert!(!notes.covers(path), "{path}");
        }
    }

    #[test]
    fn a_star_does_not_reach_another_page_in_disguise() {
        let notes = exclusion("/notes/*", "native_rule:942100").unwrap();
        for path in [
            "/notes/../login",
            "/notes/..",
            "/notes/./x",
            "/notes/%2e%2e/login",
            "/notes/.%2E/login",
            "/notes/..%2flogin",
            "/notes/..%5Clogin",
            "/notes/..\\login",
            "/notes/..;/login",
            "/notes/..%3b/login",
            "/notes/%252e%252e/login",
            "/notes//login",
            "/notes/x%00",
        ] {
            assert!(!notes.covers(path), "{path}");
        }
    }

    #[test]
    fn a_field_has_a_name() {
        let read = |field: &str| {
            let entry = serde_json::json!({"path": "/", "rule": "native_rule:1", "field": field});
            serde_json::from_value::<Exclusion>(entry)
        };
        for field in [
            "ARGS.content",
            "ARGS.json.a.0.b",
            "REQUEST_COOKIES.a-b",
            "ARGS.a[]",
        ] {
            assert_eq!(read(field).unwrap().field.as_deref(), Some(field));
        }
        // An event calls a field ARGS when its name is not one that Fugu shows.
        for field in [
            "",
            "ARGS",
            "ARGS.",
            ".content",
            "content",
            "ARGS_NAMES.a",
            "ARGS.a b",
            "args.a",
        ] {
            assert!(read(field).is_err(), "{field}");
        }
    }

    #[test]
    fn mistakes_are_refused() {
        for path in [
            "",
            "notes",
            "*",
            "/no*tes",
            "/notes*",
            "/*/notes",
            "/notes?a=1",
            "/**",
        ] {
            assert!(exclusion(path, "native_rule:942100").is_err(), "{path}");
        }
        for rule in [
            "",
            "native_rule:",
            "native_rule:x",
            "native_rule:-1",
            "a,b",
            "a b",
            "a\r\nb",
        ] {
            assert!(exclusion("/", rule).is_err(), "{rule}");
        }
        assert!(exclusion("/*", "crowdsecurity/vpatch-env-access").is_ok());
    }
}
