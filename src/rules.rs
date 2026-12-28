//! The matched rules, which `crowdsec/fugu.yaml` puts in the answer of the engine.

use serde::{Deserialize, Serialize};

const PREFIX: &str = "fugu:";
const MAX_RULES: usize = 16;
const MAX_VARIABLES: usize = 8;
const MAX_NAME: usize = 64;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Rule {
    pub name: String,
    pub variables: Vec<String>,
    /// It matched more variables than these.
    #[serde(skip)]
    pub cut: bool,
}

impl Rule {
    /// Whether it matched nothing but these fields.
    pub fn is_only_in(&self, fields: &[&str]) -> bool {
        !self.cut
            && !self.variables.is_empty()
            && self.variables.iter().all(|v| fields.contains(&v.as_str()))
    }
}

#[derive(Deserialize)]
struct Answer {
    action: String,
}

/// Empty when the answer names no rules. That must not change the verdict.
pub fn parse(answer: &[u8]) -> Vec<Rule> {
    let Ok(answer) = serde_json::from_slice::<Answer>(answer) else {
        return Vec::new();
    };
    let list = answer.action.strip_prefix(PREFIX).unwrap_or("[]");
    let mut rules: Vec<Rule> = serde_json::from_str(list).unwrap_or_default();
    rules.truncate(MAX_RULES);
    for rule in &mut rules {
        rule.cut = rule.variables.len() > MAX_VARIABLES;
        rule.variables.truncate(MAX_VARIABLES);
        for variable in &mut rule.variables {
            shorten(variable);
        }
    }
    rules
}

/// `ARGS.email` names a field, but the visitor chooses that name. A body that is not really a form
/// even ends up as one long name, so only names that look like a field are kept.
fn shorten(variable: &mut String) {
    if let Some((collection, _)) = variable.split_once('.')
        && !names_a_field(variable)
    {
        variable.truncate(collection.len());
    }
}

/// Whether it is a collection and the name of a field, such as `ARGS.email`.
pub fn names_a_field(variable: &str) -> bool {
    variable.split_once('.').is_some_and(|(collection, name)| {
        !collection.is_empty()
            && collection
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_')
            && !collection.ends_with("_NAMES")
            && (1..=MAX_NAME).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variable(name: &str) -> String {
        let list = serde_json::json!([{"name": "rule", "variables": [name]}]).to_string();
        let answer = serde_json::json!({"action": format!("fugu:{list}"), "http_status": 403});
        parse(answer.to_string().as_bytes())
            .remove(0)
            .variables
            .remove(0)
    }

    #[test]
    fn field_names_are_kept_and_content_is_not() {
        assert_eq!(variable("REQUEST_FILENAME"), "REQUEST_FILENAME");
        assert_eq!(variable("ARGS.email"), "ARGS.email");
        assert_eq!(variable("ARGS.json.items.0.name"), "ARGS.json.items.0.name");
        assert_eq!(variable("ARGS.my password is hunter2"), "ARGS");
        assert_eq!(variable("ARGS_NAMES.hunter2"), "ARGS_NAMES");
        assert_eq!(variable(&format!("ARGS.{}", "a".repeat(65))), "ARGS");
    }

    #[test]
    fn a_rule_is_only_in_a_field_when_all_it_matched_is() {
        let rule = |variables: &[&str]| {
            let list = serde_json::json!([{"name": "rule", "variables": variables}]).to_string();
            let answer = serde_json::json!({"action": format!("fugu:{list}")});
            parse(answer.to_string().as_bytes()).remove(0)
        };
        let fields = ["ARGS.content", "ARGS.title"];
        assert!(rule(&["ARGS.content"]).is_only_in(&fields));
        assert!(rule(&["ARGS.content", "ARGS.title", "ARGS.content"]).is_only_in(&fields));
        for variables in [
            &[][..],
            &["ARGS.id"],
            &["ARGS.content", "ARGS.id"],
            &["ARGS.content", "REQUEST_COOKIES.content"],
            &["ARGS.content", "ARGS.a weird name"],
            &["ARGS_NAMES.content"],
            &["ARGS.Content"],
        ] {
            assert!(!rule(variables).is_only_in(&fields), "{variables:?}");
        }
        // The same field many times must not hide another one behind the end of the list.
        let mut many = vec!["ARGS.content"; MAX_VARIABLES];
        assert!(rule(&many).is_only_in(&fields));
        many.push("ARGS.id");
        assert!(!rule(&many).is_only_in(&fields));
    }

    #[test]
    fn an_answer_without_rules_is_fine() {
        for answer in [
            r#"{"action":"ban","http_status":403}"#,
            r#"{"action":"fugu:not json"}"#,
            r#"{"action":7}"#,
            "",
        ] {
            assert_eq!(parse(answer.as_bytes()), []);
        }
    }
}
