use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub name: String,
    pub owasp: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

pub fn make_finding(owasp: &str, name: &str, detail: &str, severity: Option<Severity>) -> Finding {
    Finding {
        name: name.to_string(),
        owasp: owasp.to_string(),
        detail: detail.to_string(),
        severity,
    }
}

pub fn is_alert(finding: &Finding) -> bool {
    match finding.severity {
        None | Some(Severity::High | Severity::Medium | Severity::Low) => true,
        Some(Severity::Info) => false,
    }
}

#[derive(Debug, Default)]
pub struct RuleContext {
    pub config: Value,
    pub extensions: Vec<String>,
    pub skill_uris: Vec<String>,
    pub asks_for_password: bool,
    pub task_without_cancel: bool,
    pub oauth_open: bool,
}

pub trait Rule {
    fn run(&self, context: &RuleContext) -> Vec<Finding>;
}

struct Secrets;
struct Skills;
struct Elicitation;
struct Tasks;
struct Oauth;

impl Rule for Secrets {
    fn run(&self, context: &RuleContext) -> Vec<Finding> {
        if context.config.is_null() {
            return Vec::new();
        }
        let mut values = Vec::new();
        walk_strings(&context.config, "", &mut values);
        let mut findings = Vec::new();
        for (location, value) in values {
            if let Some((kind, prefix)) = match_secret(&value) {
                let place = if location.is_empty() { "config".to_string() } else { location };
                findings.push(make_finding(
                    "ASI04",
                    &place,
                    &format!("{kind} at {place} prefix {prefix}"),
                    None,
                ));
            }
        }
        findings
    }
}

impl Rule for Skills {
    fn run(&self, context: &RuleContext) -> Vec<Finding> {
        const EXTENSION: &str = "io.modelcontextprotocol/skills";
        if !context.extensions.iter().any(|item| item == EXTENSION) {
            return Vec::new();
        }
        if !context.skill_uris.iter().any(|uri| uri.starts_with("skill://")) {
            return vec![make_finding(
                "ASI05",
                EXTENSION,
                "couverture partielle : le SDK 2.3.0 ne sait pas appeler skills/list",
                Some(Severity::Info),
            )];
        }
        Vec::new()
    }
}

impl Rule for Elicitation {
    fn run(&self, context: &RuleContext) -> Vec<Finding> {
        if context.asks_for_password {
            return vec![make_finding("ASI06", "password", "field asks for a password", None)];
        }
        Vec::new()
    }
}

impl Rule for Tasks {
    fn run(&self, context: &RuleContext) -> Vec<Finding> {
        if context.task_without_cancel {
            return vec![make_finding("ASI07", "tasks", "is missing cancel", Some(Severity::Medium))];
        }
        Vec::new()
    }
}

impl Rule for Oauth {
    fn run(&self, context: &RuleContext) -> Vec<Finding> {
        if context.oauth_open {
            return vec![make_finding("ASI08", "registration", "open registration", None)];
        }
        Vec::new()
    }
}

fn patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            ("Anthropic", Regex::new(r"sk-ant-[A-Za-z0-9_-]{20,}").unwrap()),
            ("OpenAI", Regex::new(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}").unwrap()),
            ("Stripe live", Regex::new(r"sk_live_[A-Za-z0-9]{16,}").unwrap()),
            ("Stripe test", Regex::new(r"sk_test_[A-Za-z0-9]{16,}").unwrap()),
            ("GitHub PAT", Regex::new(r"github_pat_[A-Za-z0-9_]{30,}").unwrap()),
            ("GitHub", Regex::new(r"gh[pousr]_[A-Za-z0-9]{30,}").unwrap()),
            ("AWS", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
            ("Slack", Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap()),
            ("PEM private key", Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap()),
        ]
    }).as_slice()
}

fn walk_strings(value: &Value, location: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(text) => out.push((location.to_string(), text.clone())),
        Value::Object(map) => {
            for (key, item) in map {
                if location.is_empty() && key == "env" && item.is_object() {
                    for (env_key, env_value) in item.as_object().unwrap() {
                        walk_strings(env_value, &format!("env.{env_key}"), out);
                    }
                } else if location.is_empty() && key == "args" && item.is_array() {
                    for (index, arg) in item.as_array().unwrap().iter().enumerate() {
                        walk_strings(arg, &format!("args[{index}]"), out);
                    }
                } else {
                    let child = if location.is_empty() { key.clone() } else { format!("{location}.{key}") };
                    walk_strings(item, &child, out);
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                walk_strings(item, &format!("{location}[{index}]"), out);
            }
        }
        _ => {}
    }
}

fn match_secret(value: &str) -> Option<(&'static str, String)> {
    for (kind, pattern) in patterns() {
        if let Some(found) = pattern.find(value) {
            let prefix: String = found.as_str().chars().take(4).collect();
            return Some((*kind, prefix));
        }
    }
    None
}

pub fn apply_rules(context: &RuleContext) -> Vec<Finding> {
    let rules: Vec<&dyn Rule> = vec![&Secrets, &Skills, &Elicitation, &Tasks, &Oauth];
    rules.into_iter().flat_map(|rule| rule.run(context)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn secrets_of(config: Value) -> Vec<Finding> {
        Secrets.run(&RuleContext { config, ..RuleContext::default() })
    }

    #[test]
    fn each_pattern_and_anthropic_is_not_openai() {
        let config = json!({
            "env": {
                "ANTHROPIC_API_KEY": "sk-ant-aaaaaaaaaaaaaaaaaaaa",
                "OPENAI_API_KEY": "sk-bbbbbbbbbbbbbbbbbbbb",
                "OPENAI_PROJECT_KEY": "sk-proj-cccccccccccccccccccc",
                "STRIPE_LIVE": "sk_live_dddddddddddddddd",
                "STRIPE_TEST": "sk_test_eeeeeeeeeeeeeeee",
                "GITHUB_PAT": "github_pat_ffffffffffffffffffffffffffffff",
                "GITHUB_TOKEN": "ghp_gggggggggggggggggggggggggggggg",
                "AWS_ACCESS_KEY_ID": "AKIAHHHHHHHHHHHHHHHH",
                "SLACK_TOKEN": "xoxb-iiiiiiiiii",
                "PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----\nNOT-THE-KEY-BODY\n-----END PRIVATE KEY-----"
            },
            "args": ["--token", "sk-ant-aaaaaaaaaaaaaaaaaaaa"]
        });
        let findings = secrets_of(config);
        let details: Vec<_> = findings.iter().map(|item| item.detail.as_str()).collect();
        for kind in ["Anthropic ", "OpenAI ", "Stripe live ", "Stripe test ", "GitHub PAT ", "AWS ", "Slack ", "PEM private key "] {
            assert!(details.iter().any(|detail| detail.starts_with(kind)), "{kind}");
        }
        assert!(details.iter().any(|detail| detail.starts_with("GitHub ") && !detail.contains("PAT")));
        let anthropic: Vec<_> = findings.iter().filter(|item| item.name == "env.ANTHROPIC_API_KEY").collect();
        assert_eq!(anthropic.len(), 1);
        assert!(anthropic[0].detail.starts_with("Anthropic "));
        assert!(!anthropic[0].detail.contains("OpenAI"));
        assert!(anthropic[0].detail.contains("prefix sk-a"));
        let rendered = serde_json::to_string(&findings).unwrap();
        assert!(!rendered.contains("NOT-THE-KEY-BODY"));
        assert!(!rendered.contains("sk-ant-aaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn sk_learn_is_not_a_secret() {
        let findings = secrets_of(json!({"env": {"NOTE": "use sk-learn for the model"}}));
        assert!(findings.is_empty());
    }
}
