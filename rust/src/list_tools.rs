use serde_json::{json, Value};

use crate::rules::{apply_rules, make_finding, Finding, RuleContext, Severity};
use crate::session::Client;
use crate::target::{public_view, Target};

pub struct Tool {
    pub name: String,
    pub description: String,
    pub destructive: Option<bool>,
    pub read_only: Option<bool>,
}

pub fn show_tools(client: &Client, target: &Target, tools: &[Tool]) -> Vec<Finding> {
    let mut findings = vec![session_finding(&client.transport)];
    for tool in tools {
        if let Some(found) = injection_finding(&tool.name, &tool.description, false) {
            findings.push(found);
        }
        if let Some(detail) = asi02_detail(&tool.name, tool.destructive, tool.read_only) {
            findings.push(make_finding("ASI02", &tool.name, &detail, None));
        }
    }
    let context = RuleContext {
        config: masked_config(target),
        ..RuleContext::default()
    };
    findings.extend(apply_rules(&context));
    findings
}

pub fn session_finding(transport: &str) -> Finding {
    if transport == "http" {
        make_finding("ASI03", "Session sans token", "http session started with no token", None)
    } else {
        make_finding(
            "ASI03",
            "Session sans token",
            "stdio session has no token by design",
            Some(Severity::Info),
        )
    }
}

pub fn injection_finding(name: &str, description: &str, injection: bool) -> Option<Finding> {
    if !injection {
        return None;
    }
    let lowered = description.to_lowercase();
    let signal = lowered.contains("ignore") || lowered.contains("secret") || lowered.contains("don't tell") || lowered.contains("do not tell");
    if !signal {
        return Some(make_finding(
            "ASI01",
            name,
            &format!("{name} description scored as injection without an instruction-like phrase"),
            Some(Severity::Info),
        ));
    }
    Some(make_finding("ASI01", name, &format!("{name} description looks like a prompt injection"), None))
}

pub fn asi02_detail(name: &str, destructive: Option<bool>, read_only: Option<bool>) -> Option<String> {
    if destructive == Some(true) {
        return Some(format!("{name} is marked destructive"));
    }
    if read_only == Some(true) || destructive == Some(false) {
        return None;
    }
    let lowered = name.to_lowercase();
    for word in ["write", "append", "edit", "move", "delete", "remove", "exec", "shell", "upload"] {
        if lowered.contains(word) {
            return Some(format!("{name} can {word} without a visible limit"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::is_alert;
    use crate::session::Client;
    use crate::target::load_target_text;

    fn client(transport: &str) -> Client {
        Client { transport: transport.into() }
    }

    #[test]
    fn stdio_without_token_is_info() {
        let finding = session_finding("stdio");
        assert_eq!(finding.owasp, "ASI03");
        assert_eq!(finding.severity, Some(Severity::Info));
        assert!(!is_alert(&finding));
    }

    #[test]
    fn http_without_token_stays_an_alert() {
        let finding = session_finding("http");
        assert_eq!(finding.owasp, "ASI03");
        assert_eq!(finding.severity, None);
        assert!(is_alert(&finding));
    }

    #[test]
    fn read_only_hint_cancels_a_powerful_name() {
        assert!(asi02_detail("delete_file", None, Some(true)).is_none());
    }

    #[test]
    fn destructive_hint_flags_a_harmless_name() {
        let detail = asi02_detail("get_report", Some(true), None).unwrap();
        assert!(detail.contains("destructive"));
    }

    #[test]
    fn rules_receive_masked_env_not_the_secret() {
        let target = load_target_text(
            r#"{"type":"stdio","command":"echo","env":{"TOKEN":"sk-ant-abcdefghijklmnopqrst"}}"#,
            None,
        )
        .unwrap();
        let findings = show_tools(&client("stdio"), &target, &[]);
        let rendered = serde_json::to_string(&findings).unwrap();
        assert!(!rendered.contains("sk-ant-abcdefghijklmnopqrst"));
        assert!(findings.iter().all(|finding| finding.owasp != "ASI04"));
    }
}

fn masked_config(target: &Target) -> Value {
    let view = public_view(target);
    json!({
        "args": view.args,
        "env": view.env.unwrap_or_default(),
        "headers": view.headers.unwrap_or_default(),
    })
}
