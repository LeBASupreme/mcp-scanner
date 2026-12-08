use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Debug)]
pub enum TargetError {
    Config(String),
    Private(String),
    ActiveRefused(String),
}

#[derive(Debug, Clone, Copy)]
pub struct ScanLimits {
    pub startup: f64,
    pub request: f64,
    pub scan: f64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self { startup: 20.0, request: 30.0, scan: 120.0 }
    }
}

#[derive(Debug, Clone)]
pub struct StdioTarget {
    pub command: String,
    pub args: Vec<String>,
    pub env: Option<HashMap<String, String>>,
    pub cwd: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HttpTarget {
    pub url: String,
    pub headers: Option<HashMap<String, String>>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Target {
    Stdio(StdioTarget),
    Http(HttpTarget),
}

#[derive(Debug, Deserialize)]
struct RawLeaf {
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    env: Option<HashMap<String, String>>,
    cwd: Option<String>,
    url: Option<String>,
    headers: Option<HashMap<String, String>>,
    name: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
}

pub fn load_target_text(text: &str, server: Option<&str>) -> Result<Target, TargetError> {
    let raw: Value = serde_json::from_str(text)
        .map_err(|_| TargetError::Config("target config is not valid JSON".into()))?;
    parse_target(&raw, server)
}

fn parse_target(raw: &Value, server: Option<&str>) -> Result<Target, TargetError> {
    let object = raw.as_object().ok_or_else(|| {
        TargetError::Config("target config must be a JSON object".into())
    })?;
    if let Some(servers) = object.get("mcpServers") {
        return parse_servers(servers, server);
    }
    one_target(object, None)
}

fn parse_servers(servers: &Value, server: Option<&str>) -> Result<Target, TargetError> {
    let servers = servers.as_object().filter(|map| !map.is_empty()).ok_or_else(|| {
        TargetError::Config("mcpServers must be a non-empty object".into())
    })?;
    let name = match server {
        Some(name) => name.to_string(),
        None if servers.len() == 1 => servers.keys().next().unwrap().clone(),
        None => {
            let names = servers.keys().cloned().collect::<Vec<_>>().join(", ");
            return Err(TargetError::Config(format!(
                "several MCP servers, choose one with --server: {names}"
            )));
        }
    };
    let entry = servers.get(&name).ok_or_else(|| {
        TargetError::Config(format!("unknown MCP server: {name}"))
    })?;
    let entry = entry.as_object().ok_or_else(|| {
        TargetError::Config("target entry must be an object".into())
    })?;
    one_target(entry, Some(name))
}

fn one_target(entry: &Map<String, Value>, name: Option<String>) -> Result<Target, TargetError> {
    let leaf: RawLeaf = serde_json::from_value(Value::Object(entry.clone())).map_err(|_| {
        TargetError::Config("target entry must be an object of strings".into())
    })?;
    let kind = leaf.kind.clone().or_else(|| {
        if leaf.command.is_some() {
            Some("stdio".into())
        } else if leaf.url.is_some() {
            Some("http".into())
        } else {
            None
        }
    });
    match kind.as_deref() {
        Some("stdio") => Ok(Target::Stdio(stdio_from(leaf, name)?)),
        Some("http") => Ok(Target::Http(http_from(leaf, name)?)),
        _ => Err(TargetError::Config("target type must be stdio or http".into())),
    }
}

fn stdio_from(leaf: RawLeaf, name: Option<String>) -> Result<StdioTarget, TargetError> {
    let command = leaf.command.unwrap_or_default();
    if command.trim().is_empty() {
        return Err(TargetError::Config("stdio target requires a command".into()));
    }
    Ok(StdioTarget {
        command,
        args: leaf.args,
        env: leaf.env,
        cwd: leaf.cwd,
        name: name.or(leaf.name),
    })
}

fn http_from(leaf: RawLeaf, name: Option<String>) -> Result<HttpTarget, TargetError> {
    let url = leaf.url.unwrap_or_default();
    if url.trim().is_empty() {
        return Err(TargetError::Config("http target requires a url".into()));
    }
    Ok(HttpTarget { url, headers: leaf.headers, name: name.or(leaf.name) })
}

pub fn is_lab(target: &Target) -> bool {
    match target {
        Target::Stdio(stdio) => stdio.args.iter().any(|arg| arg.contains("mcp-lab-filesystem")),
        Target::Http(_) => false,
    }
}

#[derive(Debug)]
pub struct PublicTarget {
    pub kind: &'static str,
    pub name: Option<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub env: Option<HashMap<String, String>>,
    pub headers: Option<HashMap<String, String>>,
    pub cwd: Option<String>,
}

pub fn public_view(target: &Target) -> PublicTarget {
    match target {
        Target::Stdio(stdio) => PublicTarget {
            kind: "stdio",
            name: stdio.name.clone(),
            command: Some(stdio.command.clone()),
            args: stdio.args.clone(),
            url: None,
            env: mask(stdio.env.as_ref()),
            headers: None,
            cwd: stdio.cwd.clone(),
        },
        Target::Http(http) => PublicTarget {
            kind: "http",
            name: http.name.clone(),
            command: None,
            args: Vec::new(),
            url: Some(http.url.clone()),
            env: None,
            headers: mask(http.headers.as_ref()),
            cwd: None,
        },
    }
}

fn mask(values: Option<&HashMap<String, String>>) -> Option<HashMap<String, String>> {
    values.map(|map| map.keys().map(|key| (key.clone(), "***".into())).collect())
}

pub fn secret_values(target: &Target) -> Vec<&str> {
    let map = match target {
        Target::Stdio(stdio) => stdio.env.as_ref(),
        Target::Http(http) => http.headers.as_ref(),
    };
    match map {
        Some(values) => values.values().filter(|value| !value.is_empty()).map(String::as_str).collect(),
        None => Vec::new(),
    }
}

pub fn scrub(text: &str, secrets: &[&str]) -> String {
    let mut text = text.to_string();
    for secret in secrets {
        text = text.replace(secret, "***");
    }
    text
}

pub trait Resolver {
    fn lookup(&self, host: &str) -> Result<Vec<String>, TargetError>;
}

pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn lookup(&self, host: &str) -> Result<Vec<String>, TargetError> {
        let addresses = (host, 0).to_socket_addrs().map_err(|_| {
            TargetError::Private("DNS lookup failed".into())
        })?;
        Ok(addresses.map(|addr| addr.ip().to_string()).collect())
    }
}

pub struct FixedResolver {
    pub addresses: Vec<String>,
}

impl Resolver for FixedResolver {
    fn lookup(&self, _host: &str) -> Result<Vec<String>, TargetError> {
        Ok(self.addresses.clone())
    }
}

pub fn assert_public_url(
    url: &str,
    allow_private: bool,
    resolver: &impl Resolver,
) -> Result<(), TargetError> {
    let (scheme, host) = scheme_and_host(url).ok_or_else(|| {
        TargetError::Private("URL scheme must be http or https".into())
    })?;
    if scheme != "http" && scheme != "https" {
        return Err(TargetError::Private("URL scheme must be http or https".into()));
    }
    if allow_private {
        return Ok(());
    }
    if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") || is_private_ip(&host) {
        return Err(TargetError::Private("refusing a private or local address".into()));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let addresses = resolver.lookup(&host)?;
    if addresses.is_empty() || addresses.iter().any(|addr| is_private_ip(addr)) {
        return Err(TargetError::Private("refusing a private or local address".into()));
    }
    Ok(())
}

fn scheme_and_host(url: &str) -> Option<(&str, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let hostport = rest.rsplit('@').next().unwrap_or(rest);
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next()?.to_string()
    } else {
        hostport.split(':').next()?.to_string()
    };
    if host.is_empty() { None } else { Some((scheme, host)) }
}

fn is_private_ip(value: &str) -> bool {
    let Ok(ip) = value.parse::<IpAddr>() else { return false };
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if v6 == Ipv6Addr::LOCALHOST {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            (v6.octets()[0] & 0xfe) == 0xfc
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 127 || a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || (a == 169 && b == 254)
}

pub fn transport_name(target: &Target) -> &'static str {
    match target {
        Target::Stdio(_) => "stdio",
        Target::Http(_) => "http",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stdio_and_http() {
        let stdio = load_target_text(
            r#"{"type":"stdio","command":"uvx","args":["some-mcp"],"env":{"TOKEN":"secret-value"},"cwd":"/tmp/work"}"#,
            None,
        )
        .unwrap();
        let Target::Stdio(stdio) = stdio else { panic!("stdio") };
        assert_eq!(stdio.command, "uvx");
        assert_eq!(stdio.env.unwrap().get("TOKEN").map(String::as_str), Some("secret-value"));

        let http = load_target_text(
            r#"{"type":"http","url":"https://mcp.example/mcp","headers":{"Authorization":"secret-value"}}"#,
            None,
        )
        .unwrap();
        let Target::Http(http) = http else { panic!("http") };
        assert_eq!(http.url, "https://mcp.example/mcp");
    }

    #[test]
    fn mcp_servers_need_a_choice_when_several() {
        let raw = r#"{"mcpServers":{"local":{"command":"echo","args":["a"]},"remote":{"url":"https://mcp.example/mcp"}}}"#;
        let error = load_target_text(raw, None).unwrap_err();
        let TargetError::Config(message) = error else { panic!("config") };
        assert!(message.contains("--server"));
        let chosen = load_target_text(raw, Some("remote")).unwrap();
        let Target::Http(http) = chosen else { panic!("http") };
        assert_eq!(http.name.as_deref(), Some("remote"));
    }

    #[test]
    fn invalid_config_is_a_clear_error() {
        let error = load_target_text(r#"{"type":"stdio","args":[]}"#, None).unwrap_err();
        let TargetError::Config(message) = error else { panic!("config") };
        assert!(message.contains("command"));
        let error = load_target_text("{", None).unwrap_err();
        let TargetError::Config(message) = error else { panic!("config") };
        assert!(message.contains("JSON"));
    }

    #[test]
    fn public_view_hides_env_and_headers() {
        let target = load_target_text(
            r#"{"type":"stdio","name":"notes","command":"npx","args":["server"],"env":{"API_KEY":"sk-ant-abcdefghijklmnopqrst"}}"#,
            None,
        )
        .unwrap();
        let view = public_view(&target);
        let rendered = serde_json::to_string(&view.env).unwrap();
        assert!(!rendered.contains("sk-ant-abcdefghijklmnopqrst"));
        assert_eq!(view.env.unwrap().get("API_KEY").map(String::as_str), Some("***"));

        let http = load_target_text(
            r#"{"type":"http","url":"https://mcp.example/mcp","headers":{"Authorization":"Bearer secret"}}"#,
            None,
        )
        .unwrap();
        let view = public_view(&http);
        let rendered = serde_json::to_string(&view.headers).unwrap();
        assert!(!rendered.contains("Bearer secret"));
        assert_eq!(view.headers.unwrap().get("Authorization").map(String::as_str), Some("***"));
    }
}
