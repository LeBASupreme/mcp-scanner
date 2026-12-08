mod guard;
mod list_tools;
mod rules;
mod session;
mod target;

use std::path::Path;

fn main() {
    let sample = r#"{"type":"stdio","command":"echo","args":["hi"],"env":{"TOKEN":"sk-ant-abcdefghijklmnopqrst"}}"#;
    let target = target::load_target_text(sample, None).expect("config");
    let view = target::public_view(&target);
    let _ = guard::require_active_local(&target, Path::new("."));
    let findings = session::run_bounded(&target, target::ScanLimits::default(), false, |client| {
        list_tools::show_tools(client, &target, &[])
    });
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../findings.json");
    write_findings(&path, &view, &findings).expect("write findings");
    let alerts = findings.iter().filter(|finding| rules::is_alert(finding)).count();
    println!("{} findings, {} alerts, target {}", findings.len(), alerts, view.kind);
    println!("findings written to {}", path.display());
}

fn write_findings(path: &Path, view: &target::PublicTarget, findings: &[rules::Finding]) -> std::io::Result<()> {
    let target_view = if view.kind == "http" {
        serde_json::json!({
            "type": "http",
            "name": view.name,
            "url": view.url,
            "headers": view.headers,
        })
    } else {
        serde_json::json!({
            "type": "stdio",
            "name": view.name,
            "command": view.command,
            "args": view.args,
            "env": view.env,
            "cwd": view.cwd,
        })
    };
    let payload = serde_json::json!({ "target": target_view, "findings": findings });
    let text = serde_json::to_string_pretty(&payload).expect("findings json");
    std::fs::write(path, format!("{text}\n"))
}
