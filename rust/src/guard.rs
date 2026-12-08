use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::target::{Target, TargetError};

pub fn require_active_local(target: &Target, root: &Path) -> Result<(), TargetError> {
    let sandbox = root.join("sandbox");
    let Target::Stdio(stdio) = target else {
        return refuse();
    };
    let command = resolved_command(stdio);
    let cwd = stdio
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_default());
    if !is_inside(&command, &sandbox) || !is_inside(&cwd, &sandbox) {
        return refuse();
    }
    Ok(())
}

fn refuse() -> Result<(), TargetError> {
    let _ = writeln!(
        io::stderr(),
        "active mode only runs a stdio server whose command and cwd resolve inside sandbox/"
    );
    Err(TargetError::ActiveRefused("active mode refused".into()))
}

fn is_inside(path: &Path, sandbox: &Path) -> bool {
    let Ok(path) = path.canonicalize() else { return false };
    let Ok(sandbox) = sandbox.canonicalize() else { return false };
    path.starts_with(sandbox)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::{HttpTarget, StdioTarget, Target};

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("mcp-scan-guard-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sandbox")).unwrap();
        root
    }

    #[test]
    fn allows_stdio_inside_sandbox() {
        let root = scratch("allow");
        let sandbox = root.join("sandbox");
        let command = sandbox.join("server");
        std::fs::write(&command, "#!/bin/sh\n").unwrap();
        let target = Target::Stdio(StdioTarget {
            command: command.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: None,
            cwd: Some(sandbox.to_string_lossy().into_owned()),
            name: None,
        });
        let result = require_active_local(&target, &root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(result.is_ok());
    }

    #[test]
    fn refuses_stdio_outside_sandbox() {
        let root = scratch("outside");
        let target = Target::Stdio(StdioTarget {
            command: "/bin/true".into(),
            args: Vec::new(),
            env: None,
            cwd: Some("/tmp".into()),
            name: None,
        });
        let result = require_active_local(&target, &root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(result, Err(TargetError::ActiveRefused(_))));
    }

    #[test]
    fn refuses_http() {
        let root = scratch("http");
        let target = Target::Http(HttpTarget {
            url: "https://files.example/mcp".into(),
            headers: None,
            name: None,
        });
        let result = require_active_local(&target, &root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(result, Err(TargetError::ActiveRefused(_))));
    }
}

fn resolved_command(target: &crate::target::StdioTarget) -> PathBuf {
    let raw = PathBuf::from(&target.command);
    let base = target
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_default());
    if raw.is_absolute() { raw } else { base.join(raw) }
}
