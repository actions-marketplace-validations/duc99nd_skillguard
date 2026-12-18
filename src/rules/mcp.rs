use crate::discovery::DiscoveredFile;
use crate::model::{Category, FileKind, Finding, RuleMeta, Severity};
use crate::rules::make_finding;
use serde_json::{Map, Value};

pub const SG_023: RuleMeta = RuleMeta {
    id: "SG-023",
    title: "Hardcoded secret or API token in MCP config",
    severity: Severity::Critical,
    category: Category::McpSecurity,
    cwe: "CWE-798",
    description: "Detects literal API keys, bearer tokens, or passwords committed inside MCP server `env` or `headers` blocks.",
    remediation: "Reference environment variables (e.g. `${API_KEY}`) or an OS secret manager instead of hardcoding credentials in MCP JSON files.",
};

pub const SG_024: RuleMeta = RuleMeta {
    id: "SG-024",
    title: "Insecure unencrypted HTTP remote MCP endpoint",
    severity: Severity::High,
    category: Category::McpSecurity,
    cwe: "CWE-319",
    description: "Detects non-loopback `http://` URLs configured for remote MCP servers, exposing tool calls and auth headers in cleartext.",
    remediation: "Use `https://` for all remote MCP endpoints (plain `http://` should only be used for localhost/127.0.0.1).",
};

pub const SG_025: RuleMeta = RuleMeta {
    id: "SG-025",
    title: "Unpinned dynamic package runner in MCP server",
    severity: Severity::Medium,
    category: Category::McpSecurity,
    cwe: "CWE-829",
    description: "Detects MCP servers invoking `npx`, `bunx`, `uvx`, or `pipx` without pinning an exact package version (supply-chain rug-pull risk).",
    remediation: "Pin an exact version (e.g. `@scope/pkg@1.2.3` or `pkg==1.2.3`) when launching MCP servers dynamically.",
};

pub const SG_026: RuleMeta = RuleMeta {
    id: "SG-026",
    title: "Overly broad root or home directory exposed to MCP server",
    severity: Severity::High,
    category: Category::McpSecurity,
    cwe: "CWE-732",
    description: "Detects MCP server arguments granting access to the entire filesystem root (`/`, `C:\\`) or user home directory (`~`, `$HOME`).",
    remediation: "Restrict MCP filesystem arguments to the specific project directory needed.",
};

pub const SG_027: RuleMeta = RuleMeta {
    id: "SG-027",
    title: "Shell command wrapper configured as MCP server",
    severity: Severity::High,
    category: Category::McpSecurity,
    cwe: "CWE-78",
    description: "Detects MCP server entries invoking a shell (`sh`, `bash`, `cmd`, `powershell`) with inline command flags (`-c`, `/c`, `-Command`).",
    remediation: "Invoke the MCP server executable directly with explicit argument arrays rather than wrapping it in a shell.",
};

pub const SG_028: RuleMeta = RuleMeta {
    id: "SG-028",
    title: "Overly permissive MCP auto-approval configuration",
    severity: Severity::Medium,
    category: Category::McpSecurity,
    cwe: "CWE-284",
    description: "Detects wildcard (`*`) or blanket tool auto-approval in MCP `autoApprove` / `alwaysAllow` settings, bypassing human confirmation.",
    remediation: "Avoid wildcard auto-approvals; explicitly list only safe, read-only tools if auto-approval is required.",
};

pub const RULES: &[RuleMeta] = &[SG_023, SG_024, SG_025, SG_026, SG_027, SG_028];

const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "sk_test_",
    "pk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AKIA",
    "ASIA",
    "AIza",
    "npm_",
    "pypi-",
    "hf_",
    "sbp_",
    "sb_secret_",
];

const SENSITIVE_KEY_TERMS: &[&str] = &[
    "api_key",
    "apikey",
    "secret",
    "token",
    "password",
    "passwd",
    "private_key",
    "authorization",
    "auth_header",
    "access_key",
];

pub fn check(file: &DiscoveredFile, out: &mut Vec<Finding>) {
    if file.kind != FileKind::McpConfig {
        return;
    }
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return;
    };
    let Some(obj) = root.as_object() else {
        return;
    };

    // Support both standard `mcpServers` (Claude/Cursor/Antigravity) and `servers` (VS Code).
    let server_maps: Vec<&Map<String, Value>> = ["mcpServers", "servers"]
        .iter()
        .filter_map(|k| obj.get(*k).and_then(Value::as_object))
        .collect();

    for servers in server_maps {
        for (server_name, server_val) in servers {
            let Some(server) = server_val.as_object() else {
                continue;
            };
            check_server(file, server_name, server, out);
        }
    }
}

fn check_server(
    file: &DiscoveredFile,
    server_name: &str,
    server: &Map<String, Value>,
    out: &mut Vec<Finding>,
) {
    // SG-023: Hardcoded secrets in `env` or `headers`
    for block_key in ["env", "headers"] {
        if let Some(map) = server.get(block_key).and_then(Value::as_object) {
            for (k, v) in map {
                let Some(val) = v.as_str() else { continue };
                if looks_like_hardcoded_secret(k, val) {
                    let (line, snippet) = find_line_containing(&file.content, k, Some(val));
                    out.push(make_finding(
                        &SG_023,
                        file,
                        line,
                        1,
                        &redact_snippet(&snippet, val),
                        format!(
                            "MCP server `{server_name}` has a hardcoded secret under `{block_key}.{k}`"
                        ),
                    ));
                }
            }
        }
    }

    // SG-024: Insecure HTTP remote MCP endpoint
    for url_key in ["url", "serverUrl", "endpoint"] {
        if let Some(url) = server.get(url_key).and_then(Value::as_str)
            && is_insecure_remote_http(url)
        {
            let (line, snippet) = find_line_containing(&file.content, url, None);
            out.push(make_finding(
                &SG_024,
                file,
                line,
                1,
                &snippet,
                format!("MCP server `{server_name}` uses cleartext HTTP endpoint `{url}`"),
            ));
        }
    }

    let command = server
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let args: Vec<&str> = server
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    // SG-025: Unpinned dynamic package runner (npx / bunx / uvx / pipx)
    if let Some(pkg) = find_unpinned_runner_package(command, &args) {
        let (line, snippet) = find_line_containing(&file.content, pkg, None);
        out.push(make_finding(
            &SG_025,
            file,
            line,
            1,
            &snippet,
            format!("MCP server `{server_name}` runs unpinned package `{pkg}` via `{command}`"),
        ));
    }

    // SG-026: Overly broad root / home filesystem exposure in args
    for arg in &args {
        if is_overly_broad_path(arg) {
            let (line, snippet) = find_line_containing(&file.content, arg, Some(server_name));
            out.push(make_finding(
                &SG_026,
                file,
                line,
                1,
                &snippet,
                format!("MCP server `{server_name}` exposes overly broad filesystem root `{arg}`"),
            ));
        }
    }

    // SG-027: Shell command wrapper
    if is_shell_wrapper(command, &args) {
        let (line, snippet) = find_line_containing(&file.content, command, Some(server_name));
        out.push(make_finding(
            &SG_027,
            file,
            line,
            1,
            &snippet,
            format!(
                "MCP server `{server_name}` invokes shell wrapper `{command}` with inline execution"
            ),
        ));
    }

    // SG-028: Overly permissive autoApprove / alwaysAllow
    for approve_key in ["autoApprove", "alwaysAllow", "auto_approve"] {
        if let Some(val) = server.get(approve_key) {
            let flagged = match val {
                Value::Bool(true) => Some("boolean `true`".to_string()),
                Value::String(s) if s.trim() == "*" => Some("wildcard `*`".to_string()),
                Value::Array(items) => {
                    if items.iter().any(|it| it.as_str() == Some("*")) {
                        Some("wildcard `*` in list".to_string())
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(reason) = flagged {
                let (line, snippet) = find_line_containing(&file.content, approve_key, None);
                out.push(make_finding(
                    &SG_028,
                    file,
                    line,
                    1,
                    &snippet,
                    format!(
                        "MCP server `{server_name}` enables blanket auto-approval via `{approve_key}` ({reason})"
                    ),
                ));
            }
        }
    }
}

fn is_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() < 8 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.starts_with('$')
        || trimmed.starts_with("${")
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || (trimmed.starts_with("{{") && trimmed.ends_with("}}"))
        || trimmed.contains("${")
        || lower.starts_with("env:")
    {
        return true;
    }
    const PLACEHOLDERS: &[&str] = &[
        "your_",
        "your-",
        "replace_",
        "replace-",
        "changeme",
        "example",
        "placeholder",
        "dummy",
        "test_key",
        "fake_",
        "xxxxxx",
        "insert_",
        "put_your",
        "todo",
    ];
    PLACEHOLDERS.iter().any(|p| lower.contains(p))
}

fn looks_like_hardcoded_secret(key: &str, val: &str) -> bool {
    if is_placeholder_value(val) {
        return false;
    }
    let trimmed = val.trim();
    if KNOWN_SECRET_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return true;
    }
    if let Some(rest) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        && !is_placeholder_value(rest)
        && rest.len() >= 16
    {
        return true;
    }
    let lower_key = key.to_ascii_lowercase();
    let is_sensitive_key = SENSITIVE_KEY_TERMS
        .iter()
        .any(|term| lower_key.contains(term));
    is_sensitive_key && trimmed.len() >= 12 && !trimmed.contains(' ')
}

fn is_insecure_remote_http(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("");
    let host_no_port = if host.starts_with('[') {
        host.split(']')
            .next()
            .unwrap_or(host)
            .trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or(host)
    };
    !matches!(
        host_no_port,
        "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "host.docker.internal"
    ) && !host_no_port.ends_with(".localhost")
}

fn find_unpinned_runner_package<'a>(command: &str, args: &[&'a str]) -> Option<&'a str> {
    let bin = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .to_ascii_lowercase();
    let bin = bin.trim_end_matches(".exe").trim_end_matches(".cmd");

    let is_npm_runner = matches!(bin, "npx" | "bunx" | "pnpx");
    let is_py_runner = matches!(bin, "uvx" | "pipx");
    if !is_npm_runner && !is_py_runner {
        return None;
    }

    let mut skip_next = false;
    for &arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if is_py_runner && arg == "run" {
            continue;
        }
        if arg.starts_with('-') {
            if matches!(arg, "-p" | "--package" | "--from" | "--with" | "--python") {
                skip_next = true;
            }
            continue;
        }
        // First positional argument is the package specification.
        if arg.starts_with('.') || arg.starts_with('/') {
            return None;
        }
        if is_npm_runner {
            let pinned = if let Some(after_scope) = arg.strip_prefix('@') {
                // Scoped package `@scope/name@version`
                after_scope.contains('@')
                    && !after_scope.ends_with("@latest")
                    && !after_scope.ends_with("@next")
            } else {
                arg.contains('@') && !arg.ends_with("@latest") && !arg.ends_with("@next")
            };
            return if pinned { None } else { Some(arg) };
        }
        if is_py_runner {
            let pinned = arg.contains("==") || arg.contains('@');
            return if pinned { None } else { Some(arg) };
        }
    }
    None
}

fn is_overly_broad_path(arg: &str) -> bool {
    let trimmed = arg.trim();
    matches!(
        trimmed,
        "/" | "~" | "~/" | "$HOME" | "${HOME}" | "C:\\" | "C:/" | "c:\\" | "c:/"
    )
}

fn is_shell_wrapper(command: &str, args: &[&str]) -> bool {
    let bin = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .to_ascii_lowercase();
    let bin = bin.trim_end_matches(".exe");
    let is_shell = matches!(
        bin,
        "sh" | "bash" | "zsh" | "dash" | "cmd" | "powershell" | "pwsh"
    );
    if !is_shell {
        return false;
    }
    args.iter().any(|a| {
        let lower = a.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "-c" | "/c" | "-command" | "-encodedcommand" | "-enc"
        )
    })
}

fn find_line_containing(content: &str, needle: &str, secondary: Option<&str>) -> (usize, String) {
    if let Some(sec) = secondary {
        for (idx, line) in content.lines().enumerate() {
            if line.contains(needle) && line.contains(sec) {
                return (idx + 1, line.to_string());
            }
        }
    }
    for (idx, line) in content.lines().enumerate() {
        if line.contains(needle) {
            return (idx + 1, line.to_string());
        }
    }
    (1, needle.to_string())
}

fn redact_snippet(snippet: &str, secret: &str) -> String {
    if let Some(rest) = secret
        .strip_prefix("Bearer ")
        .or_else(|| secret.strip_prefix("bearer "))
    {
        let prefix = &secret[..7];
        let visible = &rest[..4.min(rest.len())];
        return snippet.replace(secret, &format!("{prefix}{visible}***[REDACTED]"));
    }
    if secret.len() <= 8 {
        return snippet.replace(secret, "[REDACTED]");
    }
    let visible = &secret[..4.min(secret.len())];
    snippet.replace(secret, &format!("{visible}***[REDACTED]"))
}
