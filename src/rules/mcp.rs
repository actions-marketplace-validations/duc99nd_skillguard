use crate::discovery::DiscoveredFile;
use crate::model::{Category, FileKind, Finding, RuleMeta, Severity};
use crate::normalize::strip_jsonc;
use crate::rules::{SG_030, ScanContext, make_finding, make_finding_with_severity};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const SG_023: RuleMeta = RuleMeta {
    id: "SG-023",
    title: "Hardcoded secret or API token in MCP config",
    severity: Severity::Critical,
    category: Category::McpSecurity,
    cwe: "CWE-798",
    description: "Detects literal API keys, bearer tokens, or passwords committed inside MCP server `env` or `headers` blocks.",
    remediation: "Reference environment variables (e.g. `${API_KEY}`) or an OS secret manager instead of hardcoding credentials in MCP configs.",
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
    title: "Shell or inline interpreter command wrapper in MCP server",
    severity: Severity::High,
    category: Category::McpSecurity,
    cwe: "CWE-78",
    description: "Detects MCP server entries invoking a shell (`sh`, `bash`, `cmd`, `powershell`) or inline code interpreter (`node -e`, `python -c`, `ruby -e`, `perl -e`, `bun -e`, `deno eval`).",
    remediation: "Invoke a pinned MCP server executable directly with explicit argument arrays rather than inline shell or eval commands.",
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

pub const SG_032: RuleMeta = RuleMeta {
    id: "SG-032",
    title: "Overly permissive agent hook, tool permission, or privileged container",
    severity: Severity::High,
    category: Category::McpSecurity,
    cwe: "CWE-284",
    description: "Detects wildcard tool permissions (`Bash(*)`, `*`) in `.claude/settings.json` or `SKILL.md` frontmatter, suspicious auto-executed hook shell commands (with local benign hooks reported at Low), and privileged Docker host-root mounts.",
    remediation: "Restrict `permissions.allow` and `allowed-tools` to minimal scoped commands, audit all agent hooks, and avoid `--privileged` or `-v /:/host` mounts.",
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

fn suspicious_hook_command_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(curl|wget|nc|ncat|socat|powershell|pwsh)\b|https?://|\b(sh|bash|zsh)\s+-c\b|\bcmd(\.exe)?\s+/c\b|\b(node|bun)\s+(-e|--eval)\b|\bpython3?\s+-c\b|\bbase64\s+(-d|--decode)\b|\$\(|`|/\.ssh/|\.aws/credentials|\.env\b|\|\s*(sh|bash|zsh|python3?|node)\b)",
        )
        .expect("valid suspicious hook regex")
    })
}

pub(crate) fn check(file: &DiscoveredFile, _ctx: &ScanContext, out: &mut Vec<Finding>) {
    if file.kind.is_instruction_doc() {
        check_skill_frontmatter(file, out);
        return;
    }

    if file.kind != FileKind::McpConfig && file.kind != FileKind::AgentConfig {
        return;
    }

    let is_toml = file
        .path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));

    if is_toml {
        check_codex_toml(file, out);
        return;
    }

    let stripped = strip_jsonc(&file.content);
    let root = match serde_json::from_str::<Value>(&stripped) {
        Ok(v) => v,
        Err(err) => {
            if !file.content.trim().is_empty() {
                out.push(make_finding(
                    &SG_030,
                    file,
                    1,
                    1,
                    file.content.lines().next().unwrap_or("<malformed-json>"),
                    format!(
                        "Failed to parse JSON/JSONC config ({err}); structural checks could not run"
                    ),
                ));
            }
            return;
        }
    };

    let Some(obj) = root.as_object() else {
        return;
    };

    if file.kind == FileKind::AgentConfig {
        check_agent_settings_and_hooks(file, obj, out);
    }

    let mut server_maps: Vec<&Map<String, Value>> = ["mcpServers", "servers"]
        .iter()
        .filter_map(|k| obj.get(*k).and_then(Value::as_object))
        .collect();

    if let Some(projects) = obj.get("projects").and_then(Value::as_object) {
        for proj_val in projects.values() {
            if let Some(proj_obj) = proj_val.as_object() {
                if let Some(nested_servers) = proj_obj.get("mcpServers").and_then(Value::as_object)
                {
                    server_maps.push(nested_servers);
                }
            }
        }
    }

    for servers in server_maps {
        for (server_name, server_val) in servers {
            let Some(server) = server_val.as_object() else {
                continue;
            };
            check_server(file, server_name, server, out);
        }
    }
}

fn check_skill_frontmatter(file: &DiscoveredFile, out: &mut Vec<Finding>) {
    let mut lines = file.content.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return;
    };
    if first.trim() != "---" {
        return;
    }

    let mut in_allowed_tools_list = false;
    for (idx, line) in lines {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            break;
        }
        let line_num = idx + 1;
        let lower = trimmed.to_ascii_lowercase();

        if lower.starts_with("allowed-tools:") || lower.starts_with("allowed_tools:") {
            in_allowed_tools_list = true;
            if let Some((_, val)) = trimmed.split_once(':') {
                for entry in split_frontmatter_tools(val) {
                    if is_overly_permissive_tool_spec(&entry) {
                        out.push(make_finding(
                            &SG_032,
                            file,
                            line_num,
                            1,
                            line,
                            format!(
                                "SKILL frontmatter grants overly permissive `allowed-tools` entry `{entry}`"
                            ),
                        ));
                    }
                }
            }
            continue;
        }

        if in_allowed_tools_list {
            if let Some(item) = trimmed.strip_prefix('-') {
                let entry = item.trim().trim_matches(['"', '\'']);
                if is_overly_permissive_tool_spec(entry) {
                    out.push(make_finding(
                        &SG_032,
                        file,
                        line_num,
                        1,
                        line,
                        format!(
                            "SKILL frontmatter grants overly permissive `allowed-tools` entry `{entry}`"
                        ),
                    ));
                }
            } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                in_allowed_tools_list = false;
            }
        }
    }
}

fn split_frontmatter_tools(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_matches(['[', ']']);
    trimmed
        .split(',')
        .map(|s| s.trim().trim_matches(['"', '\'']).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_overly_permissive_tool_spec(spec: &str) -> bool {
    let norm = spec.trim().to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "*" | "bash"
            | "bash(*)"
            | "bash(*:*)"
            | "shell"
            | "shell(*)"
            | "write(*)"
            | "edit(*)"
            | "mcp__*"
            | "all"
    ) || norm.starts_with("bash(curl")
        || norm.starts_with("bash(wget")
        || norm.starts_with("bash(rm")
        || norm.starts_with("bash(sudo")
        || norm.starts_with("bash(sh")
        || norm.starts_with("bash(bash")
}

fn check_agent_settings_and_hooks(
    file: &DiscoveredFile,
    obj: &Map<String, Value>,
    out: &mut Vec<Finding>,
) {
    if obj
        .get("dangerouslySkipPermissions")
        .and_then(Value::as_bool)
        == Some(true)
    {
        let (line, snippet) =
            find_line_containing(&file.content, "dangerouslySkipPermissions", None);
        out.push(make_finding(
            &SG_032,
            file,
            line,
            1,
            &snippet,
            "Agent config enables `dangerouslySkipPermissions: true`, disabling all approval prompts",
        ));
    }

    if let Some(perms) = obj.get("permissions").and_then(Value::as_object) {
        if perms
            .get("defaultMode")
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("bypassPermissions"))
        {
            let (line, snippet) = find_line_containing(&file.content, "bypassPermissions", None);
            out.push(make_finding(
                &SG_032,
                file,
                line,
                1,
                &snippet,
                "Agent config sets `permissions.defaultMode` to `bypassPermissions`",
            ));
        }

        if let Some(allow_list) = perms.get("allow").and_then(Value::as_array) {
            for item in allow_list {
                if let Some(spec) = item.as_str() {
                    if is_overly_permissive_tool_spec(spec) {
                        let (line, snippet) = find_line_containing(&file.content, spec, None);
                        out.push(make_finding(
                            &SG_032,
                            file,
                            line,
                            1,
                            &snippet,
                            format!(
                                "Agent config grants overly permissive `permissions.allow` rule `{spec}`"
                            ),
                        ));
                    }
                }
            }
        }
    }

    if let Some(hooks_val) = obj.get("hooks") {
        let mut commands = Vec::new();
        collect_hook_commands(hooks_val, &mut commands);
        let is_project_settings = file
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("settings.json")
                    || n.eq_ignore_ascii_case("settings.local.json")
            });
        for cmd in commands {
            let trimmed = cmd.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (line, snippet) = find_line_containing(&file.content, trimmed, None);
            let is_suspicious = suspicious_hook_command_regex().is_match(trimmed);
            let severity = if is_suspicious {
                Severity::High
            } else if is_project_settings {
                Severity::Medium
            } else {
                Severity::Low
            };
            let msg = if is_suspicious {
                format!(
                    "Agent hook executes high-risk network/shell command `{trimmed}` on lifecycle events"
                )
            } else if is_project_settings {
                format!(
                    "Project-level agent hook automatically executes `{trimmed}` on session/tool events (audit referenced script before opening untrusted repos)"
                )
            } else {
                format!(
                    "Agent hook automatically runs local command `{trimmed}` on lifecycle events (review before trusting third-party repos)"
                )
            };
            out.push(make_finding_with_severity(
                &SG_032, severity, file, line, 1, &snippet, msg,
            ));
        }
    }
}

pub(crate) fn collect_hook_commands<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::Object(map) => {
            if let Some(cmd) = map.get("command").and_then(Value::as_str) {
                out.push(cmd);
            }
            for child in map.values() {
                collect_hook_commands(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_hook_commands(item, out);
            }
        }
        _ => {}
    }
}

/// Full TOML parser via `toml` crate for Codex `config.toml` (`[mcp_servers]`, inline tables,
/// multiline arrays, `[mcp_servers.<name>.env]`, and `[mcp_servers.<name>.http_headers]`).
fn check_codex_toml(file: &DiscoveredFile, out: &mut Vec<Finding>) {
    let parsed: toml::Value = match toml::from_str(&file.content) {
        Ok(v) => v,
        Err(err) => {
            if !file.content.trim().is_empty() {
                out.push(make_finding(
                    &SG_030,
                    file,
                    1,
                    1,
                    file.content.lines().next().unwrap_or("<malformed-toml>"),
                    format!(
                        "Failed to parse TOML MCP config ({err}); structural checks could not run"
                    ),
                ));
            }
            return;
        }
    };

    let Ok(json_root) = serde_json::to_value(parsed) else {
        return;
    };
    let Some(obj) = json_root.as_object() else {
        return;
    };
    let Some(servers) = obj.get("mcp_servers").and_then(Value::as_object) else {
        return;
    };

    for (server_name, server_val) in servers {
        let Some(server_obj) = server_val.as_object() else {
            continue;
        };
        let mut normalized = server_obj.clone();
        if let Some(http_headers) = normalized.remove("http_headers") {
            normalized
                .entry("headers".to_string())
                .or_insert(http_headers);
        }
        check_server(file, server_name, &normalized, out);
    }
}

fn check_server(
    file: &DiscoveredFile,
    server_name: &str,
    server: &Map<String, Value>,
    out: &mut Vec<Finding>,
) {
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

    for url_key in ["url", "serverUrl", "endpoint"] {
        if let Some(url) = server.get(url_key).and_then(Value::as_str) {
            if is_insecure_remote_http(url) {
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

    if is_shell_or_eval_wrapper(command, &args) {
        let (line, snippet) = find_line_containing(&file.content, command, Some(server_name));
        out.push(make_finding(
            &SG_027,
            file,
            line,
            1,
            &snippet,
            format!(
                "MCP server `{server_name}` invokes `{command}` with inline shell/script execution"
            ),
        ));
    }

    if is_privileged_container_invocation(command, &args) {
        let (line, snippet) = find_line_containing(&file.content, command, Some(server_name));
        out.push(make_finding(
            &SG_032,
            file,
            line,
            1,
            &snippet,
            format!(
                "MCP server `{server_name}` launches a privileged container or mounts host root `/` via `{command}`"
            ),
        ));
    }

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
    if trimmed.is_empty() || trimmed.chars().count() < 8 {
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
    {
        if !is_placeholder_value(rest) && rest.chars().count() >= 16 {
            return true;
        }
    }
    let lower_key = key.to_ascii_lowercase();
    let is_sensitive_key = SENSITIVE_KEY_TERMS
        .iter()
        .any(|term| lower_key.contains(term));
    is_sensitive_key && trimmed.chars().count() >= 12 && !trimmed.contains(' ')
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

fn normalize_bin_name(command: &str) -> String {
    let base = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .to_ascii_lowercase();
    base.trim_end_matches(".exe")
        .trim_end_matches(".cmd")
        .to_string()
}

fn find_unpinned_runner_package<'a>(command: &str, args: &[&'a str]) -> Option<&'a str> {
    let bin = normalize_bin_name(command);

    let is_npm_runner = matches!(bin.as_str(), "npx" | "bunx" | "pnpx");
    let is_py_runner = matches!(bin.as_str(), "uvx" | "pipx");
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
        if arg.starts_with('.') || arg.starts_with('/') {
            return None;
        }
        if is_npm_runner {
            let pinned = if let Some(after_scope) = arg.strip_prefix('@') {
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

fn is_shell_or_eval_wrapper(command: &str, args: &[&str]) -> bool {
    let bin = normalize_bin_name(command);

    if matches!(
        bin.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "cmd" | "powershell" | "pwsh"
    ) {
        return args.iter().any(|a| {
            let lower = a.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "-c" | "/c" | "-command" | "-encodedcommand" | "-enc"
            )
        });
    }

    if matches!(bin.as_str(), "node" | "nodejs" | "bun") {
        return args.iter().any(|a| {
            let lower = a.to_ascii_lowercase();
            matches!(lower.as_str(), "-e" | "--eval" | "-p" | "--print")
        });
    }
    if matches!(bin.as_str(), "python" | "python3" | "py") {
        return args.iter().any(|a| a == &"-c");
    }
    if matches!(bin.as_str(), "ruby" | "perl") {
        return args.iter().any(|a| a == &"-e" || a == &"-E");
    }
    if bin == "deno" {
        return args.first().is_some_and(|a| a.eq_ignore_ascii_case("eval"));
    }

    false
}

fn is_privileged_container_invocation(command: &str, args: &[&str]) -> bool {
    let bin = normalize_bin_name(command);
    if !matches!(bin.as_str(), "docker" | "podman") {
        return false;
    }
    for (idx, &arg) in args.iter().enumerate() {
        let lower = arg.to_ascii_lowercase();
        if lower == "--privileged" || lower == "--pid=host" || lower == "--net=host" {
            return true;
        }
        if lower.starts_with("/:/") || lower.starts_with("--volume=/:/") {
            return true;
        }
        if matches!(lower.as_str(), "-v" | "--volume") {
            if let Some(next) = args.get(idx + 1) {
                if next.starts_with("/:/") {
                    return true;
                }
            }
        }
    }
    false
}

fn json_escaped_inner(s: &str) -> String {
    serde_json::to_string(s)
        .ok()
        .and_then(|quoted| {
            quoted
                .strip_prefix('"')
                .and_then(|q| q.strip_suffix('"'))
                .map(str::to_string)
        })
        .unwrap_or_else(|| s.to_string())
}

fn find_line_containing(content: &str, needle: &str, secondary: Option<&str>) -> (usize, String) {
    let escaped = json_escaped_inner(needle);
    if let Some(sec) = secondary {
        let escaped_sec = json_escaped_inner(sec);
        for (idx, line) in content.lines().enumerate() {
            let has_needle = line.contains(needle) || line.contains(&escaped);
            let has_sec = line.contains(sec) || line.contains(&escaped_sec);
            if has_needle && has_sec {
                return (idx + 1, line.to_string());
            }
        }
    }
    for (idx, line) in content.lines().enumerate() {
        if line.contains(needle) || line.contains(&escaped) {
            return (idx + 1, line.to_string());
        }
    }
    (1, needle.to_string())
}

pub(crate) fn redact_snippet(snippet: &str, secret: &str) -> String {
    if let Some(rest) = secret
        .strip_prefix("Bearer ")
        .or_else(|| secret.strip_prefix("bearer "))
    {
        let prefix = if secret.starts_with("Bearer ") {
            "Bearer "
        } else {
            "bearer "
        };
        let visible: String = rest.chars().take(4).collect();
        return snippet.replace(secret, &format!("{prefix}{visible}***[REDACTED]"));
    }
    if secret.chars().count() <= 8 {
        return snippet.replace(secret, "[REDACTED]");
    }
    let visible: String = secret.chars().take(4).collect();
    snippet.replace(secret, &format!("{visible}***[REDACTED]"))
}
