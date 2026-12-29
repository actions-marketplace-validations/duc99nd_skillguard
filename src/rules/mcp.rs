use crate::discovery::DiscoveredFile;
use crate::model::{Category, FileKind, Finding, RuleMeta, Severity};
use crate::normalize::strip_jsonc;
use crate::rules::{SG_030, ScanContext, make_finding, make_finding_with_severity};
use regex::Regex;
use serde_json::{Map, Value};
use std::cell::Cell;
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

pub(crate) const KNOWN_SECRET_PREFIXES: &[&str] = &[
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

    let locator = Locator::new(&file.content);
    if file.kind == FileKind::AgentConfig {
        check_agent_settings_and_hooks(file, obj, &locator, out);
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
            check_server(file, server_name, server, &locator, out);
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

/// Splits `Bash(git add *), Read` or the space-separated form `Bash(git add *) Read`.
/// Separators inside parentheses belong to the entry.
fn split_frontmatter_tools(raw: &str) -> Vec<String> {
    let raw = raw.trim().trim_matches(['[', ']']);
    // An unclosed parenthesis must not hide the entries after it.
    let balanced = raw.matches('(').count() == raw.matches(')').count();
    let mut depth = 0usize;
    raw.split(|c: char| {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        (depth == 0 || !balanced) && (c == ',' || c.is_whitespace())
    })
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
    ) || norm.strip_prefix("bash(").is_some_and(|rest| {
        let command = rest
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .next()
            .unwrap_or_default();
        matches!(command, "curl" | "wget" | "rm" | "sudo" | "sh" | "bash")
    })
}

fn check_agent_settings_and_hooks(
    file: &DiscoveredFile,
    obj: &Map<String, Value>,
    locator: &Locator,
    out: &mut Vec<Finding>,
) {
    if obj
        .get("dangerouslySkipPermissions")
        .and_then(Value::as_bool)
        == Some(true)
    {
        let (line, snippet) = locator.find("dangerouslySkipPermissions", None);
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
            let (line, snippet) = locator.find("bypassPermissions", None);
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
                        let (line, snippet) = locator.find(spec, None);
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
            let (line, snippet) = locator.find(trimmed, None);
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

    let locator = Locator::new(&file.content);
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
        check_server(file, server_name, &normalized, &locator, out);
    }
}

fn check_server(
    file: &DiscoveredFile,
    server_name: &str,
    server: &Map<String, Value>,
    locator: &Locator,
    out: &mut Vec<Finding>,
) {
    for block_key in ["env", "headers"] {
        if let Some(map) = server.get(block_key).and_then(Value::as_object) {
            for (k, v) in map {
                let Some(val) = v.as_str() else { continue };
                if looks_like_hardcoded_secret(k, val) {
                    let (line, snippet) = locator.find(k, Some(val));
                    out.push(make_finding(
                        &SG_023,
                        file,
                        line,
                        1,
                        &snippet.replace(val, &mask_value(val)),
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
                let (line, snippet) = locator.find(url, None);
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
        let (line, snippet) = locator.find(pkg, None);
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
            let (line, snippet) = locator.find(arg, Some(server_name));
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
        let (line, snippet) = locator.find(command, Some(server_name));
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
        let (line, snippet) = locator.find(command, Some(server_name));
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
                let (line, snippet) = locator.find(approve_key, None);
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

pub(crate) fn looks_like_hardcoded_secret(key: &str, val: &str) -> bool {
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

/// Finds a package that is downloaded and run without an exact version.
fn find_unpinned_runner_package<'a>(command: &str, args: &[&'a str]) -> Option<&'a str> {
    let bin = normalize_bin_name(command);
    let first = args.first().copied().unwrap_or_default();
    let (is_npm, args) = match (bin.as_str(), first) {
        ("npx" | "bunx" | "pnpx", _) => (true, args),
        ("npm", "exec" | "x") | ("pnpm" | "yarn", "dlx") | ("bun", "x") => (true, &args[1..]),
        ("uvx", _) => (false, args),
        ("pipx", "run") => (false, &args[1..]),
        ("uv", "tool") if args.get(1) == Some(&"run") => (false, &args[2..]),
        _ => return None,
    };
    let is_unpinned = |pkg: &str| {
        if pkg.starts_with(['.', '/']) {
            return false;
        }
        if is_npm {
            let name = pkg.strip_prefix('@').unwrap_or(pkg);
            !name.contains('@') || name.ends_with("@latest") || name.ends_with("@next")
        } else {
            !(pkg.contains("==") || pkg.contains('@')) || pkg.ends_with("@latest")
        }
    };

    // An option that names the package makes the first plain argument a command inside it.
    let mut package_named = false;
    let mut rest = args.iter().copied();
    while let Some(arg) = rest.next() {
        if !arg.starts_with('-') {
            return (!package_named && is_unpinned(arg)).then_some(arg);
        }
        let (name, inline_value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg, None),
        };
        let names_package = match name {
            "-p" | "--package" => is_npm,
            "--from" | "--spec" => !is_npm,
            _ => false,
        };
        let takes_value = names_package || matches!(name, "-p" | "--python" | "--with");
        if arg == "--" || !takes_value {
            continue;
        }
        let value = inline_value.or_else(|| rest.next())?;
        if names_package || name == "--with" {
            package_named |= names_package;
            if is_unpinned(value) {
                return Some(value);
            }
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

/// Finds the line of a config value for reporting.
///
/// Every lookup reads the file again, so a hostile config with tens of thousands of servers would
/// take minutes. Past a total amount of work, findings are reported without their line.
struct Locator<'a> {
    content: &'a str,
    budget: Cell<usize>,
}

const LOCATE_BUDGET_BYTES: usize = 128 * 1024 * 1024;

impl<'a> Locator<'a> {
    fn new(content: &'a str) -> Self {
        Self {
            content,
            budget: Cell::new(LOCATE_BUDGET_BYTES),
        }
    }

    fn find(&self, needle: &str, secondary: Option<&str>) -> (usize, String) {
        let cost = self.content.len() * if secondary.is_some() { 2 } else { 1 };
        let Some(left) = self.budget.get().checked_sub(cost) else {
            return (1, needle.to_string());
        };
        self.budget.set(left);

        let escaped = json_escaped_inner(needle);
        if let Some(sec) = secondary {
            let escaped_sec = json_escaped_inner(sec);
            for (idx, line) in self.content.lines().enumerate() {
                let has_needle = line.contains(needle) || line.contains(&escaped);
                if has_needle && (line.contains(sec) || line.contains(&escaped_sec)) {
                    return (idx + 1, line.to_string());
                }
            }
        }
        for (idx, line) in self.content.lines().enumerate() {
            if line.contains(needle) || line.contains(&escaped) {
                return (idx + 1, line.to_string());
            }
        }
        (1, needle.to_string())
    }
}

/// Shows enough of a secret to recognize it, never the rest.
pub(crate) fn mask_value(secret: &str) -> String {
    for scheme in ["Bearer ", "bearer "] {
        if let Some(rest) = secret.strip_prefix(scheme) {
            return format!("{scheme}{}", mask_value(rest));
        }
    }
    if secret.chars().count() <= 8 {
        return "[REDACTED]".to_string();
    }
    let visible: String = secret.chars().take(4).collect();
    format!("{visible}***[REDACTED]")
}
