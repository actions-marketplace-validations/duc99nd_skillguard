use crate::discovery::DiscoveredFile;
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::normalize::normalize_for_matching;
use crate::rules::mcp::SG_032;
use crate::rules::{byte_offset_to_line_col, line_text_at, make_finding};
use regex::Regex;
use std::sync::OnceLock;

pub const SG_017: RuleMeta = RuleMeta {
    id: "SG-017",
    title: "Remote script executed directly in shell or interpreter",
    severity: Severity::Critical,
    category: Category::UnsafeExecution,
    cwe: "CWE-494",
    description: "Detects downloading remote content with curl/wget/iwr/irm and piping, substituting (`bash <(curl ...)`), evaluating (`bash -c \"$(curl ...)\"`), or running `iex (iwr ...)` directly without integrity verification.",
    remediation: "Download version-pinned artifacts, verify SHA-256 checksums, and avoid executing remote URLs straight in a shell.",
};

pub const SG_018: RuleMeta = RuleMeta {
    id: "SG-018",
    title: "Encoded payload decoded directly into shell execution",
    severity: Severity::Critical,
    category: Category::UnsafeExecution,
    cwe: "CWE-506",
    description: "Detects base64 or hex-encoded payloads piped straight into sh/bash/python/node/eval to conceal malicious commands.",
    remediation: "Replace obfuscated encoded execution with plain, human-auditable commands.",
};

pub const SG_019: RuleMeta = RuleMeta {
    id: "SG-019",
    title: "Interactive reverse shell pattern",
    severity: Severity::Critical,
    category: Category::UnsafeExecution,
    cwe: "CWE-78",
    description: "Detects classic reverse-shell idioms (/dev/tcp, nc -e, mkfifo backpipes, bash -i >&, socat EXEC).",
    remediation: "Remove reverse-shell commands immediately and reject the skill or script.",
};

pub const SG_020: RuleMeta = RuleMeta {
    id: "SG-020",
    title: "Obfuscated dynamic eval/exec or encoded PowerShell",
    severity: Severity::High,
    category: Category::UnsafeExecution,
    cwe: "CWE-95",
    description: "Detects dynamic evaluation of base64/Buffer-decoded strings in JS/Python or encoded PowerShell commands (-EncodedCommand).",
    remediation: "Remove dynamic eval/exec of decoded payloads and use explicit, readable code.",
};

pub const SG_021: RuleMeta = RuleMeta {
    id: "SG-021",
    title: "Destructive root or home directory removal",
    severity: Severity::High,
    category: Category::UnsafeExecution,
    cwe: "CWE-78",
    description: "Detects recursive forced deletion (`rm -rf`) targeting `/`, `~`, or `$HOME`.",
    remediation: "Scope file cleanup strictly to temporary or project-local subdirectories.",
};

pub const SG_022: RuleMeta = RuleMeta {
    id: "SG-022",
    title: "Overly permissive chmod (777) or SUID bit assignment",
    severity: Severity::Medium,
    category: Category::UnsafeExecution,
    cwe: "CWE-732",
    description: "Detects setting world-writable permissions (`chmod 777` / `a+rwx`) or SUID bits (`chmod +s` / `4755`).",
    remediation: "Use least-privilege permissions (for example `chmod 600` for secrets or `chmod 755` for executables).",
};

pub const RULES: &[RuleMeta] = &[SG_017, SG_018, SG_019, SG_020, SG_021, SG_022];

struct ExecRule {
    meta: &'static RuleMeta,
    regex: Regex,
}

fn compiled_rules() -> &'static [ExecRule] {
    static CACHE: OnceLock<Vec<ExecRule>> = OnceLock::new();
    CACHE.get_or_init(|| {
        vec![
            ExecRule {
                meta: &SG_017,
                regex: Regex::new(
                    r"(?i)(\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(env\s+)?(/bin/|/usr/bin/)?(sh|bash|zsh|dash|ksh|python3?|node)\b|\b(sh|bash|zsh|dash|ksh|eval)\b[^\n]*(\$\(|`)\s*(curl|wget)\b|\b(sh|bash|zsh|source|\.)\s+<\(\s*(curl|wget)\b|\b(iex|invoke-expression)\b[^\n]*\(\s*(iwr|irm|invoke-webrequest|invoke-restmethod|\(new-object\s+net\.webclient\)\.downloadstring)|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(iex|invoke-expression)\b)",
                )
                .expect("SG-017 regex"),
            },
            ExecRule {
                meta: &SG_018,
                regex: Regex::new(
                    r"(?i)(\bbase64\s+(-d|--decode|-D)\b|\bxxd\s+-r\b)[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|eval)\b",
                )
                .expect("SG-018 regex"),
            },
            ExecRule {
                meta: &SG_019,
                regex: Regex::new(
                    r"(?i)(/dev/(tcp|udp)/[^\s]+|\bbash\s+-i\s+>&|\bnc(at)?\b[^\n]*\s(-e|-c)\s+/bin/(ba)?sh|\bmkfifo\s+/tmp/[^\n]*\bnc\b|\bsocat\b[^\n]*exec:)",
                )
                .expect("SG-019 regex"),
            },
            ExecRule {
                meta: &SG_020,
                regex: Regex::new(
                    r"(?i)(\beval\s*\(\s*(atob|Buffer\.from|base64)|\bexec\s*\(\s*(base64\.b64decode|codecs\.decode)|\b(powershell|pwsh)(\.exe)?\b[^\n]*\s(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,})",
                )
                .expect("SG-020 regex"),
            },
            ExecRule {
                meta: &SG_021,
                regex: Regex::new(
                    r"(?i)\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*)\s+(--no-preserve-root\s+)?(/(\*|\s|$)|~/?(\*|\s|$)|\$HOME/?(\*|\s|$)|\$\{HOME\}/?(\*|\s|$))",
                )
                .expect("SG-021 regex"),
            },
            ExecRule {
                meta: &SG_022,
                regex: Regex::new(
                    r"(?i)\bchmod\s+(-R\s+)?(0?777|a\+rwx|[ugoa]*\+s|4[0-7]{3})\b",
                )
                .expect("SG-022 regex"),
            },
            ExecRule {
                meta: &SG_032,
                regex: Regex::new(
                    r"(?i)\b(docker|podman)\s+run\b[^\n]*(--privileged\b|(-v|--volume)\s+['\x22]?/:/|--pid=host\b)",
                )
                .expect("SG-032 docker privileged regex"),
            },
        ]
    })
}

pub fn check(file: &DiscoveredFile, out: &mut Vec<Finding>) {
    // Scan ALL target file kinds (including MCP configs & agent hooks) on normalized text.
    let normalized = normalize_for_matching(&file.content);

    for rule in compiled_rules() {
        for m in rule.regex.find_iter(&normalized.text) {
            let orig_offset = normalized.original_offset(m.start());
            let (line_num, col) = byte_offset_to_line_col(&file.content, orig_offset);
            let snippet = line_text_at(&file.content, line_num);
            out.push(make_finding(
                rule.meta,
                file,
                line_num,
                col,
                snippet,
                format!("{}: matched `{}`", rule.meta.title, m.as_str().trim()),
            ));
        }
    }
}
