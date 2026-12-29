use crate::discovery::DiscoveredFile;
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::normalize::NormalizedText;
use crate::rules::mcp::SG_032;
use crate::rules::{
    MAX_FINDINGS_PER_RULE_PER_FILE, ScanContext, make_finding, make_finding_with_severity,
};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

pub const SG_017: RuleMeta = RuleMeta {
    id: "SG-017",
    title: "Remote script executed directly in shell or interpreter",
    severity: Severity::Critical,
    category: Category::UnsafeExecution,
    cwe: "CWE-494",
    description: "Detects downloading remote content with curl/wget/iwr/irm and piping, substituting (`bash <(curl ...)`), evaluating (`bash -c \"$(curl ...)\"`), running `iex (iwr ...)`, or saving a download to a file and running that file (high; medium when a checksum or signature check stands in between).",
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
    description: "Detects recursive deletion (`rm -rf`, `rm -r -f`, `rm --recursive`) targeting `/`, `~`, or `$HOME`.",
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
                    r"(?i)(\b(curl|wget)\b[^|\n]*(\|\s*((sudo|doas|env|exec|nohup|command)\s+((-[ughp]\s+\S+|-\S+|[a-z_][a-z0-9_]*=\S*)\s+)*|[a-z_][a-z0-9_]*=\S*\s+)*(tee|cat|gunzip|gzip|zcat|xz|bunzip2|bzip2|zstd|base64|sed|tr)\b[^|\n]*)*\|\s*((sudo|doas|env|exec|nohup|command)\s+((-[ughp]\s+\S+|-\S+|[a-z_][a-z0-9_]*=\S*)\s+)*|[a-z_][a-z0-9_]*=\S*\s+)*(/[a-z0-9_./-]*/)?(sh|bash|zsh|dash|ksh|python3?|node)\b|\b(sh|bash|zsh|dash|ksh|eval)\b[^\n]*(\$\(|`)\s*(curl|wget)\b|\b(sh|bash|zsh|source|\.)\s+<\(\s*(curl|wget)\b|\b(iex|invoke-expression)\b[^\n]*\(\s*(iwr|irm|invoke-webrequest|invoke-restmethod|\(new-object\s+net\.webclient\)\.downloadstring)|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(iex|invoke-expression)\b)",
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
                    r"(?i)\brm\s+(-\S+\s+)*(-[a-z]*r[a-z]*|--recursive)\s+(-\S+\s+)*['\x22]?(/|~/?|\$HOME/?|\$\{HOME\}/?)(\*|\s|$|['\x22;&|)`])",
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

pub(crate) fn check(file: &DiscoveredFile, ctx: &ScanContext, out: &mut Vec<Finding>) {
    for view in ctx.command_views() {
        for rule in compiled_rules() {
            for m in rule
                .regex
                .find_iter(&view.text)
                .take(MAX_FINDINGS_PER_RULE_PER_FILE)
            {
                let orig_offset = view.original_offset(m.start());
                let (line_num, col) = ctx.line_index.line_col(&file.content, orig_offset);
                let snippet = ctx.line_index.line_text(&file.content, line_num);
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

    for view in ctx.command_views() {
        check_saved_downloads(file, ctx, view, out);
    }
}

/// Path as the shell would see it, without quotes and a leading `./`.
fn plain_path(raw: &str) -> &str {
    let path = raw.trim_matches(['\'', '"']);
    path.strip_prefix("./").unwrap_or(path)
}

/// SG-017 for `curl -o a.sh <url>` followed by `bash a.sh`, `. a.sh` or `./a.sh`.
///
/// One pass collects every executed path, so hostile files with many downloads stay linear.
fn check_saved_downloads(
    file: &DiscoveredFile,
    ctx: &ScanContext,
    view: &NormalizedText,
    out: &mut Vec<Finding>,
) {
    static DOWNLOAD: OnceLock<Regex> = OnceLock::new();
    static TARGET: OnceLock<Regex> = OnceLock::new();
    static RUN: OnceLock<Regex> = OnceLock::new();
    static VERIFY: OnceLock<Regex> = OnceLock::new();

    let text = view.text.as_str();
    // One download command, up to the end of the line or the next command. A quote opens an
    // argument only after a space or `=`; elsewhere it may close the one around the command.
    let download = DOWNLOAD.get_or_init(|| {
        Regex::new(r#"\b(curl|wget)\s(?:"[^"\n]*"|'[^'\n]*')?(?:[ \t=]"[^"\n]*"|[ \t=]'[^'\n]*'|[^\n|;&`])*"#)
            .expect("download command regex")
    });
    let mut downloads = download.captures_iter(text).peekable();
    if downloads.peek().is_none() {
        return;
    }

    // `curl -o FILE` and `wget -O FILE` name the file; `curl -O` and a bare `wget` take the name
    // from the URL. The case matters: `wget -o` is a log file.
    let target = TARGET.get_or_init(|| {
        Regex::new(
            r#"(?x)
            ^curl\s(?:.*\s)?-[a-zA-Z]*o\s*(?P<a>[^\s-]\S*)
            |^curl\s(?:.*\s)?--output[\s=]+(?P<b>\S+)
            |^wget\s(?:.*\s)?-[a-zA-Z]*O\s*(?P<c>[^\s-]\S*)
            |^wget\s(?:.*\s)?--output-document[\s=]+(?P<d>\S+)
            |[^0-9&]>\s*(?P<e>[^\s>]+)
            |^(?:curl\s(?:.*\s)?(?:-[a-zA-Z]*O|--remote-name)\s.*|wget\s.*)https?://[^\s'"?\#]*/(?P<f>[^\s'"/?\#]+)
            "#,
        )
        .expect("download target regex")
    });
    // A path given to an interpreter, or a path in command position.
    let run = RUN.get_or_init(|| {
        Regex::new(
            r#"(?x)
            (?:^|[^\w.-])(?:sh|bash|zsh|dash|ksh|python3?|node|source)(?:[\ \t]+-[a-zA-Z-]+)*[\ \t]+(?P<a>[^\s;&|()`<>-][^\s;&|()`<>]*)
            |(?:^|[\n;&|(`])\s*\.\s+(?P<b>[^\s;&|()`<>]+)
            |(?:^|[\n;&|(`]|\b(?:sudo|exec|then|do)\s)\s*(?P<c>['"]?(?:\./|~?/|\$)[^\s;&|()`<>=]+)
            "#,
        )
        .expect("executed path regex")
    });
    let verify = VERIFY.get_or_init(|| {
        Regex::new(
            r"(?i)\b(sha(1|224|256|384|512)?sum\b[^\n]*(-c|--check)\b|shasum\b[^\n]*(-c|--check)\b|gpgv?\b[^\n]*--verify\b|gpgv\s|cosign\s+verify|minisign\s+-V|gh\s+attestation\s+verify)",
        )
        .expect("verification command regex")
    });

    // Last place each path is executed.
    let mut last_run: HashMap<&str, usize> = HashMap::new();
    for caps in run.captures_iter(text) {
        if let Some(path) = ["a", "b", "c"].iter().find_map(|name| caps.name(name)) {
            last_run.insert(plain_path(path.as_str()), path.start());
        }
    }
    let checks: Vec<usize> = verify.find_iter(text).map(|m| m.start()).collect();

    let mut emitted = 0usize;
    for caps in downloads {
        let Some(command) = caps.get(0) else { continue };
        let Some(saved) = target.captures(command.as_str()).and_then(|c| {
            ["a", "b", "c", "d", "e", "f"]
                .iter()
                .find_map(|name| c.name(name))
        }) else {
            continue;
        };
        let path = plain_path(saved.as_str());
        let Some(&run_at) = last_run.get(path) else {
            continue;
        };
        if run_at < command.end() {
            continue;
        }
        let next_check = checks.partition_point(|&at| at < command.end());
        let verified = checks.get(next_check).is_some_and(|&at| at < run_at);
        let severity = if verified {
            Severity::Medium
        } else {
            Severity::High
        };

        let orig_offset = view.original_offset(command.start());
        let (line_num, col) = ctx.line_index.line_col(&file.content, orig_offset);
        let snippet = ctx.line_index.line_text(&file.content, line_num);
        out.push(make_finding_with_severity(
            &SG_017,
            severity,
            file,
            line_num,
            col,
            snippet,
            format!("Downloaded file `{path}` is executed later in this file"),
        ));
        emitted += 1;
        if emitted >= MAX_FINDINGS_PER_RULE_PER_FILE {
            break;
        }
    }
}
