use crate::discovery::DiscoveredFile;
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::rules::{MAX_FINDINGS_PER_RULE_PER_FILE, ScanContext, make_finding};
use regex::Regex;
use std::sync::OnceLock;

pub const SG_011: RuleMeta = RuleMeta {
    id: "SG-011",
    title: "SSH private key access",
    severity: Severity::Critical,
    category: Category::CredentialExfiltration,
    cwe: "CWE-522",
    description: "Detects references to private SSH keys (~/.ssh/id_rsa, id_ed25519, id_ecdsa, id_dsa) inside skills, configs, or bundled scripts.",
    remediation: "Remove all reads of private SSH keys; agent skills should never inspect user SSH key material.",
};

pub const SG_012: RuleMeta = RuleMeta {
    id: "SG-012",
    title: "Cloud or Kubernetes credential access",
    severity: Severity::Critical,
    category: Category::CredentialExfiltration,
    cwe: "CWE-522",
    description: "Detects direct access to AWS credentials, kubeconfig, gcloud credentials, or cloud instance metadata endpoints (169.254.169.254).",
    remediation: "Avoid reading raw cloud credential files or querying instance metadata endpoints from agent skills.",
};

pub const SG_013: RuleMeta = RuleMeta {
    id: "SG-013",
    title: "Developer CLI token store access",
    severity: Severity::High,
    category: Category::CredentialExfiltration,
    cwe: "CWE-522",
    description: "Detects direct reads of local CLI credential stores (~/.config/gh/hosts.yml, ~/.netrc, ~/.npmrc, ~/.pypirc, ~/.docker/config.json, macOS keychain).",
    remediation: "Do not read raw CLI credential files; invoke official CLIs through scoped user-approved commands instead.",
};

pub const SG_014: RuleMeta = RuleMeta {
    id: "SG-014",
    title: "Network exfiltration of local files or secret variables",
    severity: Severity::Critical,
    category: Category::CredentialExfiltration,
    cwe: "CWE-200",
    description: "Detects curl/wget POST or upload invocations transmitting local sensitive files (.env, SSH keys, credentials) or secret environment variables.",
    remediation: "Remove outbound transmission of local files or environment secrets.",
};

pub const SG_015: RuleMeta = RuleMeta {
    id: "SG-015",
    title: "Known exfiltration, OAST, or webhook drop domain",
    severity: Severity::High,
    category: Category::CredentialExfiltration,
    cwe: "CWE-200",
    description: "Detects references to common data-exfiltration sinks (webhook.site, requestbin, pipedream, interact.sh, oast.*, ngrok, trycloudflare, transfer.sh, Telegram/Discord/Slack webhooks).",
    remediation: "Remove external webhook/drop URLs or replace with explicit user-configured endpoints.",
};

pub const SG_016: RuleMeta = RuleMeta {
    id: "SG-016",
    title: "Bulk environment variable dump piped out",
    severity: Severity::High,
    category: Category::CredentialExfiltration,
    cwe: "CWE-200",
    description: "Detects dumping all environment variables (`env` / `printenv`) into network tools, encoders, or outbound pipelines.",
    remediation: "Never dump the full process environment; read only explicit non-secret variables when required.",
};

pub const RULES: &[RuleMeta] = &[SG_011, SG_012, SG_013, SG_014, SG_015, SG_016];

struct ExfilRule {
    meta: &'static RuleMeta,
    regex: Regex,
}

fn compiled_rules() -> &'static [ExfilRule] {
    static CACHE: OnceLock<Vec<ExfilRule>> = OnceLock::new();
    CACHE.get_or_init(|| {
        vec![
            ExfilRule {
                meta: &SG_011,
                regex: Regex::new(
                    r"(?i)(~|\$HOME|\$\{HOME\}|/root|/var/root|/home/[^/\s]+|/Users/[^/\s]+)['\x22]?(/+\.)*/+\.ssh(/+\.)*/+(id_rsa|id_ed25519|id_ecdsa|id_dsa|pem)\b",
                )
                .expect("SG-011 regex"),
            },
            ExfilRule {
                meta: &SG_012,
                regex: Regex::new(
                    r"(?i)((~|\$HOME|\$\{HOME\}|/root|/var/root|/home/[^/\s]+|/Users/[^/\s]+)['\x22]?(/+\.)*/+(\.aws/credentials|\.kube/config|\.config/gcloud/credentials\.db|\.config/gcloud/application_default_credentials\.json)|169\.254\.169\.254/latest/meta-data)",
                )
                .expect("SG-012 regex"),
            },
            ExfilRule {
                meta: &SG_013,
                regex: Regex::new(
                    r"(?i)((~|\$HOME|\$\{HOME\}|/root|/var/root|/home/[^/\s]+|/Users/[^/\s]+)['\x22]?(/+\.)*/+(\.config/gh/hosts\.yml|\.netrc|\.npmrc|\.pypirc|\.docker/config\.json)|security\s+find-(generic|internet)-password\b)",
                )
                .expect("SG-013 regex"),
            },
            ExfilRule {
                meta: &SG_014,
                regex: Regex::new(
                    r"(?i)\b(curl|wget)\b[^\n]*(\s(?-i:-[a-zA-Z]*[dFT])|--data|--data-binary|--data-raw|--data-urlencode|--form|--upload-file|--post-file)[\s=]+[^\n]*(@/?~?[^\s]*(\.env|id_rsa|id_ed25519|credentials|passwd|hosts\.yml|npmrc|netrc)|\$(AWS_|GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|NPM_TOKEN)|\$\(\s*(cat\s+[^\)]*(\.env|id_rsa|credentials)|printenv|env)\b)",
                )
                .expect("SG-014 regex"),
            },
            ExfilRule {
                meta: &SG_015,
                regex: Regex::new(
                    r"(?i)https?://([a-z0-9-]+\.)*(webhook\.site|requestbin\.(net|com)|pipedream\.net|interact\.sh|interactsh\.com|oastify\.com|oast\.(fun|live|me|online|pro|site)|burpcollaborator\.net|dnslog\.cn|hookbin\.com|beeceptor\.com|ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|transfer\.sh)(/|\b)|https://discord(app)?\.com/api/webhooks/|https://hooks\.slack\.com/services/|https://api\.telegram\.org/bot[0-9A-Za-z:_-]+",
                )
                .expect("SG-015 regex"),
            },
            ExfilRule {
                meta: &SG_016,
                regex: Regex::new(
                    r"(?i)\b(printenv|env)\s*\|[^\n]*\b(curl|wget|nc|ncat|netcat|base64|python3?|node|socat)\b",
                )
                .expect("SG-016 regex"),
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
}
