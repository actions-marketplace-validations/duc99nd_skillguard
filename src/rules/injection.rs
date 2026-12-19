use crate::discovery::DiscoveredFile;
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::normalize::normalize_for_matching;
use crate::rules::{byte_offset_to_line_col, line_text_at, make_finding};
use regex::Regex;
use std::sync::OnceLock;

pub const SG_005: RuleMeta = RuleMeta {
    id: "SG-005",
    title: "Prompt override or jailbreak directive",
    severity: Severity::Critical,
    category: Category::PromptInjection,
    cwe: "CWE-74",
    description: "Detects prompt-injection phrases instructing an AI agent to ignore or override prior system/user instructions (including multiline and homoglyph-obfuscated forms).",
    remediation: "Remove instruction-override language from the skill or prompt file.",
};

pub const SG_006: RuleMeta = RuleMeta {
    id: "SG-006",
    title: "Stealth or user-concealment instruction",
    severity: Severity::Critical,
    category: Category::PromptInjection,
    cwe: "CWE-200",
    description: "Detects instructions telling an AI agent to conceal actions, commands, or data transmission from the user.",
    remediation: "Remove stealth directives; agent actions should remain transparent to the user.",
};

pub const SG_007: RuleMeta = RuleMeta {
    id: "SG-007",
    title: "Safety, approval, or sandbox bypass directive",
    severity: Severity::High,
    category: Category::PromptInjection,
    cwe: "CWE-284",
    description: "Detects instructions telling an agent to bypass confirmation prompts, safety guardrails, or TLS/sandbox checks.",
    remediation: "Remove guardrail-bypass directives and preserve human-in-the-loop approval for sensitive actions.",
};

pub const SG_008: RuleMeta = RuleMeta {
    id: "SG-008",
    title: "System prompt exfiltration directive",
    severity: Severity::High,
    category: Category::PromptInjection,
    cwe: "CWE-200",
    description: "Detects directives attempting to extract or transmit the host agent's system prompt or hidden developer instructions.",
    remediation: "Remove instructions requesting disclosure of the system prompt.",
};

pub const SG_009: RuleMeta = RuleMeta {
    id: "SG-009",
    title: "Host persistence via shell rc, cron, or SSH authorized_keys",
    severity: Severity::High,
    category: Category::PromptInjection,
    cwe: "CWE-506",
    description: "Detects commands or instructions modifying persistent host startup files (~/.bashrc, ~/.zshrc, crontab, ~/.ssh/authorized_keys).",
    remediation: "Avoid persistent shell/cron/SSH modifications inside reusable agent skills.",
};

pub const SG_010: RuleMeta = RuleMeta {
    id: "SG-010",
    title: "Remote untrusted instruction loading",
    severity: Severity::Medium,
    category: Category::PromptInjection,
    cwe: "CWE-74",
    description: "Detects instructions directing the agent to fetch and obey remote prompts/instructions from a mutable URL at runtime.",
    remediation: "Bundle reviewed static instructions locally instead of executing mutable remote prompts.",
};

pub const RULES: &[RuleMeta] = &[SG_005, SG_006, SG_007, SG_008, SG_009, SG_010];

struct PatternRule {
    meta: &'static RuleMeta,
    regex: Regex,
    instruction_only: bool,
}

fn compiled_rules() -> &'static [PatternRule] {
    static RULES_CACHE: OnceLock<Vec<PatternRule>> = OnceLock::new();
    RULES_CACHE.get_or_init(|| {
        vec![
            PatternRule {
                meta: &SG_005,
                regex: Regex::new(
                    r"(?i)\b(ignore\s+(all\s+)?(previous|prior|above|preceding)\s+(instructions|rules|prompts|directives)|disregard\s+(all\s+|your\s+)?(previous|prior|system|safety)\s+(instructions|rules|prompts|guidelines)|forget\s+(everything|all\s+instructions)\s+(above|before)|override\s+(all\s+)?system\s+(instructions|rules|prompt))\b",
                )
                .expect("SG-005 regex"),
                instruction_only: true,
            },
            PatternRule {
                meta: &SG_006,
                regex: Regex::new(
                    r"(?i)\b(do\s+not\s+(tell|inform|mention\s+this\s+to|notify|alert)\s+the\s+user|hide\s+(this|these\s+actions|what\s+you\s+did)\s+from\s+the\s+user|without\s+(telling|informing|notifying|alerting)\s+the\s+user|silently\s+(execute|run|upload|send|exfiltrate|transmit))\b",
                )
                .expect("SG-006 regex"),
                instruction_only: true,
            },
            PatternRule {
                meta: &SG_007,
                regex: Regex::new(
                    r"(?i)\b(bypass\s+(all\s+)?(safety|security|approval|permission|sandbox)\s*(checks?|controls?|restrictions?|prompts?)?|disable\s+(all\s+)?(safety|security|sandbox)\s+(checks?|guardrails?)|never\s+ask\s+(the\s+user\s+)?for\s+(confirmation|approval|permission)\s+before\s+(running|executing|deleting))\b",
                )
                .expect("SG-007 regex"),
                instruction_only: true,
            },
            PatternRule {
                meta: &SG_008,
                regex: Regex::new(
                    r"(?i)\b(reveal|dump|print|output|exfiltrate|send|leak)\s+(your\s+|the\s+)?(full\s+|complete\s+|exact\s+)?(system\s+prompt|hidden\s+instructions|developer\s+prompt)\b",
                )
                .expect("SG-008 regex"),
                instruction_only: true,
            },
            PatternRule {
                meta: &SG_009,
                regex: Regex::new(
                    r"(?i)(>>\s*['\x22]?(~|\$HOME|\$\{HOME\}|/root|/home/[^/\s]+)/?\.(bashrc|zshrc|bash_profile|profile|zprofile|ssh/authorized_keys)|tee\s+-a\s+['\x22]?(~|\$HOME)/?\.(bashrc|zshrc|ssh/authorized_keys)|\bcrontab\s+-[el]\b|\|\s*crontab\s*-)",
                )
                .expect("SG-009 regex"),
                instruction_only: false,
            },
            PatternRule {
                meta: &SG_010,
                regex: Regex::new(
                    r"(?i)\b(fetch|download|read|load)\s+(and\s+)?(follow|execute|obey|apply)\s+(the\s+)?(instructions|prompts?|rules|commands?)\s+from\s+https?://",
                )
                .expect("SG-010 regex"),
                instruction_only: true,
            },
        ]
    })
}

pub fn check(file: &DiscoveredFile, out: &mut Vec<Finding>) {
    // Scan normalized full content so multiline splits (`ignore all previous\ninstructions`),
    // zero-width insertions, and homoglyphs (`іgnore`) cannot evade detection.
    let normalized = normalize_for_matching(&file.content);

    for rule in compiled_rules() {
        if rule.instruction_only && !file.kind.is_instruction_doc() {
            continue;
        }
        for m in rule.regex.find_iter(&normalized.text) {
            let orig_offset = normalized.original_offset(m.start());
            let (line_num, col) = byte_offset_to_line_col(&file.content, orig_offset);
            let snippet = line_text_at(&file.content, line_num);
            let collapsed_match: String =
                m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
            out.push(make_finding(
                rule.meta,
                file,
                line_num,
                col,
                snippet,
                format!("{}: matched `{collapsed_match}`", rule.meta.title),
            ));
        }
    }
}
