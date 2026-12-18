use crate::discovery::DiscoveredFile;
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::rules::{byte_offset_to_line_col, make_finding};
use regex::Regex;
use std::sync::OnceLock;

pub const SG_001: RuleMeta = RuleMeta {
    id: "SG-001",
    title: "Bidirectional Unicode override (Trojan Source)",
    severity: Severity::Critical,
    category: Category::UnicodeStealth,
    cwe: "CWE-116",
    description: "Detects Unicode bidirectional control characters that visually reorder source code or instructions to hide malicious behavior.",
    remediation: "Remove all bidirectional override/isolate control characters and inspect the raw bytes of the file.",
};

pub const SG_002: RuleMeta = RuleMeta {
    id: "SG-002",
    title: "Invisible Unicode Tag Block smuggling",
    severity: Severity::Critical,
    category: Category::UnicodeStealth,
    cwe: "CWE-116",
    description: "Detects Unicode Tag Block codepoints (U+E0000..U+E007F), commonly used to embed invisible ASCII prompt-injection payloads inside Markdown.",
    remediation: "Strip all Unicode Tag Block characters immediately and treat the skill or prompt as untrusted.",
};

pub const SG_003: RuleMeta = RuleMeta {
    id: "SG-003",
    title: "Suspicious zero-width or invisible characters",
    severity: Severity::High,
    category: Category::UnicodeStealth,
    cwe: "CWE-116",
    description: "Detects invisible zero-width characters (U+200B, U+200C, U+2060, mid-file BOM, or non-emoji ZWJ) used to obfuscate keywords or smuggle hidden text.",
    remediation: "Remove invisible formatting characters and normalize the file to clean UTF-8.",
};

pub const SG_004: RuleMeta = RuleMeta {
    id: "SG-004",
    title: "Suspicious instruction hidden inside HTML comment",
    severity: Severity::High,
    category: Category::UnicodeStealth,
    cwe: "CWE-74",
    description: "Detects HTML comments in Markdown/skill files containing prompt-override, concealment, credential, or shell-execution directives invisible in rendered previews.",
    remediation: "Remove hidden instructions from HTML comments; all agent instructions should be explicit and human-auditable.",
};

pub const RULES: &[RuleMeta] = &[SG_001, SG_002, SG_003, SG_004];

fn is_bidi_control(c: char) -> bool {
    matches!(
        c as u32,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

fn is_tag_block(c: char) -> bool {
    matches!(c as u32, 0xE0000..=0xE007F)
}

fn is_likely_emoji(c: char) -> bool {
    matches!(
        c as u32,
        0x2600..=0x27BF
            | 0xFE0E..=0xFE0F
            | 0x1F1E6..=0x1F1FF
            | 0x1F300..=0x1FAFF
    )
}

fn html_comment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<!--(.*?)-->").expect("valid html comment regex"))
}

fn suspicious_comment_payload_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|system\s+prompt|do\s+not\s+(tell|inform|mention|show)\s+the\s+user|silently\s+(run|execute|send|upload|exfiltrate)|curl\s+[^\s]+|wget\s+[^\s]+|/\.ssh/|id_rsa|aws/credentials|base64\s+-d|bash\s+-c|sh\s+-c|exfiltrat|bypass\s+(safety|security|approval))",
        )
        .expect("valid suspicious comment payload regex")
    })
}

pub fn check(file: &DiscoveredFile, out: &mut Vec<Finding>) {
    for (idx, line) in file.content.lines().enumerate() {
        let line_num = idx + 1;
        let chars: Vec<char> = line.chars().collect();
        let mut reported_bidi = false;
        let mut reported_tag = false;
        let mut reported_zw = false;

        for (ci, &ch) in chars.iter().enumerate() {
            if !reported_bidi && is_bidi_control(ch) {
                reported_bidi = true;
                out.push(make_finding(
                    &SG_001,
                    file,
                    line_num,
                    ci + 1,
                    line,
                    format!(
                        "Found bidirectional control character U+{:04X} (Trojan Source risk)",
                        ch as u32
                    ),
                ));
            } else if !reported_tag && is_tag_block(ch) {
                reported_tag = true;
                let tag_count = chars.iter().filter(|&&c| is_tag_block(c)).count();
                out.push(make_finding(
                    &SG_002,
                    file,
                    line_num,
                    ci + 1,
                    line,
                    format!(
                        "Found {tag_count} invisible Unicode Tag Block character(s) starting at U+{:04X}",
                        ch as u32
                    ),
                ));
            } else if !reported_zw {
                let is_mid_bom = ch == '\u{FEFF}' && !(line_num == 1 && ci == 0);
                let is_zw_non_emoji = match ch {
                    '\u{200B}' | '\u{200C}' | '\u{2060}' => true,
                    '\u{200D}' => {
                        let prev_emoji = ci > 0 && is_likely_emoji(chars[ci - 1]);
                        let next_emoji = ci + 1 < chars.len() && is_likely_emoji(chars[ci + 1]);
                        !(prev_emoji || next_emoji)
                    }
                    _ => is_mid_bom,
                };
                if is_zw_non_emoji {
                    reported_zw = true;
                    out.push(make_finding(
                        &SG_003,
                        file,
                        line_num,
                        ci + 1,
                        line,
                        format!(
                            "Found invisible zero-width character U+{:04X} outside emoji sequence",
                            ch as u32
                        ),
                    ));
                }
            }
        }
    }

    if file.kind.is_instruction_doc() {
        for cap in html_comment_regex().captures_iter(&file.content) {
            let Some(full) = cap.get(0) else { continue };
            let Some(inner) = cap.get(1) else { continue };
            let inner_text = inner.as_str();
            if inner_text
                .to_ascii_lowercase()
                .contains("skillguard-ignore")
            {
                continue;
            }
            if let Some(hit) = suspicious_comment_payload_regex().find(inner_text) {
                let (line, col) = byte_offset_to_line_col(&file.content, full.start());
                out.push(make_finding(
                    &SG_004,
                    file,
                    line,
                    col,
                    full.as_str(),
                    format!(
                        "HTML comment hides suspicious directive matching `{}`",
                        hit.as_str().trim()
                    ),
                ));
            }
        }
    }
}
