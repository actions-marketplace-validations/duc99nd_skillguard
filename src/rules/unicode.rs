use crate::discovery::DiscoveredFile;
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::normalize::{
    find_mixed_script_homoglyph, is_bidi_mark, is_bidi_override, is_tag_block,
    is_variation_selector_supplement, normalize_for_matching,
};
use crate::rules::{
    byte_offset_to_line_col, is_strict_explicit_ignore_body, make_finding,
    make_finding_with_severity,
};
use regex::Regex;
use std::sync::OnceLock;

pub const SG_001: RuleMeta = RuleMeta {
    id: "SG-001",
    title: "Bidirectional Unicode override (Trojan Source)",
    severity: Severity::Critical,
    category: Category::UnicodeStealth,
    cwe: "CWE-116",
    description: "Detects Unicode bidirectional override/embedding/isolate control characters (U+202A..U+202E, U+2066..U+2069) that visually reorder instructions or code.",
    remediation: "Remove all bidirectional override/isolate control characters and inspect the raw bytes of the file.",
};

pub const SG_002: RuleMeta = RuleMeta {
    id: "SG-002",
    title: "Invisible Unicode Tag Block or Variation Selector smuggling",
    severity: Severity::Critical,
    category: Category::UnicodeStealth,
    cwe: "CWE-116",
    description: "Detects Unicode Tag Block (U+E0000..U+E007F) and Variation Selectors Supplement (U+E0100..U+E01EF) payloads used to smuggle invisible instructions inside text or emojis.",
    remediation: "Strip all Unicode Tag Block and Variation Selector Supplement characters immediately and treat the skill as untrusted.",
};

pub const SG_003: RuleMeta = RuleMeta {
    id: "SG-003",
    title: "Suspicious zero-width, soft-hyphen, or invisible filler characters",
    severity: Severity::High,
    category: Category::UnicodeStealth,
    cwe: "CWE-116",
    description: "Detects invisible characters (U+200B, U+200C, U+2060..U+2064, U+00AD, U+3164, mid-file BOM, non-emoji ZWJ, or out-of-context directional marks) used to obfuscate text.",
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

pub const SG_031: RuleMeta = RuleMeta {
    id: "SG-031",
    title: "Mixed-script homoglyph spoofing",
    severity: Severity::High,
    category: Category::UnicodeStealth,
    cwe: "CWE-1007",
    description: "Detects tokens mixing ASCII Latin letters with Cyrillic or Greek confusable lookalike characters (e.g. Cyrillic `і` inside `іgnore`) to bypass review or scanners.",
    remediation: "Replace confusable non-Latin lookalike characters with standard ASCII characters and audit the surrounding instructions.",
};

pub const RULES: &[RuleMeta] = &[SG_001, SG_002, SG_003, SG_004];

fn is_likely_emoji(c: char) -> bool {
    matches!(
        c as u32,
        0x2600..=0x27BF
            | 0xFE0E..=0xFE0F
            | 0x1F1E6..=0x1F1FF
            | 0x1F300..=0x1FAFF
    )
}

fn is_rtl_script_char(c: char) -> bool {
    matches!(
        c as u32,
        0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF
    )
}

fn is_stealth_filler(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD | 0x115F | 0x1160 | 0x200B | 0x200C | 0x2060..=0x2064 | 0x3164 | 0xFFA0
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
        let mut reported_bidi_mark = false;

        let vs_supp_count = chars
            .iter()
            .filter(|&&c| is_variation_selector_supplement(c))
            .count();

        for (ci, &ch) in chars.iter().enumerate() {
            if !reported_bidi && is_bidi_override(ch) {
                reported_bidi = true;
                out.push(make_finding(
                    &SG_001,
                    file,
                    line_num,
                    ci + 1,
                    line,
                    format!(
                        "Found bidirectional override/isolate control character U+{:04X} (Trojan Source risk)",
                        ch as u32
                    ),
                ));
            } else if !reported_bidi_mark && is_bidi_mark(ch) {
                // Legitimate Arabic/Hebrew prose often uses LRM/RLM/ALM (U+200E/U+200F/U+061C).
                // Only flag as Low when the line has no RTL script context.
                let has_rtl_context = chars.iter().any(|&c| is_rtl_script_char(c));
                if !has_rtl_context {
                    reported_bidi_mark = true;
                    out.push(make_finding_with_severity(
                        &SG_003,
                        Severity::Low,
                        file,
                        line_num,
                        ci + 1,
                        line,
                        format!(
                            "Found directional mark U+{:04X} outside RTL script context",
                            ch as u32
                        ),
                    ));
                }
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
            } else if !reported_tag && vs_supp_count >= 2 && is_variation_selector_supplement(ch) {
                reported_tag = true;
                out.push(make_finding(
                    &SG_002,
                    file,
                    line_num,
                    ci + 1,
                    line,
                    format!(
                        "Found {vs_supp_count} Variation Selectors Supplement character(s) starting at U+{:04X} (possible emoji smuggling)",
                        ch as u32
                    ),
                ));
            } else if !reported_zw {
                let is_mid_bom = ch == '\u{FEFF}' && !(line_num == 1 && ci == 0);
                let is_suspicious_invisible = if is_stealth_filler(ch) {
                    true
                } else if ch == '\u{200D}' {
                    let prev_emoji = ci > 0 && is_likely_emoji(chars[ci - 1]);
                    let next_emoji = ci + 1 < chars.len() && is_likely_emoji(chars[ci + 1]);
                    !(prev_emoji || next_emoji)
                } else {
                    is_mid_bom
                };

                if is_suspicious_invisible {
                    reported_zw = true;
                    out.push(make_finding(
                        &SG_003,
                        file,
                        line_num,
                        ci + 1,
                        line,
                        format!(
                            "Found invisible/stealth character U+{:04X} outside emoji sequence",
                            ch as u32
                        ),
                    ));
                }
            }
        }

        // SG-031: Mixed-script homoglyph spoofing inside a single token (e.g. Cyrillic `і` in `іgnore`).
        if let Some((col, token, conf)) = find_mixed_script_homoglyph(line) {
            out.push(make_finding(
                &SG_031,
                file,
                line_num,
                col,
                line,
                format!(
                    "Token `{token}` mixes Latin letters with confusable homoglyph U+{:04X}",
                    conf as u32
                ),
            ));
        }
    }

    if file.kind.is_instruction_doc() {
        for cap in html_comment_regex().captures_iter(&file.content) {
            let Some(full) = cap.get(0) else { continue };
            let Some(inner) = cap.get(1) else { continue };
            let inner_text = inner.as_str();
            // Only skip comments whose ENTIRE body is a strict explicit `skillguard-ignore: SG-XXX` list.
            if is_strict_explicit_ignore_body(inner_text) {
                continue;
            }
            let normalized = normalize_for_matching(inner_text);
            if let Some(hit) = suspicious_comment_payload_regex().find(&normalized.text) {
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
