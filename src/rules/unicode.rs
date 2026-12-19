use crate::discovery::{DiscoveredFile, FileAnomaly};
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::normalize::{
    find_mixed_script_homoglyph, is_bidi_mark, is_bidi_override, is_bmp_variation_selector,
    is_tag_block, is_variation_selector_supplement, normalize_for_matching,
};
use crate::rules::{
    MAX_FINDINGS_PER_RULE_PER_FILE, ScanContext, is_strict_explicit_ignore_body, make_finding,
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
    description: "Detects invisible characters (U+200B, U+200C, U+2060..U+2064, U+00AD, U+034F, U+17B4..U+17B5, U+180E, U+3164, mid-file BOM, non-emoji ZWJ, or misplaced variation selectors U+FE00..U+FE0F).",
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

fn is_likely_emoji_or_symbol(c: char) -> bool {
    matches!(
        c as u32,
        0x00A9
            | 0x00AE
            | 0x203C
            | 0x2049
            | 0x20E3
            | 0x2122
            | 0x2139
            | 0x2194..=0x21AA
            | 0x2300..=0x27BF
            | 0x2934..=0x2B55
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0xFE0E..=0xFE0F
            | 0x1F000..=0x1FAFF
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
        0x00AD | 0x034F | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180E | 0x200B | 0x200C | 0x2060
            ..=0x2064 | 0x3164 | 0xFFA0
    )
}

fn html_comment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<!--(.*?)(?:-->|$)").expect("valid html comment regex"))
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

fn is_predominantly_binary(file: &DiscoveredFile) -> bool {
    let total_chars = file.content.len().max(1);
    file.anomalies.iter().any(|a| match a {
        FileAnomaly::InvalidUtf8 { replacement_count } => {
            *replacement_count > 16 && replacement_count.saturating_mul(10) > total_chars
        }
        FileAnomaly::ContainsNulBytes { count } => {
            *count > 16 && count.saturating_mul(10) > total_chars
        }
        _ => false,
    })
}

/// Markup/data files (HTML, SVG, CSS, CSV, XML) routinely contain U+200B/U+FEFF from copied
/// web content and are not executed by agents, so invisible characters there are reported at Low.
fn is_low_risk_markup(file: &DiscoveredFile) -> bool {
    let ext = file
        .path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(
        ext.as_deref(),
        Some("html" | "htm" | "svg" | "css" | "scss" | "less" | "csv" | "tsv" | "xml")
    )
}

pub(crate) fn check(file: &DiscoveredFile, ctx: &ScanContext, out: &mut Vec<Finding>) {
    let mut sg001_count = 0usize;
    let mut sg002_count = 0usize;
    let mut sg003_high_count = 0usize;
    let mut sg003_low_count = 0usize;
    let mut sg031_count = 0usize;
    let skip_homoglyph_noise = is_predominantly_binary(file);
    let sg003_stealth_severity = if is_low_risk_markup(file) {
        Severity::Low
    } else {
        Severity::High
    };

    for (idx, line) in file.content.lines().enumerate() {
        if line.is_ascii() {
            continue;
        }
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
            if !reported_bidi
                && sg001_count < MAX_FINDINGS_PER_RULE_PER_FILE
                && is_bidi_override(ch)
            {
                reported_bidi = true;
                sg001_count += 1;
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
            } else if !reported_bidi_mark
                && sg003_low_count < MAX_FINDINGS_PER_RULE_PER_FILE
                && is_bidi_mark(ch)
            {
                let has_rtl_context = chars.iter().any(|&c| is_rtl_script_char(c));
                if !has_rtl_context {
                    reported_bidi_mark = true;
                    sg003_low_count += 1;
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
            } else if !reported_tag
                && sg002_count < MAX_FINDINGS_PER_RULE_PER_FILE
                && is_tag_block(ch)
            {
                reported_tag = true;
                sg002_count += 1;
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
            } else if !reported_tag
                && sg002_count < MAX_FINDINGS_PER_RULE_PER_FILE
                && vs_supp_count >= 2
                && is_variation_selector_supplement(ch)
            {
                reported_tag = true;
                sg002_count += 1;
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
                let bucket_count = if sg003_stealth_severity == Severity::Low {
                    &mut sg003_low_count
                } else {
                    &mut sg003_high_count
                };
                if *bucket_count >= MAX_FINDINGS_PER_RULE_PER_FILE {
                    continue;
                }
                let is_mid_bom = ch == '\u{FEFF}' && !(line_num == 1 && ci == 0);
                let is_keycap = ci > 0
                    && ci + 1 < chars.len()
                    && chars[ci + 1] == '\u{20E3}'
                    && matches!(chars[ci - 1], '#' | '*' | '0'..='9');
                let is_misplaced_vs = is_bmp_variation_selector(ch)
                    && !is_keycap
                    && !(ci > 0 && is_likely_emoji_or_symbol(chars[ci - 1]));
                let is_suspicious_invisible = if is_stealth_filler(ch) || is_misplaced_vs {
                    true
                } else if ch == '\u{200D}' {
                    let prev_emoji = ci > 0 && is_likely_emoji_or_symbol(chars[ci - 1]);
                    let next_emoji =
                        ci + 1 < chars.len() && is_likely_emoji_or_symbol(chars[ci + 1]);
                    !(prev_emoji || next_emoji)
                } else {
                    is_mid_bom
                };

                if is_suspicious_invisible {
                    reported_zw = true;
                    *bucket_count += 1;
                    out.push(make_finding_with_severity(
                        &SG_003,
                        sg003_stealth_severity,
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

        if !skip_homoglyph_noise && sg031_count < MAX_FINDINGS_PER_RULE_PER_FILE {
            if let Some((col, token, conf)) = find_mixed_script_homoglyph(line) {
                sg031_count += 1;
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
    }

    if file.kind.is_instruction_doc() {
        let mut sg004_count = 0usize;
        for cap in html_comment_regex().captures_iter(&file.content) {
            if sg004_count >= MAX_FINDINGS_PER_RULE_PER_FILE {
                break;
            }
            let Some(full) = cap.get(0) else { continue };
            let Some(inner) = cap.get(1) else { continue };
            let inner_text = inner.as_str();
            if is_strict_explicit_ignore_body(inner_text) {
                continue;
            }
            let normalized = normalize_for_matching(inner_text);
            if let Some(hit) = suspicious_comment_payload_regex().find(&normalized.text) {
                sg004_count += 1;
                let (line, col) = ctx.line_index.line_col(&file.content, full.start());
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
