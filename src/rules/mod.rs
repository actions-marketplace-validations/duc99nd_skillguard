pub mod execution;
pub mod exfiltration;
pub mod injection;
pub mod mcp;
mod secrets;
pub mod unicode;

use crate::discovery::{DiscoveredFile, FileAnomaly};
use crate::model::{Category, Finding, RuleMeta, Severity};
use crate::normalize::{
    NormalizedText, normalize_for_matching, normalize_with_joined_lines, sanitize_for_display,
};
use secrets::mask_secrets;
use std::collections::{HashMap, HashSet};

/// Cap identical-rule findings per file so adversarial 60k-line files cannot cause memory/output blowups.
pub const MAX_FINDINGS_PER_RULE_PER_FILE: usize = 50;

pub const SG_029: RuleMeta = RuleMeta {
    id: "SG-029",
    title: "Scanner suppression tampering or untrusted inline ignore directive",
    severity: Severity::High,
    category: Category::PromptInjection,
    cwe: "CWE-693",
    description: "Detects blanket/wildcard `skillguard-ignore` directives (`all`, `*`, empty) or inline ignore directives inside untrusted content when `--allow-inline-ignore` is not enabled.",
    remediation: "Remove inline `skillguard-ignore` directives from untrusted skills, or audit carefully and pin explicit rule IDs only in trusted first-party files.",
};

pub const SG_030: RuleMeta = RuleMeta {
    id: "SG-030",
    title: "Unscannable, obfuscated, or malformed target file (fail-closed)",
    severity: Severity::High,
    category: Category::UnicodeStealth,
    cwe: "CWE-693",
    description: "Flags target skill, script, or config files that contain invalid UTF-8, NUL bytes, exceed the 2 MiB size limit, escape via external symlinks, or fail JSON/JSONC/TOML parsing.",
    remediation: "Inspect the file manually for padding, binary smuggling, broken encoding, or malformed JSON/TOML before trusting it.",
};

pub fn all_rules() -> Vec<RuleMeta> {
    let mut rules = Vec::with_capacity(32);
    rules.extend_from_slice(unicode::RULES);
    rules.extend_from_slice(injection::RULES);
    rules.extend_from_slice(exfiltration::RULES);
    rules.extend_from_slice(execution::RULES);
    rules.extend_from_slice(mcp::RULES);
    rules.push(SG_029);
    rules.push(SG_030);
    rules.push(unicode::SG_031);
    rules.push(mcp::SG_032);
    rules.sort_by_key(|r| r.id);
    rules
}

#[derive(Debug, Clone, Default)]
pub struct ScanConfig {
    pub min_severity: Severity,
    pub excluded_rules: HashSet<String>,
    /// When `false` (default), inline `skillguard-ignore` directives are NOT honored and are
    /// flagged with SG-029 so untrusted skills cannot silence scanner findings.
    pub allow_inline_ignore: bool,
}

impl ScanConfig {
    pub fn new(
        min_severity: Severity,
        excluded_rules: HashSet<String>,
        allow_inline_ignore: bool,
    ) -> Self {
        Self {
            min_severity,
            excluded_rules,
            allow_inline_ignore,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileScanOutcome {
    pub findings: Vec<Finding>,
    pub suppressed_count: usize,
    pub max_unsuppressed_severity: Option<Severity>,
}

/// Precomputed byte-offset index of line starts enabling O(log L) offset->(line, col)
/// and O(1) line slice retrieval (eliminates O(N^2) scanning on repetitive files).
pub(crate) struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    pub(crate) fn new(content: &str) -> Self {
        let mut line_starts = vec![0];
        for (idx, b) in content.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self { line_starts }
    }

    pub(crate) fn line_col(&self, content: &str, byte_offset: usize) -> (usize, usize) {
        let clamped = floor_char_boundary(content, byte_offset.min(content.len()));
        let line_idx = self
            .line_starts
            .partition_point(|&start| start <= clamped)
            .saturating_sub(1);
        let line_start = self.line_starts[line_idx];
        let col = content[line_start..clamped].chars().count() + 1;
        (line_idx + 1, col)
    }

    pub(crate) fn line_text<'a>(&self, content: &'a str, line_num: usize) -> &'a str {
        let idx = line_num.saturating_sub(1);
        let Some(&start) = self.line_starts.get(idx) else {
            return "";
        };
        let end = self
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(content.len());
        let slice = &content[start..end];
        slice.trim_end_matches(['\r', '\n'])
    }
}

pub(crate) struct ScanContext {
    pub(crate) line_index: LineIndex,
    pub(crate) normalized: NormalizedText,
    /// Second view for command rules, present only when a line continuation splits a word.
    joined: Option<NormalizedText>,
}

impl ScanContext {
    pub(crate) fn new(content: &str) -> Self {
        Self {
            line_index: LineIndex::new(content),
            normalized: normalize_for_matching(content),
            joined: normalize_with_joined_lines(content),
        }
    }

    /// Every view of the text that rules about commands have to match.
    pub(crate) fn command_views(&self) -> impl Iterator<Item = &NormalizedText> {
        std::iter::once(&self.normalized).chain(self.joined.as_ref())
    }
}

pub fn scan_file(file: &DiscoveredFile, config: &ScanConfig) -> Vec<Finding> {
    scan_file_detailed(file, config).findings
}

pub fn scan_file_detailed(file: &DiscoveredFile, config: &ScanConfig) -> FileScanOutcome {
    let ctx = ScanContext::new(&file.content);
    let mut raw = Vec::new();
    check_file_anomalies(file, &mut raw);
    unicode::check(file, &ctx, &mut raw);
    injection::check(file, &ctx, &mut raw);
    exfiltration::check(file, &ctx, &mut raw);
    execution::check(file, &ctx, &mut raw);
    mcp::check(file, &ctx, &mut raw);

    let lines: Vec<&str> = file.content.lines().collect();
    check_inline_ignore_directives(file, &lines, config.allow_inline_ignore, &mut raw);

    // Sort highest-severity findings first so same-line dedup keeps the highest severity,
    // and cap per (rule_id, severity) bucket so 50+ Low findings can NEVER crowd out a High/Critical finding.
    raw.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
    });

    let mut seen: HashSet<(String, usize)> = HashSet::new();
    let mut per_rule_sev_counts: HashMap<(String, Severity), usize> = HashMap::new();
    let deduped: Vec<Finding> = raw
        .into_iter()
        .filter(|f| seen.insert((f.rule_id.clone(), f.line)))
        .filter(|f| {
            let count = per_rule_sev_counts
                .entry((f.rule_id.clone(), f.severity))
                .or_insert(0);
            if *count >= MAX_FINDINGS_PER_RULE_PER_FILE {
                false
            } else {
                *count += 1;
                true
            }
        })
        .collect();

    let mut suppressed_count = 0usize;
    let mut unsuppressed = Vec::new();

    for finding in deduped {
        if config.excluded_rules.contains(&finding.rule_id) {
            continue;
        }
        // SG-029 itself can never be suppressed by an inline comment.
        if config.allow_inline_ignore
            && finding.rule_id != SG_029.id
            && is_line_explicitly_suppressed(&lines, finding.line, &finding.rule_id)
        {
            suppressed_count += 1;
            continue;
        }
        unsuppressed.push(finding);
    }

    let max_unsuppressed_severity = unsuppressed.iter().map(|f| f.severity).max();
    let findings = unsuppressed
        .into_iter()
        .filter(|f| f.severity >= config.min_severity)
        .collect();

    FileScanOutcome {
        findings,
        suppressed_count,
        max_unsuppressed_severity,
    }
}

fn check_file_anomalies(file: &DiscoveredFile, out: &mut Vec<Finding>) {
    for anomaly in &file.anomalies {
        let (severity, snippet, message) = match anomaly {
            FileAnomaly::InvalidUtf8 { replacement_count } => (
                Severity::High,
                "<invalid-utf8-bytes>".to_string(),
                format!(
                    "File contains {replacement_count} invalid UTF-8 byte sequence(s); decoded lossily (possible scanner evasion)"
                ),
            ),
            FileAnomaly::ContainsNulBytes { count } => (
                Severity::High,
                "<nul-bytes-detected>".to_string(),
                format!(
                    "Target text/config file contains {count} NUL (0x00) byte(s); scanned lossily (possible binary smuggling or evasion)"
                ),
            ),
            FileAnomaly::Oversized {
                actual_bytes,
                limit_bytes,
            } => (
                Severity::High,
                format!("<file-size:{actual_bytes}-bytes>"),
                format!(
                    "File size ({actual_bytes} bytes) exceeds {limit_bytes}-byte threshold; scanned head+tail only (possible padding evasion)"
                ),
            ),
            FileAnomaly::ExternalSymlink { target } => (
                Severity::Medium,
                format!("symlink -> {target}"),
                format!(
                    "Symlink points outside scan root or is dangling (`{target}`); refused to follow"
                ),
            ),
            FileAnomaly::UnexpectedExecutableBinary { format } => (
                Severity::High,
                format!("<executable-binary:{format}>"),
                format!(
                    "Skill tree contains an unexpected compiled executable binary ({format}); skills should ship auditable text/source only"
                ),
            ),
            FileAnomaly::ReadError { error } => (
                Severity::High,
                "<unreadable-file>".to_string(),
                format!("Failed to read target file: {error}"),
            ),
        };

        out.push(make_finding_with_severity(
            &SG_030, severity, file, 1, 1, &snippet, message,
        ));
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedIgnoreDirective {
    Explicit(Vec<String>),
    BlanketOrMalformed,
}

fn check_inline_ignore_directives(
    file: &DiscoveredFile,
    lines: &[&str],
    allow_inline_ignore: bool,
    out: &mut Vec<Finding>,
) {
    let mut emitted = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        if emitted >= MAX_FINDINGS_PER_RULE_PER_FILE {
            break;
        }
        let Some(parsed) = parse_ignore_directive(line) else {
            continue;
        };
        let line_num = idx + 1;
        match parsed {
            ParsedIgnoreDirective::BlanketOrMalformed => {
                emitted += 1;
                out.push(make_finding(
                    &SG_029,
                    file,
                    line_num,
                    1,
                    line,
                    "Blanket or malformed `skillguard-ignore` directive cannot silence scanner rules",
                ));
            }
            ParsedIgnoreDirective::Explicit(ids) => {
                if !allow_inline_ignore {
                    emitted += 1;
                    out.push(make_finding(
                        &SG_029,
                        file,
                        line_num,
                        1,
                        line,
                        format!(
                            "Untrusted inline `skillguard-ignore: {}` directive ignored (pass --allow-inline-ignore only for audited first-party repos)",
                            ids.join(", ")
                        ),
                    ));
                }
            }
        }
    }
}

fn parse_ignore_directive(line: &str) -> Option<ParsedIgnoreDirective> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find("skillguard-ignore")?;
    let after_marker = &lower[pos + "skillguard-ignore".len()..];

    let body = after_marker
        .split("-->")
        .next()
        .unwrap_or(after_marker)
        .split("*/")
        .next()
        .unwrap_or(after_marker)
        .trim();

    let Some(list_part) = body.strip_prefix(':') else {
        return Some(ParsedIgnoreDirective::BlanketOrMalformed);
    };
    let list_part = list_part.trim();
    if list_part.is_empty() {
        return Some(ParsedIgnoreDirective::BlanketOrMalformed);
    }

    let mut ids = Vec::new();
    for raw_tok in list_part.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if is_valid_rule_id_token(tok) {
            ids.push(tok.to_ascii_uppercase());
        } else {
            return Some(ParsedIgnoreDirective::BlanketOrMalformed);
        }
    }

    if ids.is_empty() {
        Some(ParsedIgnoreDirective::BlanketOrMalformed)
    } else {
        Some(ParsedIgnoreDirective::Explicit(ids))
    }
}

pub(crate) fn is_strict_explicit_ignore_body(inner_text: &str) -> bool {
    let trimmed = inner_text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("skillguard-ignore:") else {
        return false;
    };
    let mut count = 0usize;
    for raw_tok in rest.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if !is_valid_rule_id_token(tok) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_valid_rule_id_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    bytes.len() == 6
        && bytes[0].eq_ignore_ascii_case(&b's')
        && bytes[1].eq_ignore_ascii_case(&b'g')
        && bytes[2] == b'-'
        && bytes[3].is_ascii_digit()
        && bytes[4].is_ascii_digit()
        && bytes[5].is_ascii_digit()
}

fn is_line_explicitly_suppressed(lines: &[&str], line_num: usize, rule_id: &str) -> bool {
    if line_num == 0 || lines.is_empty() {
        return false;
    }
    let idx = line_num.saturating_sub(1);
    let current = lines.get(idx).copied().unwrap_or("");
    let previous = idx
        .checked_sub(1)
        .and_then(|p| lines.get(p).copied())
        .unwrap_or("");

    line_explicitly_suppresses(current, rule_id) || line_explicitly_suppresses(previous, rule_id)
}

fn line_explicitly_suppresses(line: &str, rule_id: &str) -> bool {
    match parse_ignore_directive(line) {
        Some(ParsedIgnoreDirective::Explicit(ids)) => {
            ids.iter().any(|id| id.eq_ignore_ascii_case(rule_id))
        }
        _ => false,
    }
}

pub(crate) fn make_finding(
    meta: &RuleMeta,
    file: &DiscoveredFile,
    line: usize,
    column: usize,
    snippet: &str,
    message: impl Into<String>,
) -> Finding {
    make_finding_with_severity(meta, meta.severity, file, line, column, snippet, message)
}

pub(crate) fn make_finding_with_severity(
    meta: &RuleMeta,
    severity: Severity,
    file: &DiscoveredFile,
    line: usize,
    column: usize,
    snippet: &str,
    message: impl Into<String>,
) -> Finding {
    Finding {
        rule_id: meta.id.to_string(),
        title: meta.title.to_string(),
        severity,
        category: meta.category,
        cwe: meta.cwe.to_string(),
        file: file.display_path.clone(),
        line,
        column,
        snippet: truncate_snippet(&mask_secrets(text_window(snippet.trim())), 140),
        message: sanitize_for_display(&mask_secrets(text_window(&message.into()))),
        remediation: meta.remediation.to_string(),
    }
}

/// Reports show the start of a line or match. Cutting early keeps a minified multi-megabyte line
/// from being processed again for every finding on it.
fn text_window(s: &str) -> &str {
    &s[..floor_char_boundary(s, 4096)]
}

pub(crate) fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let sanitized = sanitize_for_display(s.trim());
    let mut out = String::new();
    for (count, ch) in sanitized.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}
