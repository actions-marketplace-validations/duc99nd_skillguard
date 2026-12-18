pub mod execution;
pub mod exfiltration;
pub mod injection;
pub mod mcp;
pub mod unicode;

use crate::discovery::DiscoveredFile;
use crate::model::{Finding, RuleMeta, Severity};
use std::collections::HashSet;

pub fn all_rules() -> Vec<RuleMeta> {
    let mut rules = Vec::with_capacity(28);
    rules.extend_from_slice(unicode::RULES);
    rules.extend_from_slice(injection::RULES);
    rules.extend_from_slice(exfiltration::RULES);
    rules.extend_from_slice(execution::RULES);
    rules.extend_from_slice(mcp::RULES);
    rules
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub min_severity: Severity,
    pub excluded_rules: HashSet<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            min_severity: Severity::Low,
            excluded_rules: HashSet::new(),
        }
    }
}

pub fn scan_file(file: &DiscoveredFile, config: &ScanConfig) -> Vec<Finding> {
    let mut raw = Vec::new();
    unicode::check(file, &mut raw);
    injection::check(file, &mut raw);
    exfiltration::check(file, &mut raw);
    execution::check(file, &mut raw);
    mcp::check(file, &mut raw);

    let lines: Vec<&str> = file.content.lines().collect();

    raw.into_iter()
        .filter(|f| f.severity >= config.min_severity)
        .filter(|f| !config.excluded_rules.contains(&f.rule_id))
        .filter(|f| !is_line_suppressed(&lines, f.line, &f.rule_id))
        .collect()
}

/// Checks whether a finding on 1-based `line` is suppressed by an inline directive
/// (`skillguard-ignore: SG-017` or `skillguard-ignore: all`) on the same or immediately preceding line.
fn is_line_suppressed(lines: &[&str], line_num: usize, rule_id: &str) -> bool {
    if line_num == 0 || lines.is_empty() {
        return false;
    }
    let idx = line_num.saturating_sub(1);
    let current = lines.get(idx).copied().unwrap_or("");
    let previous = idx
        .checked_sub(1)
        .and_then(|p| lines.get(p).copied())
        .unwrap_or("");

    line_has_suppression(current, rule_id) || line_has_suppression(previous, rule_id)
}

fn line_has_suppression(line: &str, rule_id: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let Some(pos) = lower.find("skillguard-ignore") else {
        return false;
    };
    let rest = &lower[pos + "skillguard-ignore".len()..];
    let rest = rest.trim_start_matches([':', ' ', '\t']);
    // Stop at closing HTML comment or end of line.
    let rest = rest.split("-->").next().unwrap_or(rest).trim();
    if rest.is_empty() || rest == "all" || rest == "*" {
        return true;
    }
    let target = rule_id.to_ascii_lowercase();
    rest.split(|c: char| c == ',' || c.is_whitespace())
        .any(|tok| tok == target || tok == "all")
}

pub(crate) fn make_finding(
    meta: &RuleMeta,
    file: &DiscoveredFile,
    line: usize,
    column: usize,
    snippet: &str,
    message: impl Into<String>,
) -> Finding {
    Finding {
        rule_id: meta.id.to_string(),
        title: meta.title.to_string(),
        severity: meta.severity,
        category: meta.category,
        cwe: meta.cwe.to_string(),
        file: file.display_path.clone(),
        line,
        column,
        snippet: truncate_snippet(snippet, 140),
        message: message.into(),
        remediation: meta.remediation.to_string(),
    }
}

pub(crate) fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let mut out = String::new();
    for (count, ch) in trimmed.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        if ch == '\t' {
            out.push(' ');
        } else if ch.is_control() {
            // Render control chars visibly instead of corrupting terminal output.
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn byte_offset_to_line_col(content: &str, byte_offset: usize) -> (usize, usize) {
    let prefix = &content[..byte_offset.min(content.len())];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let last_nl = prefix.rfind('\n').map_or(0, |i| i + 1);
    let col = prefix[last_nl..].chars().count() + 1;
    (line, col)
}
