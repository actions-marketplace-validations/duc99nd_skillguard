use crate::model::{RuleMeta, ScanReport, Severity};
use std::fmt::Write;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED_BOLD: &str = "\x1b[1;31m";
const YELLOW_BOLD: &str = "\x1b[1;33m";
const CYAN_BOLD: &str = "\x1b[1;36m";
const GREEN_BOLD: &str = "\x1b[1;32m";
const MAGENTA_BOLD: &str = "\x1b[1;35m";

fn badge(severity: Severity, color: bool) -> String {
    let label = format!("{:<8}", severity.label());
    if !color {
        return format!("[{label}]");
    }
    let code = match severity {
        Severity::Critical => MAGENTA_BOLD,
        Severity::High => RED_BOLD,
        Severity::Medium => YELLOW_BOLD,
        Severity::Low => CYAN_BOLD,
    };
    format!("{code}[{label}]{RESET}")
}

pub fn render(report: &ScanReport, color: bool) -> String {
    let mut out = String::new();
    let header_style = if color { BOLD } else { "" };
    let dim = if color { DIM } else { "" };
    let reset = if color { RESET } else { "" };
    let green = if color { GREEN_BOLD } else { "" };

    let _ = writeln!(
        out,
        "{header_style}skillguard v{}{reset} — scanned {} file(s)",
        report.version, report.files_scanned
    );

    if report.findings.is_empty() {
        let _ = writeln!(out, "{green}✓ No security issues found.{reset}");
        return out;
    }

    let _ = writeln!(out);
    for finding in &report.findings {
        let _ = writeln!(
            out,
            "{} {header_style}{}{reset} {} ({})",
            badge(finding.severity, color),
            finding.rule_id,
            finding.title,
            finding.cwe
        );
        let _ = writeln!(
            out,
            "  {dim}-->{reset} {}:{}:{}",
            finding.file, finding.line, finding.column
        );
        let _ = writeln!(out, "  {dim} | {reset} {}", finding.snippet);
        let _ = writeln!(out, "  {dim}why:{reset} {}", finding.message);
        let _ = writeln!(out, "  {dim}fix:{reset} {}", finding.remediation);
        let _ = writeln!(out);
    }

    let s = &report.summary;
    let _ = writeln!(
        out,
        "{header_style}Summary:{reset} {} finding(s) — critical: {}, high: {}, medium: {}, low: {}",
        s.total, s.critical, s.high, s.medium, s.low
    );
    out
}

pub fn render_rules(rules: &[RuleMeta], color: bool) -> String {
    let mut out = String::new();
    let bold = if color { BOLD } else { "" };
    let dim = if color { DIM } else { "" };
    let reset = if color { RESET } else { "" };

    let _ = writeln!(
        out,
        "{bold}skillguard built-in rules ({} total){reset}\n",
        rules.len()
    );
    for rule in rules {
        let _ = writeln!(
            out,
            "{} {bold}{}{reset} [{}] ({}) — {}",
            badge(rule.severity, color),
            rule.id,
            rule.category,
            rule.cwe,
            rule.title
        );
        let _ = writeln!(out, "  {dim}{}{reset}", rule.description);
    }
    out
}
