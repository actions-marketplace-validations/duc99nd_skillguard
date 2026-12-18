use clap::ValueEnum;
use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "note",
        }
    }

    /// Numeric CVSS-style score string consumed by GitHub Code Scanning SARIF.
    pub const fn sarif_security_severity(self) -> &'static str {
        match self {
            Self::Critical => "9.5",
            Self::High => "7.5",
            Self::Medium => "5.0",
            Self::Low => "2.5",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    UnicodeStealth,
    PromptInjection,
    CredentialExfiltration,
    UnsafeExecution,
    McpSecurity,
}

impl Category {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnicodeStealth => "unicode-stealth",
            Self::PromptInjection => "prompt-injection",
            Self::CredentialExfiltration => "credential-exfiltration",
            Self::UnsafeExecution => "unsafe-execution",
            Self::McpSecurity => "mcp-security",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileKind {
    SkillMarkdown,
    AgentInstructions,
    Script,
    McpConfig,
    Other,
}

impl FileKind {
    pub const fn is_instruction_doc(self) -> bool {
        matches!(self, Self::SkillMarkdown | Self::AgentInstructions)
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct RuleMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub category: Category,
    pub cwe: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: Category,
    pub cwe: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScanSummary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl ScanSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            total: findings.len(),
            ..Self::default()
        };
        for f in findings {
            match f.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
            }
        }
        summary
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub targets: Vec<String>,
    pub files_scanned: usize,
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn new(targets: Vec<String>, files_scanned: usize, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.column.cmp(&b.column))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        let summary = ScanSummary::from_findings(&findings);
        Self {
            tool: "skillguard",
            version: env!("CARGO_PKG_VERSION"),
            targets,
            files_scanned,
            summary,
            findings,
        }
    }

    pub fn exceeds_threshold(&self, threshold: Option<Severity>) -> bool {
        let Some(min_fail) = threshold else {
            return false;
        };
        self.findings.iter().any(|f| f.severity >= min_fail)
    }
}
