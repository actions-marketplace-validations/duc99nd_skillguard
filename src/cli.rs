use crate::model::Severity;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "skillguard",
    version,
    about = "Fast static security scanner for AI Agent Skills and MCP server configurations",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan files or directories for AI skill & MCP supply-chain security risks
    Scan(ScanArgs),
    /// List all built-in security rules and their severities
    Rules(RulesArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RulesFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailThreshold {
    Low,
    Medium,
    High,
    Critical,
    None,
}

impl FailThreshold {
    pub const fn to_severity(self) -> Option<Severity> {
        match self {
            Self::Low => Some(Severity::Low),
            Self::Medium => Some(Severity::Medium),
            Self::High => Some(Severity::High),
            Self::Critical => Some(Severity::Critical),
            Self::None => None,
        }
    }
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files or directories to scan (defaults to current directory)
    #[arg(default_value = ".")]
    pub paths: Vec<PathBuf>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Exit with status code 1 if any finding meets or exceeds this severity
    #[arg(long, value_enum, default_value_t = FailThreshold::High)]
    pub fail_on: FailThreshold,

    /// Minimum severity to include in the report
    #[arg(long, value_enum, default_value_t = Severity::Low)]
    pub min_severity: Severity,

    /// Rule IDs to skip (repeatable or comma-delimited, e.g. --exclude-rule SG-025,SG-026)
    #[arg(long = "exclude-rule", value_delimiter = ',')]
    pub exclude_rules: Vec<String>,

    /// Path segments or globs to skip (repeatable or comma-delimited, e.g. --exclude-path tests/fixtures)
    #[arg(long = "exclude-path", value_delimiter = ',')]
    pub exclude_paths: Vec<String>,

    /// Honor explicit inline `skillguard-ignore: SG-XXX` directives (disabled by default for untrusted skills)
    #[arg(long)]
    pub allow_inline_ignore: bool,

    /// Base directory used to compute relative file paths and SARIF artifact URIs (defaults to current working directory)
    #[arg(long)]
    pub base_dir: Option<PathBuf>,

    /// Scan all text/script/JSON files instead of only AI skill & MCP targets
    #[arg(long)]
    pub include_all: bool,

    /// Write formatted report to a file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Also write a SARIF 2.1.0 report to this file in the same scan pass
    #[arg(long)]
    pub sarif_output: Option<PathBuf>,

    /// Disable ANSI color codes in text output
    #[arg(long)]
    pub no_color: bool,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    /// Output format for the rule catalog
    #[arg(short, long, value_enum, default_value_t = RulesFormat::Text)]
    pub format: RulesFormat,
}
