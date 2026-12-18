pub mod json;
pub mod sarif;
pub mod text;

use crate::cli::OutputFormat;
use crate::model::ScanReport;

pub fn render_report(report: &ScanReport, format: OutputFormat, use_color: bool) -> String {
    match format {
        OutputFormat::Text => text::render(report, use_color),
        OutputFormat::Json => json::render(report),
        OutputFormat::Sarif => sarif::render(report),
    }
}
