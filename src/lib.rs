pub mod cli;
pub mod discovery;
pub mod model;
pub mod output;
pub mod rules;

use crate::discovery::discover_files;
use crate::model::{Finding, ScanReport};
use crate::rules::{ScanConfig, scan_file};
use std::path::PathBuf;

pub fn scan_paths(
    paths: &[PathBuf],
    include_all: bool,
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    scan_paths_with_excludes(paths, include_all, &[], config)
}

pub fn scan_paths_with_excludes(
    paths: &[PathBuf],
    include_all: bool,
    exclude_paths: &[String],
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    let files: Vec<_> = discover_files(paths, include_all)?
        .into_iter()
        .filter(|file| {
            !exclude_paths
                .iter()
                .any(|pat| !pat.is_empty() && file.display_path.contains(pat.as_str()))
        })
        .collect();
    let mut findings: Vec<Finding> = Vec::new();
    for file in &files {
        findings.extend(scan_file(file, config));
    }
    let targets = paths.iter().map(|p| p.display().to_string()).collect();
    Ok(ScanReport::new(targets, files.len(), findings))
}
