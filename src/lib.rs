pub mod cli;
pub mod discovery;
pub mod model;
pub mod normalize;
pub mod output;
pub mod rules;

use crate::discovery::discover_files_with_base;
use crate::model::{Finding, ScanReport, Severity};
use crate::rules::{ScanConfig, scan_file_detailed};
use std::path::{Path, PathBuf};

pub fn scan_paths(
    paths: &[PathBuf],
    include_all: bool,
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    scan_paths_with_options(paths, include_all, &[], None, config)
}

pub fn scan_paths_with_excludes(
    paths: &[PathBuf],
    include_all: bool,
    exclude_paths: &[String],
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    scan_paths_with_options(paths, include_all, exclude_paths, None, config)
}

pub fn scan_paths_with_options(
    paths: &[PathBuf],
    include_all: bool,
    exclude_paths: &[String],
    base_dir: Option<&Path>,
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    let files: Vec<_> = discover_files_with_base(paths, include_all, base_dir)?
        .into_iter()
        .filter(|file| {
            !exclude_paths
                .iter()
                .any(|pat| matches_exclude_pattern(&file.display_path, pat))
        })
        .collect();

    let mut findings: Vec<Finding> = Vec::new();
    let mut suppressed_count = 0usize;
    let mut max_unsuppressed: Option<Severity> = None;

    for file in &files {
        let outcome = scan_file_detailed(file, config);
        findings.extend(outcome.findings);
        suppressed_count += outcome.suppressed_count;
        if let Some(sev) = outcome.max_unsuppressed_severity {
            max_unsuppressed = Some(match max_unsuppressed {
                Some(prev) => prev.max(sev),
                None => sev,
            });
        }
    }

    let targets = paths.iter().map(|p| p.display().to_string()).collect();
    Ok(ScanReport::with_metadata(
        targets,
        files.len(),
        findings,
        suppressed_count,
        max_unsuppressed,
    ))
}

/// Matches an `--exclude-path` pattern on path segment boundaries (or simple `*` glob),
/// so `--exclude-path test` matches `test/a.md` and `foo/test/a.md` without matching `latest/a.md`.
pub fn matches_exclude_pattern(display_path: &str, raw_pattern: &str) -> bool {
    let norm_pat = raw_pattern
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string();
    if norm_pat.is_empty() {
        return false;
    }

    let norm_path = display_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string();

    if norm_pat.contains('*') {
        if simple_glob_match(&norm_pat, &norm_path) {
            return true;
        }
        // Also allow single-segment globs like `*.fixture.md` to match the file name.
        if !norm_pat.contains('/') {
            if let Some(file_name) = norm_path.rsplit('/').next() {
                return simple_glob_match(&norm_pat, file_name);
            }
        }
        return false;
    }

    let path_segs: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    if pat_segs.is_empty() || pat_segs.len() > path_segs.len() {
        return false;
    }

    path_segs
        .windows(pat_segs.len())
        .any(|window| window == pat_segs.as_slice())
}

fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
