use clap::Parser;
use skillguard::cli::{Cli, Command, OutputFormat, RulesFormat};
use skillguard::output::{self, json, text};
use skillguard::rules::{ScanConfig, all_rules};
use skillguard::scan_paths_with_options;
use std::collections::HashSet;
use std::fs;
use std::io::IsTerminal;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => {
            let excluded_rules: HashSet<String> = args
                .exclude_rules
                .into_iter()
                .map(|r| r.trim().to_ascii_uppercase())
                .filter(|r| !r.is_empty())
                .collect();

            let config =
                ScanConfig::new(args.min_severity, excluded_rules, args.allow_inline_ignore);

            let report = match scan_paths_with_options(
                &args.paths,
                args.include_all,
                &args.exclude_paths,
                args.base_dir.as_deref(),
                &config,
            ) {
                Ok(report) => report,
                Err(err) => {
                    eprintln!("skillguard error: {err}");
                    return ExitCode::from(2);
                }
            };

            let no_color_env = std::env::var_os("NO_COLOR").is_some();
            let use_color = args.output.is_none()
                && !args.no_color
                && !no_color_env
                && std::io::stdout().is_terminal();

            let rendered = output::render_report(&report, args.format, use_color);

            if let Some(output_path) = args.output {
                if let Err(err) = fs::write(&output_path, &rendered) {
                    eprintln!(
                        "skillguard error: failed to write {}: {err}",
                        output_path.display()
                    );
                    return ExitCode::from(2);
                }
            } else {
                print!("{rendered}");
                if !rendered.ends_with('\n') {
                    println!();
                }
            }

            if let Some(sarif_path) = args.sarif_output {
                let sarif = output::render_report(&report, OutputFormat::Sarif, false);
                if let Err(err) = fs::write(&sarif_path, &sarif) {
                    eprintln!(
                        "skillguard error: failed to write SARIF {}: {err}",
                        sarif_path.display()
                    );
                    return ExitCode::from(2);
                }
            }

            if report.exceeds_threshold(args.fail_on.to_severity()) {
                if let Some(min_fail) = args.fail_on.to_severity() {
                    if !report.findings.iter().any(|f| f.severity >= min_fail) {
                        eprintln!(
                            "skillguard note: hidden finding(s) below --min-severity {} met or exceeded --fail-on {}",
                            args.min_severity, min_fail
                        );
                    }
                }
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Command::Rules(args) => {
            let rules = all_rules();
            let no_color_env = std::env::var_os("NO_COLOR").is_some();
            let use_color = !no_color_env && std::io::stdout().is_terminal();
            let rendered = match args.format {
                RulesFormat::Text => text::render_rules(&rules, use_color),
                RulesFormat::Json => json::render_rules(&rules),
            };
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            ExitCode::SUCCESS
        }
    }
}
