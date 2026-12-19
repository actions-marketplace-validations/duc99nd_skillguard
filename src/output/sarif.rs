use crate::model::ScanReport;
use crate::rules::all_rules;
use serde_json::{Value, json};
use std::collections::HashSet;

const SARIF_SCHEMA: &str = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

pub fn render(report: &ScanReport) -> String {
    let triggered_ids: HashSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();

    // Include all built-in rules (or triggered ones first) so GitHub Code Scanning
    // always displays full metadata, descriptions, CWE tags, and security-severity.
    let rules_json: Vec<Value> = all_rules()
        .into_iter()
        .filter(|r| triggered_ids.is_empty() || triggered_ids.contains(r.id))
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.title,
                "shortDescription": { "text": rule.title },
                "fullDescription": { "text": rule.description },
                "help": {
                    "text": rule.remediation,
                    "markdown": format!("**Remediation:** {}", rule.remediation)
                },
                "defaultConfiguration": {
                    "level": rule.severity.sarif_level()
                },
                "properties": {
                    "tags": ["security", "ai-agent", rule.category.as_str(), rule.cwe],
                    "precision": "high",
                    "security-severity": rule.severity.sarif_security_severity()
                }
            })
        })
        .collect();

    let results_json: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let uri = f
                .file
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_string();
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": f.message },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri
                            },
                            "region": {
                                "startLine": f.line.max(1),
                                "startColumn": f.column.max(1),
                                "snippet": { "text": f.snippet }
                            }
                        }
                    }
                ]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skillguard",
                        "version": report.version,
                        "informationUri": "https://github.com/duc99nd/skillguard",
                        "rules": rules_json
                    }
                },
                "results": results_json
            }
        ]
    });

    serde_json::to_string_pretty(&sarif).expect("SARIF serialization should not fail")
}
