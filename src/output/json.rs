use crate::model::{RuleMeta, ScanReport};

pub fn render(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).expect("ScanReport serialization should not fail")
}

pub fn render_rules(rules: &[RuleMeta]) -> String {
    serde_json::to_string_pretty(rules).expect("RuleMeta serialization should not fail")
}
