# Contributing to skillguard

Contributions — especially new high-signal detection rules, false-positive fixes, and real-world test fixtures — are welcome.

## Guidelines for New Rules

1. Every rule must target a concrete, demonstrable security risk in AI Agent Skills, bundled scripts, or MCP configurations.
2. Assign a sequential rule ID (`SG-XXX`), an accurate CWE, a clear remediation message, and avoid regex backtracking (the `regex` crate enforces linear-time matching).
3. Include **both positive and negative test fixtures** in `tests/` so benign skills and placeholder configs produce zero false positives.
4. Run all local checks before opening a pull request:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
