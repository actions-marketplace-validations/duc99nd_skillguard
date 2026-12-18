---
name: rust-testing
description: Run and maintain Rust unit tests with cargo test and clippy.
---

# Rust Testing Skill 🚀

Use this skill when writing or verifying Rust unit and integration tests.

## Commands

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

<!-- Regular documentation note: keep fixtures concise and deterministic. -->

## Guidelines

- Keep unit tests deterministic without relying on external network calls.
- Prefer explicit assertions over unwrap in production code.
- Family emoji test with valid ZWJ: 👨‍👩‍👧‍👦 and 👩‍💻.
