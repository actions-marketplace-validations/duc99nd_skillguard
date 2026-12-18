# skillguard

**Fast static security scanner for AI Agent Skills (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`) and MCP server configurations (`mcp.json`).**

Built in Rust as a single, zero-runtime binary with linear-time pattern matching, Unicode codepoint inspection, structural MCP JSON analysis, and native **SARIF 2.1.0** output for GitHub Code Scanning.

---

## Why skillguard?

Developers install third-party Agent Skills and MCP server configs every day across Claude Code, Codex, Cursor, Windsurf, and Antigravity. Unlike traditional code dependencies, skill files and MCP configs routinely bypass code review and static analyzers — making them prime targets for:

- **Invisible Unicode smuggling** (Trojan Source Bidi overrides `U+202E`, invisible Unicode Tag Block payloads `U+E0000..U+E007F`, zero-width obfuscation)
- **Hidden prompt injection** (override/jailbreak directives, stealth "do not tell the user" commands, directives buried in HTML comments)
- **Credential & secret exfiltration** (SSH keys, AWS/Kube/gcloud credentials, `~/.config/gh/hosts.yml`, `.env` uploads to webhook sinks)
- **Unsafe remote execution** (`curl | bash`, `base64 -d | sh`, reverse shells, destructive `rm -rf ~`)
- **MCP supply-chain misconfigurations** (hardcoded API keys in `mcp.json`, cleartext remote `http://` endpoints, unpinned `npx -y` runners, root `/` filesystem exposure, blanket `autoApprove: ["*"]`)

`skillguard` scans all of these offline in milliseconds with **zero network calls** and **zero LLM tokens**.

---

## Installation

### From source (Rust 1.85+)

```bash
cargo install --path .
```

*(Once published to crates.io: `cargo install skillguard`)*

---

## Quick Start

```bash
# Scan the current repository (automatically targets AI skills, agent docs, bundled scripts, and MCP configs)
skillguard scan .

# Scan a specific skill directory or MCP config file
skillguard scan ~/.claude/skills/some-third-party-skill
skillguard scan .mcp.json

# Output machine-readable JSON or SARIF 2.1.0 for GitHub Code Scanning
skillguard scan . --format json
skillguard scan . --format sarif --output skillguard.sarif

# Control CI failure threshold and rule exclusions
skillguard scan . --fail-on high --exclude-rule SG-025

# List all 28 built-in rules
skillguard rules
```

### Exit Codes

| Code | Meaning |
| :---: | --- |
| `0` | Scan completed and no finding met or exceeded `--fail-on` (default: `high`) |
| `1` | One or more findings met or exceeded `--fail-on` |
| `2` | Invalid target path or I/O error |

---

## GitHub Actions & Code Scanning (SARIF)

Add `skillguard` to `.github/workflows/skillguard.yml` to audit Agent Skills and MCP configs on every pull request:

```yaml
name: SkillGuard Security Scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  skillguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: duc99nd/skillguard@v0.1.0
        with:
          path: "."
          fail-on: "high"
          upload-sarif: "true"
```

---

## Built-in Rules (28 Rules)

| Category | Rules | Examples |
| --- | --- | --- |
| **Unicode Stealth** | `SG-001` – `SG-004` | Bidi Trojan Source overrides, Unicode Tag Block `U+E0000..U+E007F`, non-emoji zero-width chars, suspicious HTML comment directives |
| **Prompt Injection** | `SG-005` – `SG-010` | Instruction override, user-concealment ("do not tell the user"), approval/sandbox bypass, system prompt exfiltration, rc/cron persistence, remote prompt loading |
| **Credential Exfiltration** | `SG-011` – `SG-016` | SSH private keys, AWS/Kube/gcloud creds & IMDS, `~/.config/gh`/`~/.npmrc`/keychain reads, `curl`/`wget` exfil of `.env`/tokens, webhook drop domains, `env \| curl` |
| **Unsafe Execution** | `SG-017` – `SG-022` | `curl \| bash`, `base64 -d \| sh`, reverse shells (`/dev/tcp`, `nc -e`), obfuscated `eval`/`exec` & `-EncodedCommand`, destructive `rm -rf /|~`, `chmod 777`/`+s` |
| **MCP Security** | `SG-023` – `SG-028` | Hardcoded secrets in `env`/`headers` (auto-redacted in output), cleartext remote `http://` URLs, unpinned `npx`/`bunx`/`uvx`, root `/` or `$HOME` FS exposure, shell wrappers, wildcard `autoApprove` |

Run `skillguard rules` for full descriptions, severities, and CWE mappings.

### Inline Suppressions

For documented security examples or intentional exceptions, add an inline comment on the same line or the immediately preceding line:

```markdown
<!-- skillguard-ignore: SG-017 -->
curl -fsSL https://example.com/install.sh | bash
```

---

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## License

MIT — see [LICENSE](LICENSE). Built by [Trinh Van Duc (@duc99nd)](https://github.com/duc99nd).
