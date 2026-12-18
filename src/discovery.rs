use crate::model::FileKind;
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

/// Skip files larger than 2 MiB to avoid reading bundled binaries or huge datasets.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "coverage",
];

const AGENT_CONTEXT_DIRS: &[&str] = &[
    ".agents",
    ".claude",
    ".cursor",
    ".codex",
    ".windsurf",
    ".gemini",
    ".cline",
    ".roo",
    ".opencode",
    "skills",
    "agent-skills",
    "prompts",
    "hooks",
];

const SCRIPT_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "ps1", "py", "js", "mjs", "cjs", "ts", "mts", "rb", "pl",
];

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub display_path: String,
    pub kind: FileKind,
    pub content: String,
}

pub fn discover_files(paths: &[PathBuf], include_all: bool) -> Result<Vec<DiscoveredFile>, String> {
    let mut results = Vec::new();
    for root in paths {
        if !root.exists() {
            return Err(format!("target path does not exist: {}", root.display()));
        }
        if root.is_file() {
            let kind = classify_explicit_file(root);
            if let Some(file) = read_text_file(root, root, kind) {
                results.push(file);
            }
            continue;
        }

        let walker = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if entry.file_type().is_dir() {
                    let name = entry.file_name().to_string_lossy();
                    return !SKIP_DIRS.iter().any(|skip| *skip == name.as_ref());
                }
                true
            });

        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Some(kind) = classify_discovered_file(path, include_all) else {
                continue;
            };
            if let Some(file) = read_text_file(root, path, kind) {
                results.push(file);
            }
        }
    }

    results.sort_by(|a, b| a.display_path.cmp(&b.display_path));
    Ok(results)
}

fn read_text_file(root: &Path, path: &Path, kind: FileKind) -> Option<DiscoveredFile> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    // Skip binary files containing NUL bytes.
    if bytes.contains(&0) {
        return None;
    }
    let content = String::from_utf8(bytes).ok()?;
    let display_path = format_display_path(root, path);

    // Promote generic JSON files that carry a top-level `mcpServers` key.
    let kind = if kind == FileKind::Other
        && path.extension().and_then(|e| e.to_str()) == Some("json")
        && content.contains("\"mcpServers\"")
    {
        FileKind::McpConfig
    } else {
        kind
    };

    Some(DiscoveredFile {
        path: path.to_path_buf(),
        display_path,
        kind,
        content,
    })
}

fn format_display_path(root: &Path, path: &Path) -> String {
    if root.is_dir()
        && let Ok(rel) = path.strip_prefix(root)
    {
        return normalize_separators(rel);
    }
    normalize_separators(path)
}

fn normalize_separators(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn has_agent_ancestor(path: &Path) -> bool {
    path.components().any(|comp| {
        if let Component::Normal(part) = comp {
            let s = part.to_string_lossy().to_ascii_lowercase();
            AGENT_CONTEXT_DIRS.iter().any(|d| *d == s)
        } else {
            false
        }
    })
}

fn classify_explicit_file(path: &Path) -> FileKind {
    if let Some(kind) = classify_discovered_file(path, false) {
        return kind;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("md" | "mdx" | "mdc" | "txt") => FileKind::SkillMarkdown,
        Some("json" | "jsonc") => FileKind::McpConfig,
        Some(e) if SCRIPT_EXTENSIONS.contains(&e) => FileKind::Script,
        _ => FileKind::Other,
    }
}

pub fn classify_discovered_file(path: &Path, include_all: bool) -> Option<FileKind> {
    let file_name = path.file_name()?.to_string_lossy();
    let lower_name = file_name.to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    // 1. MCP configuration files
    if matches!(
        lower_name.as_str(),
        "mcp.json"
            | ".mcp.json"
            | "mcp_config.json"
            | "mcp-config.json"
            | "mcp-servers.json"
            | "claude_desktop_config.json"
            | "claude_code_config.json"
    ) || lower_name.ends_with(".mcp.json")
        || (ext.as_deref() == Some("json")
            && lower_name.contains("mcp")
            && (has_agent_ancestor(path)
                || path
                    .components()
                    .any(|c| c.as_os_str().to_string_lossy() == ".vscode")))
    {
        return Some(FileKind::McpConfig);
    }

    // 2. Agent instruction files
    if matches!(
        lower_name.as_str(),
        "agents.md"
            | "agents.local.md"
            | "claude.md"
            | "claude.local.md"
            | "gemini.md"
            | "copilot-instructions.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
    ) || (ext.as_deref() == Some("mdc") && has_agent_ancestor(path))
    {
        return Some(FileKind::AgentInstructions);
    }

    // 3. Skill Markdown files
    if lower_name == "skill.md"
        || lower_name.ends_with(".skill.md")
        || lower_name.ends_with(".prompt.md")
        || (matches!(ext.as_deref(), Some("md" | "mdx")) && has_agent_ancestor(path))
    {
        return Some(FileKind::SkillMarkdown);
    }

    // 4. Scripts bundled alongside skills/agents/hooks
    if let Some(e) = ext.as_deref()
        && SCRIPT_EXTENSIONS.contains(&e)
        && (has_agent_ancestor(path) || include_all)
    {
        return Some(FileKind::Script);
    }

    if include_all {
        if matches!(ext.as_deref(), Some("md" | "mdx" | "txt")) {
            return Some(FileKind::SkillMarkdown);
        }
        if matches!(ext.as_deref(), Some("json" | "yaml" | "yml" | "toml")) {
            return Some(FileKind::Other);
        }
    }

    None
}
