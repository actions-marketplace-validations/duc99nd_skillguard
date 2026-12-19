use crate::model::FileKind;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

/// Files larger than 2 MiB emit a fail-closed SG-030 warning and are scanned via head+tail window.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const OVERSIZED_TAIL_BYTES: u64 = 512 * 1024;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAnomaly {
    InvalidUtf8 { replacement_count: usize },
    ContainsNulBytes { count: usize },
    Oversized { actual_bytes: u64, limit_bytes: u64 },
    ExternalSymlink { target: String },
    ReadError { error: String },
}

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub display_path: String,
    pub kind: FileKind,
    pub content: String,
    pub anomalies: Vec<FileAnomaly>,
}

pub fn discover_files(paths: &[PathBuf], include_all: bool) -> Result<Vec<DiscoveredFile>, String> {
    discover_files_with_base(paths, include_all, None)
}

pub fn discover_files_with_base(
    paths: &[PathBuf],
    include_all: bool,
    base_dir: Option<&Path>,
) -> Result<Vec<DiscoveredFile>, String> {
    let cwd = std::env::current_dir().ok();
    let effective_base = base_dir.or(cwd.as_deref());
    let mut results = Vec::new();

    for root in paths {
        if !root.exists() && fs::symlink_metadata(root).is_err() {
            return Err(format!("target path does not exist: {}", root.display()));
        }

        if root.is_file() {
            let kind = classify_explicit_file(root);
            results.push(read_target_file(root, root, kind, effective_base));
            continue;
        }

        let canonical_root = fs::canonicalize(root).ok();

        // Pass 1: walk entries (without following symlinks) and identify skill root directories
        // (any directory containing SKILL.md or .claude-plugin) so standalone cloned skills have
        // their scripts/, references/, and configs scanned even outside `.claude/` or `skills/`.
        let mut file_entries: Vec<PathBuf> = Vec::new();
        let mut symlink_entries: Vec<PathBuf> = Vec::new();
        let mut skill_roots: HashSet<PathBuf> = HashSet::new();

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
            let path = entry.path();
            if entry.path_is_symlink() {
                symlink_entries.push(path.to_path_buf());
                continue;
            }
            if entry.file_type().is_dir() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(".claude-plugin")
                {
                    if let Some(parent) = path.parent() {
                        skill_roots.insert(parent.to_path_buf());
                    }
                }
                continue;
            }
            if entry.file_type().is_file() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("skill.md")
                {
                    if let Some(parent) = path.parent() {
                        skill_roots.insert(parent.to_path_buf());
                    }
                }
                file_entries.push(path.to_path_buf());
            }
        }

        // Pass 2: classify and read all target files.
        for path in &file_entries {
            let in_skill_tree = is_inside_skill_root(path, &skill_roots);
            let Some(kind) = classify_discovered_file_in_context(path, include_all, in_skill_tree)
            else {
                continue;
            };
            results.push(read_target_file(root, path, kind, effective_base));
        }

        // Pass 3: fail-closed check on symlinks in target/skill contexts.
        for link_path in &symlink_entries {
            let in_skill_tree = is_inside_skill_root(link_path, &skill_roots);
            let is_relevant = in_skill_tree
                || has_agent_ancestor(link_path)
                || classify_discovered_file_in_context(link_path, include_all, true).is_some();
            if !is_relevant {
                continue;
            }

            let target_raw = match fs::read_link(link_path) {
                Ok(t) => t,
                Err(_) => continue,
            };

            let escapes_or_dangling = match (fs::canonicalize(link_path), canonical_root.as_ref()) {
                (Ok(resolved), Some(root_canon)) => !resolved.starts_with(root_canon),
                (Err(_), _) => true,
                _ => false,
            };

            if escapes_or_dangling {
                let kind = classify_discovered_file_in_context(link_path, include_all, true)
                    .unwrap_or(FileKind::Other);
                results.push(DiscoveredFile {
                    path: link_path.clone(),
                    display_path: format_display_path(root, link_path, effective_base),
                    kind,
                    content: String::new(),
                    anomalies: vec![FileAnomaly::ExternalSymlink {
                        target: target_raw.to_string_lossy().to_string(),
                    }],
                });
            }
        }
    }

    results.sort_by(|a, b| a.display_path.cmp(&b.display_path));
    Ok(results)
}

fn is_inside_skill_root(path: &Path, skill_roots: &HashSet<PathBuf>) -> bool {
    if skill_roots.is_empty() {
        return false;
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if skill_roots.contains(dir) {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn read_target_file(
    root: &Path,
    path: &Path,
    kind: FileKind,
    base_dir: Option<&Path>,
) -> DiscoveredFile {
    let display_path = format_display_path(root, path, base_dir);
    let mut anomalies = Vec::new();

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) => {
            anomalies.push(FileAnomaly::ReadError {
                error: err.to_string(),
            });
            return DiscoveredFile {
                path: path.to_path_buf(),
                display_path,
                kind,
                content: String::new(),
                anomalies,
            };
        }
    };

    let bytes = if meta.len() > MAX_FILE_BYTES {
        anomalies.push(FileAnomaly::Oversized {
            actual_bytes: meta.len(),
            limit_bytes: MAX_FILE_BYTES,
        });
        match read_head_and_tail(path, meta.len()) {
            Ok(b) => b,
            Err(err) => {
                anomalies.push(FileAnomaly::ReadError {
                    error: err.to_string(),
                });
                Vec::new()
            }
        }
    } else {
        match fs::read(path) {
            Ok(b) => b,
            Err(err) => {
                anomalies.push(FileAnomaly::ReadError {
                    error: err.to_string(),
                });
                Vec::new()
            }
        }
    };

    let nul_count = bytes.iter().filter(|&&b| b == 0).count();
    if nul_count > 0 {
        anomalies.push(FileAnomaly::ContainsNulBytes { count: nul_count });
    }

    let content = match String::from_utf8(bytes) {
        Ok(valid) => valid,
        Err(err) => {
            let lossy = String::from_utf8_lossy(err.as_bytes()).into_owned();
            let replacement_count = lossy.chars().filter(|&c| c == '\u{FFFD}').count().max(1);
            anomalies.push(FileAnomaly::InvalidUtf8 { replacement_count });
            lossy
        }
    };

    // Promote generic JSON/JSONC/TOML files that carry MCP server sections.
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let is_json_mcp = matches!(ext.as_deref(), Some("json" | "jsonc"))
        && (content.contains("\"mcpServers\"") || content.contains("\"servers\""));
    let is_toml_mcp = ext.as_deref() == Some("toml") && content.contains("[mcp_servers");
    let kind = if kind == FileKind::Other && (is_json_mcp || is_toml_mcp) {
        FileKind::McpConfig
    } else {
        kind
    };

    DiscoveredFile {
        path: path.to_path_buf(),
        display_path,
        kind,
        content,
        anomalies,
    }
}

fn read_head_and_tail(path: &Path, total_len: u64) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut head = Vec::new();
    file.by_ref().take(MAX_FILE_BYTES).read_to_end(&mut head)?;

    if total_len > MAX_FILE_BYTES {
        let tail_start = total_len
            .saturating_sub(OVERSIZED_TAIL_BYTES)
            .max(MAX_FILE_BYTES);
        let tail_len = total_len.saturating_sub(tail_start);
        if tail_len > 0 {
            head.push(b'\n');
            file.seek(SeekFrom::Start(tail_start))?;
            let mut tail = Vec::new();
            file.take(tail_len).read_to_end(&mut tail)?;
            head.extend_from_slice(&tail);
        }
    }
    Ok(head)
}

fn format_display_path(root: &Path, path: &Path, base_dir: Option<&Path>) -> String {
    // 1. Prefer path relative to base_dir (repo root / CWD) so SARIF URIs always map cleanly
    //    even when scanning a subdirectory such as `skillguard scan skills`.
    if let Some(base) = base_dir {
        if path.is_relative() {
            let cleaned = strip_leading_curdir(path);
            if !cleaned.as_os_str().is_empty() && !starts_with_parent_dir(&cleaned) {
                return normalize_separators(&cleaned);
            }
        }
        if let Ok(rel) = path.strip_prefix(base) {
            let cleaned = strip_leading_curdir(rel);
            if !cleaned.as_os_str().is_empty() {
                return normalize_separators(&cleaned);
            }
        }
        if let (Ok(canon_path), Ok(canon_base)) = (fs::canonicalize(path), fs::canonicalize(base)) {
            if let Ok(rel) = canon_path.strip_prefix(&canon_base) {
                if !rel.as_os_str().is_empty() {
                    return normalize_separators(rel);
                }
            }
        }
    }

    // 2. Fallback for paths outside base_dir (e.g., `/tmp/some-skill`): strip the scanned dir root.
    if root.is_dir() {
        if let Ok(rel) = path.strip_prefix(root) {
            let cleaned = strip_leading_curdir(rel);
            if !cleaned.as_os_str().is_empty() {
                return normalize_separators(&cleaned);
            }
        }
    }

    normalize_separators(&strip_leading_curdir(path))
}

fn strip_leading_curdir(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut seen_non_cur = false;
    for comp in path.components() {
        if !seen_non_cur && matches!(comp, Component::CurDir) {
            continue;
        }
        seen_non_cur = true;
        out.push(comp.as_os_str());
    }
    out
}

fn starts_with_parent_dir(path: &Path) -> bool {
    matches!(path.components().next(), Some(Component::ParentDir))
}

fn normalize_separators(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn has_ancestor_named(path: &Path, target: &str) -> bool {
    path.components().any(|comp| {
        if let Component::Normal(part) = comp {
            part.to_string_lossy().eq_ignore_ascii_case(target)
        } else {
            false
        }
    })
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
    if let Some(kind) = classify_discovered_file_in_context(path, false, true) {
        return kind;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("md" | "mdx" | "mdc" | "txt") => FileKind::SkillMarkdown,
        Some("json" | "jsonc" | "toml") => FileKind::McpConfig,
        Some(e) if SCRIPT_EXTENSIONS.contains(&e) => FileKind::Script,
        _ => FileKind::Other,
    }
}

pub fn classify_discovered_file(path: &Path, include_all: bool) -> Option<FileKind> {
    classify_discovered_file_in_context(path, include_all, false)
}

fn classify_discovered_file_in_context(
    path: &Path,
    include_all: bool,
    in_skill_tree: bool,
) -> Option<FileKind> {
    let file_name = path.file_name()?.to_string_lossy();
    let lower_name = file_name.to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let in_agent_context = in_skill_tree || has_agent_ancestor(path);

    // 1. Agent hooks & permission configs (.claude/settings.json, hooks.json)
    if lower_name == "hooks.json"
        || (matches!(lower_name.as_str(), "settings.json" | "settings.local.json")
            && (has_ancestor_named(path, ".claude")
                || has_ancestor_named(path, ".cursor")
                || has_ancestor_named(path, ".gemini")
                || in_skill_tree))
        || (matches!(ext.as_deref(), Some("json" | "jsonc")) && has_ancestor_named(path, "hooks"))
    {
        return Some(FileKind::AgentConfig);
    }

    // 2. MCP configuration files (JSON, JSONC, .claude.json, Codex config.toml)
    if matches!(
        lower_name.as_str(),
        "mcp.json"
            | ".mcp.json"
            | "mcp.jsonc"
            | ".mcp.jsonc"
            | "mcp_config.json"
            | "mcp-config.json"
            | "mcp-servers.json"
            | "claude_desktop_config.json"
            | "claude_code_config.json"
            | ".claude.json"
            | "claude.json"
    ) || lower_name.ends_with(".mcp.json")
        || lower_name.ends_with(".mcp.jsonc")
        || (matches!(ext.as_deref(), Some("json" | "jsonc"))
            && lower_name.contains("mcp")
            && (in_agent_context || has_ancestor_named(path, ".vscode")))
        || (lower_name == "config.toml" && (has_ancestor_named(path, ".codex") || in_agent_context))
    {
        return Some(FileKind::McpConfig);
    }

    // 3. Agent instruction files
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
    ) || (ext.as_deref() == Some("mdc") && in_agent_context)
    {
        return Some(FileKind::AgentInstructions);
    }

    // 4. Skill Markdown & companion documentation inside skill/agent trees
    if lower_name == "skill.md"
        || lower_name.ends_with(".skill.md")
        || lower_name.ends_with(".prompt.md")
        || (matches!(ext.as_deref(), Some("md" | "mdx")) && in_agent_context)
        || (ext.as_deref() == Some("txt") && in_skill_tree)
    {
        return Some(FileKind::SkillMarkdown);
    }

    // 5. Scripts bundled alongside skills/agents/hooks
    if let Some(e) = ext.as_deref() {
        if SCRIPT_EXTENSIONS.contains(&e) && (in_agent_context || include_all) {
            return Some(FileKind::Script);
        }
    }

    // 6. Config files inside a skill tree (e.g. plugin.json, custom json/toml)
    if in_skill_tree && matches!(ext.as_deref(), Some("json" | "jsonc" | "toml")) {
        return Some(FileKind::Other);
    }

    if include_all {
        if matches!(ext.as_deref(), Some("md" | "mdx" | "txt")) {
            return Some(FileKind::SkillMarkdown);
        }
        if matches!(
            ext.as_deref(),
            Some("json" | "jsonc" | "yaml" | "yml" | "toml")
        ) {
            return Some(FileKind::Other);
        }
    }

    None
}
