use crate::model::FileKind;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

/// Files larger than 2 MiB emit a fail-closed SG-030 warning and are scanned via head+tail window.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const OVERSIZED_TAIL_BYTES: u64 = 512 * 1024;

/// Directories always pruned even inside a skill tree (VCS metadata & giant package caches).
const ALWAYS_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    ".venv",
    "venv",
    "__pycache__",
];

/// Directories skipped at general repository level, but NOT skipped inside a skill tree
/// (so `my-skill/build/setup.sh`, `my-skill/dist/x.sh`, `my-skill/vendor/y.py` are still scanned).
const REPO_ONLY_SKIP_DIRS: &[&str] = &["target", "dist", "build", "vendor", "coverage"];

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
    "sh", "bash", "zsh", "fish", "ksh", "ps1", "psm1", "bat", "cmd", "py", "js", "mjs", "cjs",
    "ts", "mts", "cts", "rb", "pl", "php", "lua", "go", "rs", "awk", "sed", "vim",
];

/// Binary asset/archive extensions skipped inside skill trees to avoid false-positive noise on
/// images, fonts, or media bundles.
const BINARY_ASSET_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "tiff", "avif", "pdf", "woff", "woff2",
    "ttf", "otf", "eot", "mp3", "mp4", "wav", "ogg", "webm", "mov", "zip", "tar", "gz", "tgz",
    "bz2", "xz", "7z", "rar", "wasm", "pyc", "pyo", "so", "dylib", "dll", "exe", "o", "a", "class",
    "jar", "sqlite", "db",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAnomaly {
    InvalidUtf8 { replacement_count: usize },
    ContainsNulBytes { count: usize },
    Oversized { actual_bytes: u64, limit_bytes: u64 },
    ExternalSymlink { target: String },
    UnexpectedExecutableBinary { format: &'static str },
    ReadError { error: String },
}

/// Maximum ancestor directories inspected when checking whether a scan root sits inside a skill.
const MAX_ANCESTOR_DEPTH: usize = 32;
/// Maximum open directory descriptors per `WalkDir` traversal so deep trees cannot exhaust low OS `RLIMIT_NOFILE`.
const MAX_OPEN_WALK_FDS: usize = 64;
/// Bytes sniffed to decide whether a file with a binary-looking extension is really text.
const SNIFF_BYTES: usize = 8 * 1024;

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

        scan_directory_root(root, include_all, effective_base, &mut results);
    }

    results.sort_by(|a, b| a.display_path.cmp(&b.display_path));
    Ok(results)
}

/// Walks one directory target and appends every discovered target file to `results`.
fn scan_directory_root(
    root: &Path,
    include_all: bool,
    effective_base: Option<&Path>,
    results: &mut Vec<DiscoveredFile>,
) {
    let canonical_root = fs::canonicalize(root).ok();

    // When the scan root itself sits inside a skill (e.g. `skillguard scan my-skill/scripts`),
    // treat the whole walk as a skill tree.
    let root_in_skill = canonical_root
        .as_deref()
        .is_some_and(ancestor_contains_skill_md);

    // Pass 1: walk entries without following symlinks.
    // - `.git` is always pruned.
    // - Package/cache dirs (node_modules, .cache, venv, ...) are pruned at repository level but
    //   NOT inside a SKILL.md tree, where any bundled file can be executed by the agent.
    // - build/dist/vendor/target/coverage are pruned unless inside an agent or skill tree.
    let mut file_entries: Vec<PathBuf> = Vec::new();
    let mut symlink_entries: Vec<PathBuf> = Vec::new();
    let mut walk_errors: Vec<(PathBuf, usize, String)> = Vec::new();
    let mut skill_roots: HashSet<PathBuf> = HashSet::new();

    let walker = WalkDir::new(root)
        .follow_links(false)
        .max_open(MAX_OPEN_WALK_FDS)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_dir() {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            if name == ".git" {
                return false;
            }
            if ALWAYS_SKIP_DIRS.iter().any(|skip| *skip == name.as_ref()) {
                return root_in_skill || has_skill_marker_ancestor(entry.path(), root, false);
            }
            if REPO_ONLY_SKIP_DIRS
                .iter()
                .any(|skip| *skip == name.as_ref())
            {
                return root_in_skill
                    || has_agent_ancestor(entry.path())
                    || has_skill_marker_ancestor(entry.path(), root, true);
            }
            true
        });

    for res in walker {
        let entry = match res {
            Ok(e) => e,
            Err(err) => {
                let err_path = err.path().unwrap_or(root).to_path_buf();
                walk_errors.push((err_path, err.depth(), err.to_string()));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy();
        if entry.path_is_symlink() {
            if name.eq_ignore_ascii_case("skill.md") {
                if let Some(parent) = path.parent() {
                    skill_roots.insert(parent.to_path_buf());
                }
            }
            symlink_entries.push(path.to_path_buf());
            continue;
        }
        if entry.file_type().is_dir() {
            if name.eq_ignore_ascii_case(".claude-plugin") {
                if let Some(parent) = path.parent() {
                    skill_roots.insert(parent.to_path_buf());
                }
            }
            continue;
        }
        if entry.file_type().is_file() {
            if name.eq_ignore_ascii_case("skill.md") {
                if let Some(parent) = path.parent() {
                    skill_roots.insert(parent.to_path_buf());
                }
            }
            file_entries.push(path.to_path_buf());
        }
    }

    let in_tree = |p: &Path| root_in_skill || is_inside_skill_root(p, &skill_roots);

    // Track (canonical path, FileKind) already scanned to avoid duplicates when resolving
    // internal symlinks and hook-referenced scripts.
    let mut scanned_canonical: HashSet<(PathBuf, FileKind)> = HashSet::new();
    let mut ctx = WalkCtx {
        root,
        include_all,
        effective_base,
        results,
        scanned_canonical: &mut scanned_canonical,
    };

    // Report unreadable directories/entries inside relevant scan trees fail-closed (SG-030)
    // instead of silently skipping them.
    for (err_path, depth, error) in walk_errors {
        let err_in_tree = in_tree(&err_path);
        let classified = classify_discovered_file_in_context(&err_path, include_all, err_in_tree);
        if depth == 0
            || err_in_tree
            || has_agent_ancestor(&err_path)
            || include_all
            || classified.is_some()
        {
            ctx.results.push(DiscoveredFile {
                display_path: format_display_path(root, &err_path, effective_base),
                path: err_path,
                kind: classified.unwrap_or(FileKind::Other),
                content: String::new(),
                anomalies: vec![FileAnomaly::ReadError { error }],
            });
        }
    }

    // Pass 2: classify and read all regular target files.
    for path in &file_entries {
        ctx.consider(path, path, in_tree(path));
    }

    // Pass 3: symlinks.
    // - File symlink inside scan root: scan the target under the symlink's classification
    //   (catches `my-skill/SKILL.md -> ../notes/n.txt`).
    // - Directory symlink inside scan root: walk the target as if it lived at the link path
    //   (catches `my-skill/scripts -> ../tools`).
    // - Symlink outside scan root or dangling: SG-030 (Medium) fail-closed.
    for link_path in &symlink_entries {
        let link_in_tree = in_tree(link_path);
        let classified_kind =
            classify_discovered_file_in_context(link_path, include_all, link_in_tree);
        let is_relevant =
            link_in_tree || has_agent_ancestor(link_path) || classified_kind.is_some();
        if !is_relevant {
            continue;
        }

        let Ok(target_raw) = fs::read_link(link_path) else {
            continue;
        };

        match (fs::canonicalize(link_path), canonical_root.as_ref()) {
            (Ok(resolved), Some(root_canon)) if resolved.starts_with(root_canon) => {
                if resolved.is_file() {
                    let kind = classified_kind.unwrap_or_else(|| classify_explicit_file(link_path));
                    ctx.push_resolved(&resolved, link_path, kind);
                } else if resolved.is_dir() {
                    for res in WalkDir::new(&resolved)
                        .follow_links(false)
                        .max_open(MAX_OPEN_WALK_FDS)
                        .into_iter()
                        .filter_entry(|e| {
                            e.depth() == 0 || e.file_name().to_string_lossy() != ".git"
                        })
                    {
                        let entry = match res {
                            Ok(e) => e,
                            Err(err) => {
                                let virtual_path = err
                                    .path()
                                    .and_then(|p| p.strip_prefix(&resolved).ok())
                                    .map(|rel| link_path.join(rel))
                                    .unwrap_or_else(|| link_path.clone());
                                ctx.results.push(DiscoveredFile {
                                    display_path: format_display_path(
                                        root,
                                        &virtual_path,
                                        effective_base,
                                    ),
                                    path: virtual_path,
                                    kind: FileKind::Other,
                                    content: String::new(),
                                    anomalies: vec![FileAnomaly::ReadError {
                                        error: err.to_string(),
                                    }],
                                });
                                continue;
                            }
                        };
                        if !entry.file_type().is_file() {
                            continue;
                        }
                        let Ok(rel) = entry.path().strip_prefix(&resolved) else {
                            continue;
                        };
                        let virtual_path = link_path.join(rel);
                        let virtual_in_tree = link_in_tree || in_tree(&virtual_path);
                        ctx.consider(entry.path(), &virtual_path, virtual_in_tree);
                    }
                }
            }
            _ => {
                let kind = classified_kind.unwrap_or(FileKind::Other);
                ctx.results.push(DiscoveredFile {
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

    // Pass 4: scripts referenced by agent hooks (`.claude/settings.json`, plugin `hooks.json`)
    // are executed automatically, so scan them even when they live outside agent/skill dirs.
    if let Some(root_canon) = canonical_root.as_deref() {
        let hook_scripts: Vec<PathBuf> = ctx
            .results
            .iter()
            .filter(|f| f.kind == FileKind::AgentConfig)
            .flat_map(|f| hook_script_candidates(f, root_canon))
            .collect();
        for script in hook_scripts {
            ctx.push_resolved(&script, &script, FileKind::Script);
        }
    }
}

struct WalkCtx<'a> {
    root: &'a Path,
    include_all: bool,
    effective_base: Option<&'a Path>,
    results: &'a mut Vec<DiscoveredFile>,
    scanned_canonical: &'a mut HashSet<(PathBuf, FileKind)>,
}

impl WalkCtx<'_> {
    /// Classifies `virtual_path` (where the agent sees the file) and reads `real_path`.
    fn consider(&mut self, real_path: &Path, virtual_path: &Path, in_skill_tree: bool) {
        if let Some(kind) =
            classify_discovered_file_in_context(virtual_path, self.include_all, in_skill_tree)
        {
            self.push_resolved(real_path, virtual_path, kind);
            return;
        }

        // Inside a skill tree, a "binary" extension is not trusted: sniff the content.
        // Text disguised as `logo.png` is scanned as a script; compiled executables are flagged.
        let ext = virtual_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if !in_skill_tree || !is_binary_asset_ext(ext.as_deref()) {
            return;
        }
        match sniff_file(real_path) {
            Sniff::Executable | Sniff::Text => {
                // read_target_file reports executables as SG-030 and scans text normally.
                self.push_resolved(real_path, virtual_path, FileKind::Script);
            }
            Sniff::OtherBinary => {}
        }
    }

    fn push_resolved(&mut self, real_path: &Path, virtual_path: &Path, kind: FileKind) {
        if let Ok(canon) = fs::canonicalize(real_path) {
            if !self.scanned_canonical.insert((canon, kind)) {
                return;
            }
        }
        let mut file = read_target_file(self.root, real_path, kind, self.effective_base);
        if real_path != virtual_path {
            file.display_path = format_display_path(self.root, virtual_path, self.effective_base);
        }
        self.results.push(file);
    }
}

enum Sniff {
    Executable,
    Text,
    OtherBinary,
}

fn sniff_file(path: &Path) -> Sniff {
    let mut buf = Vec::with_capacity(SNIFF_BYTES);
    let Ok(file) = File::open(path) else {
        return Sniff::OtherBinary;
    };
    if file.take(SNIFF_BYTES as u64).read_to_end(&mut buf).is_err() {
        return Sniff::OtherBinary;
    }
    sniff_bytes(&buf)
}

fn sniff_bytes(buf: &[u8]) -> Sniff {
    if executable_format(buf).is_some() {
        return Sniff::Executable;
    }
    if buf.contains(&0) {
        return Sniff::OtherBinary;
    }
    match std::str::from_utf8(buf) {
        Ok(_) => Sniff::Text,
        // A multi-byte character cut by the sniff window is still text.
        Err(e) if e.error_len().is_none() => Sniff::Text,
        Err(_) => Sniff::OtherBinary,
    }
}

/// Recognizes native executable formats by magic bytes.
fn executable_format(buf: &[u8]) -> Option<&'static str> {
    if buf.starts_with(b"\x7fELF") {
        return Some("ELF");
    }
    if matches!(
        buf.get(..4),
        Some(b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xcf\xfa\xed\xfe")
    ) {
        return Some("Mach-O");
    }
    if buf.starts_with(b"\xca\xfe\xba\xbe") {
        return Some("Mach-O universal / Java class");
    }
    // PE: "MZ" header with binary bytes in the DOS header (avoids text starting with "MZ").
    if buf.starts_with(b"MZ") && buf.len() >= 64 && buf[..64].contains(&0) {
        return Some("PE");
    }
    None
}

/// Returns true when `start` or one of its ancestors (up to the enclosing git repository root)
/// contains a `SKILL.md`.
fn ancestor_contains_skill_md(start: &Path) -> bool {
    let mut cur = Some(start);
    let mut depth = 0;
    while let Some(dir) = cur {
        if depth > MAX_ANCESTOR_DEPTH {
            break;
        }
        if dir.join("SKILL.md").is_file() || dir.join("skill.md").is_file() {
            return true;
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
        depth += 1;
    }
    false
}

/// Resolves script paths referenced by hook commands in an agent config to files inside the
/// scan root. Paths outside the scan root are never read.
fn hook_script_candidates(file: &DiscoveredFile, root_canon: &Path) -> Vec<PathBuf> {
    let stripped = crate::normalize::strip_jsonc(&file.content);
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&stripped) else {
        return Vec::new();
    };
    let Some(hooks) = value.get("hooks") else {
        return Vec::new();
    };
    let mut commands = Vec::new();
    crate::rules::mcp::collect_hook_commands(hooks, &mut commands);
    if commands.is_empty() {
        return Vec::new();
    }

    // Directories a relative hook path may be resolved against: the project root for
    // `<project>/.claude/settings*.json`, the plugin root for `<plugin>/hooks/hooks.json`,
    // the config's own directory, and the scan root.
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Ok(cfg) = fs::canonicalize(&file.path) {
        if let Some(dir) = cfg.parent() {
            bases.push(dir.to_path_buf());
            let dir_name = dir
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase());
            if matches!(dir_name.as_deref(), Some(".claude" | "hooks")) {
                if let Some(project) = dir.parent() {
                    bases.push(project.to_path_buf());
                }
            }
        }
    }
    bases.push(root_canon.to_path_buf());

    let mut found = Vec::new();
    for cmd in commands {
        for token in cmd.split_whitespace() {
            let Some(rel) = hook_token_to_relative_path(token) else {
                continue;
            };
            for base in &bases {
                let candidate = base.join(&rel);
                if let Ok(canon) = fs::canonicalize(&candidate) {
                    if canon.is_file() && canon.starts_with(root_canon) {
                        found.push(canon);
                        break;
                    }
                }
            }
        }
    }
    found
}

/// Turns one shell token from a hook command into a relative path candidate, stripping quotes
/// and the `$CLAUDE_PROJECT_DIR` / `$CLAUDE_PLUGIN_ROOT` prefixes.
fn hook_token_to_relative_path(token: &str) -> Option<PathBuf> {
    let mut t = token.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '&' | '(' | ')'));
    for prefix in [
        "${CLAUDE_PROJECT_DIR}",
        "$CLAUDE_PROJECT_DIR",
        "${CLAUDE_PLUGIN_ROOT}",
        "$CLAUDE_PLUGIN_ROOT",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            t = rest.trim_start_matches(['"', '\'']);
            t = t.trim_start_matches('/');
            break;
        }
    }
    let t = t.trim_matches(|c| matches!(c, '"' | '\''));
    if t.is_empty()
        || t.starts_with('-')
        || t.starts_with('/')
        || t.contains(['$', '`', '|', '>', '<', '*', '='])
    {
        return None;
    }
    let looks_like_script = t.contains('/')
        || Path::new(t)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| SCRIPT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()));
    looks_like_script.then(|| PathBuf::from(t))
}

fn has_skill_marker_ancestor(path: &Path, stop_root: &Path, include_plugin: bool) -> bool {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.join("SKILL.md").exists()
            || dir.join("skill.md").exists()
            || (include_plugin && dir.join(".claude-plugin").exists())
        {
            return true;
        }
        if dir == stop_root {
            break;
        }
        cur = dir.parent();
    }
    false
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

    // Compiled executables cannot be audited as text: report them instead of scanning noise.
    if let Some(format) = executable_format(&bytes) {
        anomalies.push(FileAnomaly::UnexpectedExecutableBinary { format });
        return DiscoveredFile {
            path: path.to_path_buf(),
            display_path,
            kind,
            content: String::new(),
            anomalies,
        };
    }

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

fn is_binary_asset_ext(ext: Option<&str>) -> bool {
    match ext {
        Some(e) => BINARY_ASSET_EXTENSIONS.contains(&e),
        None => false,
    }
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

    // 5. Scripts & build files bundled alongside skills/agents/hooks
    if matches!(lower_name.as_str(), "makefile" | "dockerfile" | "justfile") && in_agent_context {
        return Some(FileKind::Script);
    }
    if let Some(e) = ext.as_deref() {
        if SCRIPT_EXTENSIONS.contains(&e) && (in_agent_context || include_all) {
            return Some(FileKind::Script);
        }
    }

    // 6. Inside a skill tree: scan ALL non-binary files (extensionless shebang scripts,
    //    .yaml, .yml, .go, .php, .bat, .cmd, .lua, .toml, .json, etc.) so attackers cannot
    //    hide payloads by picking an unlisted extension or omitting the extension.
    if in_skill_tree && !is_binary_asset_ext(ext.as_deref()) {
        if matches!(
            ext.as_deref(),
            Some("json" | "jsonc" | "toml" | "yaml" | "yml")
        ) {
            return Some(FileKind::Other);
        }
        return Some(FileKind::Script);
    }

    // 7. Extensionless scripts inside agent hook/script/bin dirs (e.g. `.claude/hooks/run`),
    //    without sweeping internal non-skill state like `~/.claude/file-history/` or ELF binaries.
    if in_agent_context
        && ext.is_none()
        && (has_ancestor_named(path, "hooks")
            || has_ancestor_named(path, "scripts")
            || has_ancestor_named(path, "bin"))
    {
        return Some(FileKind::Script);
    }

    if include_all && !is_binary_asset_ext(ext.as_deref()) {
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
