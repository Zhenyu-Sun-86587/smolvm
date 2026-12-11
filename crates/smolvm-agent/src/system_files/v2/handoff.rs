use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::{fchown, lchown, symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smolvm_protocol::system_files_v2::{FetchBlob, MAX_BYTES, MAX_HANDOFF_ENTRIES};
use smolvm_protocol::AgentResponse;

use super::{check_connected, invalid, limit, path_from_bytes, reply, Fault, Result};

/// Files smaller than 256 KiB are synced whole; >= 256 KiB use FastCDC.
pub(crate) const CHUNK_THRESHOLD: u64 = 256 * 1024;
pub(crate) const CDC_MIN_CHUNK: usize = 16 * 1024;
pub(crate) const CDC_AVG_CHUNK: usize = 64 * 1024;
pub(crate) const CDC_MAX_CHUNK: usize = 256 * 1024;
const CDC_MASK_S: u64 = 0x0000_d903_0353_0000;
const CDC_MASK_L: u64 = 0x0000_d900_0353_0000;

const STREAM_MAGIC: [u8; 8] = *b"PHSF01\x01\x00";
const TAG_PLAN_JSON: u8 = 0x01;
const TAG_BLOB_CHUNK: u8 = 0x02;
const TAG_STREAM_END: u8 = 0x04;
const MAX_PLAN_FRAME_LEN: usize = 64 << 20;
const MAX_BLOB_FRAME_LEN: usize = 1 << 20;
const MAX_IGNORE_FILE_BYTES: u64 = 1 << 20;
const MAX_DEPTH: usize = 64;
const ROOT_CACHE_DIR: &str = "/run/smolvm-agent/handoff-cache";

const DEFAULT_EXCLUDES: &[&str] = &[
    ".DS_Store",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    ".next",
    ".nuxt",
    ".cache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
];

fn gear_table() -> &'static [u64; 256] {
    static TABLE: OnceLock<[u64; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u64; 256];
        let mut state: u64 = 0x706f636b_68616e64; // "pockhand"
        for slot in &mut table {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *slot = z ^ (z >> 31);
        }
        table
    })
}

pub(crate) fn fastcdc_cut(buf: &[u8]) -> usize {
    if buf.len() <= CDC_MIN_CHUNK {
        return buf.len();
    }
    let table = gear_table();
    let max_len = buf.len().min(CDC_MAX_CHUNK);
    let normal_point = CDC_AVG_CHUNK.min(max_len);
    let mut fp: u64 = 0;
    for (i, &b) in buf.iter().enumerate().take(normal_point).skip(CDC_MIN_CHUNK) {
        fp = (fp << 1).wrapping_add(table[b as usize]);
        if (fp & CDC_MASK_S) == 0 {
            return i + 1;
        }
    }
    for (i, &b) in buf.iter().enumerate().take(max_len).skip(normal_point) {
        fp = (fp << 1).wrapping_add(table[b as usize]);
        if (fp & CDC_MASK_L) == 0 {
            return i + 1;
        }
    }
    max_len
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ChunkRef {
    pub offset: u64,
    pub size: u32,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct TreeEntry {
    pub path: String,
    pub kind: String,
    pub mode: u32,
    pub size: u64,
    pub mtime_ns: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<ChunkRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct TreeSnapshot {
    pub root: String,
    pub exists: bool,
    pub entries: Vec<TreeEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CacheRecord {
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    dev: u64,
    ino: u64,
    sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    chunks: Vec<ChunkRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ApplyPlan {
    pub root: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub create_parents: bool,
    pub ops: Vec<ApplyOp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ApplyOp {
    pub op: String,
    pub path: String,
    #[serde(default)]
    pub source_path: String,
    #[serde(default)]
    pub mode: u32,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub chunks: Vec<AssembleChunk>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AssembleChunk {
    pub source: String, // "remote" | "stream"
    #[serde(default)]
    pub source_path: String,
    #[serde(default)]
    pub offset: u64,
    pub size: u32,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ApplyReceipt {
    pub root: String,
    pub applied_ops: usize,
    pub files_written: usize,
    pub files_copied_local: usize,
    pub chunks_reused: usize,
    pub chunks_streamed: usize,
    pub dirs_created: usize,
    pub symlinks_written: usize,
    pub deleted: usize,
    pub bytes_received: u64,
    pub stream_sha256: String,
}

#[derive(Clone, Copy)]
pub(crate) struct OwnerIds {
    pub uid: u32,
    pub gid: u32,
}

pub(crate) fn lookup_user(username: &str) -> Result<(OwnerIds, PathBuf)> {
    if username.is_empty() {
        return Err(invalid("username is required"));
    }
    let mut passwd = Vec::new();
    File::open("/etc/passwd")?
        .take(1 << 20)
        .read_to_end(&mut passwd)?;
    for line in passwd.split(|b| *b == b'\n') {
        let fields: Vec<_> = line.splitn(7, |b| *b == b':').collect();
        if fields.len() >= 6 && fields[0] == username.as_bytes() {
            let parse = |raw| std::str::from_utf8(raw).ok()?.parse::<u32>().ok();
            if let (Some(uid), Some(gid)) = (parse(fields[2]), parse(fields[3])) {
                if let Ok(home) = path_from_bytes(
                    &smolvm_protocol::system_files_v2::BytePath(fields[5].to_vec()),
                    true,
                ) {
                    return Ok((OwnerIds { uid, gid }, home.to_path_buf()));
                }
            }
            break;
        }
    }
    Err(Fault::new(
        "INVALID_REQUEST",
        format!("guest user {username:?} not found in /etc/passwd"),
    ))
}

pub(crate) fn workspace_home() -> Option<PathBuf> {
    lookup_user("pock").ok().map(|(_, home)| home)
}

fn validate_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.len() > 4096 || rel.starts_with('/') || rel.contains('\0') || rel.contains('\\') {
        return Err(invalid(format!("invalid relative handoff path {rel:?}")));
    }
    let mut out = PathBuf::new();
    let mut depth = 0usize;
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.starts_with(".pock-stage-") {
            return Err(invalid(format!("invalid relative handoff path {rel:?}")));
        }
        depth += 1;
        if depth > MAX_DEPTH {
            return Err(limit("handoff path exceeds depth limit"));
        }
        out.push(part);
    }
    Ok(out)
}

fn validate_symlink_target(rel: &str, target: &str) -> Result<()> {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') || target.contains('\\') {
        return Err(invalid(format!("symlink {rel:?} target {target:?} must be relative")));
    }
    let mut components: Vec<&str> = rel.split('/').collect();
    components.pop(); // parent directory of symlink
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if components.is_empty() {
                    return Err(invalid(format!("symlink {rel:?} target {target:?} escapes workspace root")));
                }
                components.pop();
            }
            other => components.push(other),
        }
    }
    Ok(())
}

/// Validates chained symlink targets across a map of symlinks so chains cannot escape root or loop.
fn validate_symlink_chains(links: &HashMap<String, String>) -> Result<()> {
    for (name, target) in links {
        validate_symlink_target(name, target)?;
        let mut components: Vec<String> = name.split('/').map(|s| s.to_owned()).collect();
        components.pop();
        let mut pending: Vec<String> = target.split('/').map(|s| s.to_owned()).collect();
        let mut hops = 0usize;
        while !pending.is_empty() {
            let next = pending.remove(0);
            match next.as_str() {
                "" | "." => {}
                ".." => {
                    if components.is_empty() {
                        return Err(invalid(format!("symlink chain {name:?} escapes workspace root")));
                    }
                    components.pop();
                }
                other => {
                    components.push(other.to_owned());
                    let joined = components.join("/");
                    if let Some(nested) = links.get(&joined) {
                        hops += 1;
                        if hops > 40 {
                            return Err(invalid(format!("symlink chain {name:?} exceeds 40 hops")));
                        }
                        components.pop();
                        let mut expanded: Vec<String> = nested.split('/').map(|s| s.to_owned()).collect();
                        expanded.append(&mut pending);
                        pending = expanded;
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_valid_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn open_regular_pinned(root: &Path, rel: &Path, root_dev: u64) -> Result<(File, fs::Metadata)> {
    ensure_no_symlink_components(root, rel, root_dev, false)?;
    let full = root.join(rel);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&full)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Fault::new("FILE_IS_DIRECTORY", "expected regular file"));
    }
    if meta.dev() != root_dev {
        return Err(Fault::new("FILE_CROSS_DEVICE", "file crosses filesystem boundary"));
    }
    Ok((file, meta))
}

fn read_ignore_file_bounded(path: &Path, root_dev: u64) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.dev() != root_dev || meta.size() > MAX_IGNORE_FILE_BYTES {
        return None;
    }
    let mut buf = String::new();
    file.take(MAX_IGNORE_FILE_BYTES).read_to_string(&mut buf).ok()?;
    Some(buf)
}

fn hash_file_with_cdc(path: &Path, root: &Path, rel: &Path, expected_size: u64, root_dev: u64) -> Result<(String, Vec<ChunkRef>)> {
    let _ = path;
    let (mut file, meta) = open_regular_pinned(root, rel, root_dev)?;
    if meta.size() != expected_size {
        return Err(Fault::new("FILE_CHANGED", "file size changed before hashing"));
    }
    let mut whole = Sha256::new();
    if expected_size < CHUNK_THRESHOLD {
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            whole.update(&buf[..n]);
            total += n as u64;
            if total > expected_size {
                return Err(Fault::new("FILE_CHANGED", "file grew during hashing"));
            }
        }
        if total != expected_size {
            return Err(Fault::new("FILE_CHANGED", "file shrank during hashing"));
        }
        return Ok((format!("{:x}", whole.finalize()), Vec::new()));
    }

    let mut chunks = Vec::new();
    let mut buf = vec![0u8; CDC_MAX_CHUNK];
    let mut filled = 0usize;
    let mut offset = 0u64;
    let mut eof = false;

    loop {
        while filled < CDC_MAX_CHUNK && !eof {
            let n = file.read(&mut buf[filled..])?;
            if n == 0 {
                eof = true;
            } else {
                filled += n;
            }
        }
        if filled == 0 {
            break;
        }
        let cut = fastcdc_cut(&buf[..filled]);
        let slice = &buf[..cut];
        whole.update(slice);
        let chunk_hash = format!("{:x}", Sha256::digest(slice));
        chunks.push(ChunkRef {
            offset,
            size: cut as u32,
            sha256: chunk_hash,
        });
        offset += cut as u64;
        if offset > expected_size {
            return Err(Fault::new("FILE_CHANGED", "file grew during CDC hashing"));
        }
        if cut < filled {
            buf.copy_within(cut..filled, 0);
        }
        filled -= cut;
    }
    if offset != expected_size {
        return Err(Fault::new("FILE_CHANGED", "file shrank during CDC hashing"));
    }
    Ok((format!("{:x}", whole.finalize()), chunks))
}

#[derive(Clone)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    has_slash: bool,
    pattern: String,
    base: String,
}

fn parse_ignore_lines(base: &str, text: &str) -> Vec<IgnoreRule> {
    let mut rules = Vec::new();
    for raw in text.lines() {
        let mut line = raw.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let negated = if let Some(rest) = line.strip_prefix('!') {
            line = rest;
            true
        } else {
            false
        };
        let dir_only = if let Some(rest) = line.strip_suffix('/') {
            line = rest;
            true
        } else {
            false
        };
        let anchored = if let Some(rest) = line.strip_prefix('/') {
            line = rest;
            true
        } else {
            false
        };
        if line.is_empty() {
            continue;
        }
        let has_slash = line.contains('/');
        rules.push(IgnoreRule {
            negated,
            dir_only,
            anchored,
            has_slash,
            pattern: line.to_owned(),
            base: base.to_owned(),
        });
    }
    rules
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    let mut star_double = false;

    while ti < t.len() {
        if pi + 1 < p.len() && p[pi] == '*' && p[pi + 1] == '*' {
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            if pi < p.len() && p[pi] == '/' {
                if glob_match_slice(&p[pi + 1..], &t[ti..]) {
                    return true;
                }
            }
            star_pi = Some(pi);
            star_ti = ti;
            star_double = true;
            continue;
        }
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi + 1);
            star_ti = ti;
            star_double = false;
            pi += 1;
            continue;
        }
        if pi < p.len() && ((p[pi] == '?' && t[ti] != '/') || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
            continue;
        }
        if let Some(sp) = star_pi {
            if !star_double && t[star_ti] == '/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
            continue;
        }
        return false;
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn rule_matches(rule: &IgnoreRule, rel: &str, is_dir: bool) -> bool {
    if rule.dir_only && !is_dir {
        return false;
    }
    let scoped = if rule.base.is_empty() {
        rel
    } else if let Some(rest) = rel.strip_prefix(&rule.base).and_then(|s| s.strip_prefix('/')) {
        rest
    } else {
        return false;
    };
    if rule.anchored || rule.has_slash {
        glob_match(&rule.pattern, scoped)
    } else {
        let name = scoped.rsplit('/').next().unwrap_or(scoped);
        glob_match(&rule.pattern, name)
    }
}

fn is_ignored(rules: &[IgnoreRule], hard_excludes: &[IgnoreRule], rel: &str, is_dir: bool) -> bool {
    let mut ignored = false;
    for rule in rules {
        if rule_matches(rule, rel, is_dir) {
            ignored = !rule.negated;
        }
    }
    // Caller-supplied --exclude patterns take precedence over repo .gitignore negations.
    for rule in hard_excludes {
        if rule_matches(rule, rel, is_dir) {
            ignored = !rule.negated;
        }
    }
    ignored
}

/// Only allow stat cache in a root-owned private directory under /run/smolvm-agent.
/// Prevents unprivileged guest users from hijacking cache writes via /tmp symlinks.
fn verified_cache_dir() -> Option<PathBuf> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let parent = Path::new("/run/smolvm-agent");
    if let Err(err) = fs::create_dir(parent) {
        if err.kind() != io::ErrorKind::AlreadyExists {
            return None;
        }
    }
    let pmeta = fs::symlink_metadata(parent).ok()?;
    if !pmeta.is_dir() || pmeta.uid() != 0 {
        return None;
    }
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));

    let dir = PathBuf::from(ROOT_CACHE_DIR);
    if let Err(err) = fs::create_dir(&dir) {
        if err.kind() != io::ErrorKind::AlreadyExists {
            return None;
        }
    }
    let meta = fs::symlink_metadata(&dir).ok()?;
    if !meta.is_dir() || meta.uid() != 0 {
        return None;
    }
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Some(dir)
}

fn cache_file_path(root: &Path) -> Option<PathBuf> {
    let dir = verified_cache_dir()?;
    let key = format!("{:x}", Sha256::digest(root.to_string_lossy().as_bytes()));
    Some(dir.join(format!("{key}.json")))
}

fn load_stat_cache(root: &Path) -> HashMap<String, CacheRecord> {
    let Some(path) = cache_file_path(root) else {
        return HashMap::new();
    };
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    else {
        return HashMap::new();
    };
    let Ok(meta) = file.metadata() else {
        return HashMap::new();
    };
    if !meta.is_file() || meta.uid() != 0 || meta.size() > (64 << 20) {
        return HashMap::new();
    }
    serde_json::from_reader(BufReader::new(file)).unwrap_or_default()
}

fn save_stat_cache(root: &Path, cache: &HashMap<String, CacheRecord>) {
    let Some(path) = cache_file_path(root) else {
        return;
    };
    let Some(dir) = path.parent() else {
        return;
    };
    let Ok(bytes) = serde_json::to_vec(cache) else {
        return;
    };
    let Ok(mut tmp) = tempfile::Builder::new()
        .prefix(".cache-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(dir)
    else {
        return;
    };
    if tmp.write_all(&bytes).is_ok() {
        let _ = tmp.persist(&path);
    }
}

pub(crate) fn scan_workspace(
    root: &Path,
    include_git: bool,
    all: bool,
    excludes: &[String],
    client: RawFd,
) -> Result<TreeSnapshot> {
    let root_str = root.to_string_lossy().into_owned();
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(TreeSnapshot {
                root: root_str,
                exists: false,
                entries: Vec::new(),
            });
        }
        Err(err) => return Err(err.into()),
    };
    if !meta.is_dir() {
        return Err(Fault::new(
            "FILE_NOT_DIRECTORY",
            "handoff destination exists and is not a directory",
        ));
    }
    let root_dev = meta.dev();
    let old_cache = load_stat_cache(root);
    let mut new_cache = HashMap::new();
    let mut rules: Vec<IgnoreRule> = Vec::new();
    if !all {
        for pat in DEFAULT_EXCLUDES {
            rules.extend(parse_ignore_lines("", pat));
        }
    }
    let mut hard_excludes: Vec<IgnoreRule> = Vec::new();
    if !include_git {
        hard_excludes.extend(parse_ignore_lines("", ".git/"));
    }
    for pat in excludes {
        hard_excludes.extend(parse_ignore_lines("", pat));
    }

    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    walk_scan(
        root,
        root,
        "",
        root_dev,
        all,
        false,
        0,
        &mut rules,
        &hard_excludes,
        &old_cache,
        &mut new_cache,
        &mut entries,
        &mut total_bytes,
        client,
    )?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    save_stat_cache(root, &new_cache);
    Ok(TreeSnapshot {
        root: root_str,
        exists: true,
        entries,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_scan(
    root: &Path,
    dir: &Path,
    rel_dir: &str,
    root_dev: u64,
    all: bool,
    inside_git: bool,
    depth: usize,
    rules: &mut Vec<IgnoreRule>,
    hard_excludes: &[IgnoreRule],
    old_cache: &HashMap<String, CacheRecord>,
    new_cache: &mut HashMap<String, CacheRecord>,
    entries: &mut Vec<TreeEntry>,
    total_bytes: &mut u64,
    client: RawFd,
) -> Result<()> {
    check_connected(client)?;
    if depth > MAX_DEPTH {
        return Err(limit("workspace exceeds maximum directory depth"));
    }
    let prev_rules_len = rules.len();
    if !all && !inside_git {
        for ignore_name in [".gitignore", ".pockignore"] {
            let p = dir.join(ignore_name);
            if let Some(text) = read_ignore_file_bounded(&p, root_dev) {
                rules.extend(parse_ignore_lines(rel_dir, &text));
            }
        }
    }

    let mut children: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    children.sort_by_key(|e| e.file_name());

    for child in children {
        let name_os = child.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.starts_with(".pock-stage-") {
            continue;
        }
        let rel = if rel_dir.is_empty() {
            name.to_owned()
        } else {
            format!("{rel_dir}/{name}")
        };
        let full = child.path();
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if meta.dev() != root_dev {
            continue;
        }
        let is_dir = meta.is_dir();
        let is_git_dir = is_dir && rel == ".git";
        if !inside_git && is_ignored(rules, hard_excludes, &rel, is_dir) {
            continue;
        }
        if entries.len() >= MAX_HANDOFF_ENTRIES {
            return Err(limit("workspace exceeds maximum handoff entry limit"));
        }
        let mode = meta.mode() & 0o777;
        let mtime_ns = meta.mtime().saturating_mul(1_000_000_000).saturating_add(meta.mtime_nsec());
        let ctime_ns = meta.ctime().saturating_mul(1_000_000_000).saturating_add(meta.ctime_nsec());

        if is_dir {
            entries.push(TreeEntry {
                path: rel.clone(),
                kind: "dir".to_owned(),
                mode,
                size: 0,
                mtime_ns,
                sha256: String::new(),
                target: String::new(),
                chunks: Vec::new(),
            });
            walk_scan(
                root,
                &full,
                &rel,
                root_dev,
                all,
                inside_git || is_git_dir,
                depth + 1,
                rules,
                hard_excludes,
                old_cache,
                new_cache,
                entries,
                total_bytes,
                client,
            )?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&full)?;
            let target_str = target.to_string_lossy().into_owned();
            if validate_symlink_target(&rel, &target_str).is_err() {
                continue;
            }
            entries.push(TreeEntry {
                path: rel,
                kind: "symlink".to_owned(),
                mode: 0o777,
                size: 0,
                mtime_ns,
                sha256: String::new(),
                target: target_str,
                chunks: Vec::new(),
            });
        } else if meta.is_file() {
            let size = meta.size();
            *total_bytes = total_bytes.saturating_add(size);
            if *total_bytes > MAX_BYTES {
                return Err(Fault::new(
                    "FILE_TOO_LARGE",
                    "workspace exceeds the 4 GiB handoff limit",
                ));
            }
            let rel_path = PathBuf::from(&rel);
            let (sha256, chunks) = match old_cache.get(&rel) {
                Some(rec)
                    if rec.size == size
                        && rec.mtime_ns == mtime_ns
                        && rec.ctime_ns == ctime_ns
                        && rec.dev == meta.dev()
                        && rec.ino == meta.ino()
                        && is_valid_hex_sha256(&rec.sha256) =>
                {
                    (rec.sha256.clone(), rec.chunks.clone())
                }
                _ => hash_file_with_cdc(&full, root, &rel_path, size, root_dev)?,
            };
            new_cache.insert(
                rel.clone(),
                CacheRecord {
                    size,
                    mtime_ns,
                    ctime_ns,
                    dev: meta.dev(),
                    ino: meta.ino(),
                    sha256: sha256.clone(),
                    chunks: chunks.clone(),
                },
            );
            entries.push(TreeEntry {
                path: rel,
                kind: "file".to_owned(),
                mode,
                size,
                mtime_ns,
                sha256,
                target: String::new(),
                chunks,
            });
        }
    }

    rules.truncate(prev_rules_len);
    Ok(())
}

pub(crate) fn stream_scan_gzip(
    root: &Path,
    include_git: bool,
    all: bool,
    excludes: &[String],
    out: &mut impl Write,
    client: RawFd,
) -> Result<()> {
    let snapshot = scan_workspace(root, include_git, all, excludes, client)?;
    let mut encoder = GzEncoder::new(out, Compression::fast());
    serde_json::to_writer(&mut encoder, &snapshot)
        .map_err(|e| Fault::new("FILE_IO_FAILED", format!("encode snapshot: {e}")))?;
    encoder.finish()?;
    Ok(())
}

fn write_frame(out: &mut impl Write, tag: u8, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    out.write_all(&[tag])?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(payload)
}

fn read_frame(input: &mut impl Read) -> Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    match input.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    let max_len = match tag {
        TAG_PLAN_JSON => MAX_PLAN_FRAME_LEN,
        TAG_BLOB_CHUNK => MAX_BLOB_FRAME_LEN,
        TAG_STREAM_END => 0,
        _ => return Err(invalid(format!("unknown handoff frame tag {tag}"))),
    };
    if len > max_len {
        return Err(invalid("handoff stream frame exceeds limit"));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        input.read_exact(&mut payload)?;
    }
    Ok(Some((tag, payload)))
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32]> {
    if !is_valid_hex_sha256(hex_str) {
        return Err(invalid("invalid sha256 digest"));
    }
    let mut out = [0u8; 32];
    let bytes = hex_str.as_bytes();
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn encode_hex_32(raw: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub(crate) fn stream_fetch(
    root: &Path,
    blobs: &[FetchBlob],
    out: &mut impl Write,
    client: RawFd,
) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() {
        return Err(Fault::new("FILE_NOT_DIRECTORY", "workspace root is not a directory"));
    }
    if blobs.len() > MAX_HANDOFF_ENTRIES {
        return Err(limit("handback fetch exceeds maximum blob limit"));
    }
    let root_dev = meta.dev();
    out.write_all(&STREAM_MAGIC)?;
    let mut gz = GzEncoder::new(out, Compression::fast());
    let mut sent: HashSet<String> = HashSet::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 256 * 1024];

    for blob in blobs {
        check_connected(client)?;
        if !is_valid_hex_sha256(&blob.sha256) {
            return Err(invalid("invalid requested blob sha256"));
        }
        if !sent.insert(blob.sha256.clone()) {
            continue;
        }
        let rel = validate_rel_path(&blob.path)?;
        let (mut file, fmeta) = open_regular_pinned(root, &rel, root_dev)?;
        if blob.offset.saturating_add(blob.size) > fmeta.size() {
            return Err(Fault::new("FILE_CHANGED", format!("requested range exceeds size of {:?}", blob.path)));
        }
        total = total.saturating_add(blob.size);
        if total > MAX_BYTES {
            return Err(Fault::new("FILE_TOO_LARGE", "handback fetch exceeds 4 GiB limit"));
        }
        file.seek(SeekFrom::Start(blob.offset))?;
        let digest_bytes = decode_hex_32(&blob.sha256)?;
        let mut hasher = Sha256::new();
        let mut remaining = blob.size;
        if remaining == 0 {
            let mut frame = Vec::with_capacity(32);
            frame.extend_from_slice(&digest_bytes);
            write_frame(&mut gz, TAG_BLOB_CHUNK, &frame)?;
        }
        while remaining > 0 {
            let take = (remaining as usize).min(buf.len());
            file.read_exact(&mut buf[..take])?;
            hasher.update(&buf[..take]);
            let mut frame = Vec::with_capacity(32 + take);
            frame.extend_from_slice(&digest_bytes);
            frame.extend_from_slice(&buf[..take]);
            write_frame(&mut gz, TAG_BLOB_CHUNK, &frame)?;
            remaining -= take as u64;
        }
        let actual = format!("{:x}", hasher.finalize());
        if actual != blob.sha256 {
            return Err(Fault::new(
                "FILE_CHANGED",
                format!("file {:?} changed during handback fetch", blob.path),
            ));
        }
    }
    write_frame(&mut gz, TAG_STREAM_END, &[])?;
    gz.finish()?;
    Ok(())
}

/// Checks every component of `rel` under `root` to guarantee no symlink traversal or mount crossing.
/// When `allow_missing_leaf` is true, non-existent components at the tail are permitted (parent chain checked).
fn ensure_no_symlink_components(
    root: &Path,
    rel: &Path,
    root_dev: u64,
    allow_missing_leaf: bool,
) -> Result<()> {
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(name) = comp else {
            return Err(invalid("invalid relative component"));
        };
        cur.push(name);
        let is_last = idx + 1 == comps.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.dev() != root_dev {
                    return Err(Fault::new("FILE_CROSS_DEVICE", "path crosses filesystem boundary"));
                }
                if !is_last && (!meta.is_dir() || meta.file_type().is_symlink()) {
                    return Err(Fault::new("FILE_SYMLINK", "intermediate path component is not a directory"));
                }
                if is_last && !allow_missing_leaf && meta.file_type().is_symlink() {
                    return Err(Fault::new("FILE_SYMLINK", "path traverses a symlink"));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound && allow_missing_leaf => {
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn safe_remove_entry(path: &Path, root_dev: u64, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH + 2 {
        return Err(limit("recursive delete exceeds depth limit"));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    if meta.dev() != root_dev {
        return Err(Fault::new("FILE_CROSS_DEVICE", "refusing to delete across mount boundary"));
    }
    if meta.file_type().is_symlink() || !meta.is_dir() {
        fs::remove_file(path)?;
        return Ok(());
    }
    for item in fs::read_dir(path)? {
        let entry = item?;
        safe_remove_entry(&entry.path(), root_dev, depth + 1)?;
    }
    fs::remove_dir(path)?;
    Ok(())
}

fn ensure_dir_owned(path: &Path, owner: Option<OwnerIds>, mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Fault::new("FILE_NOT_DIRECTORY", "directory path is not a directory"));
            }
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let mut missing = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(Fault::new("FILE_NOT_DIRECTORY", "ancestor path is not a directory"));
                }
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.clone());
                match cur.parent() {
                    Some(p) => cur = p.to_path_buf(),
                    None => break,
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    for dir in missing.into_iter().rev() {
        fs::create_dir(&dir)?;
        let dir_mode = if dir == path && mode != 0 { mode & 0o777 } else { 0o755 };
        fs::set_permissions(&dir, fs::Permissions::from_mode(dir_mode))?;
        if let Some(o) = owner {
            lchown(&dir, Some(o.uid), Some(o.gid))?;
        }
    }
    Ok(())
}

struct StageDir(PathBuf);

impl Drop for StageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn apply_stream(
    root: &Path,
    mut stream_file: File,
    bytes_received: u64,
    stream_sha256: String,
    owner_name: &str,
    client: RawFd,
) -> Result<AgentResponse> {
    let owner = if owner_name.is_empty() || owner_name == "root" {
        None
    } else {
        Some(lookup_user(owner_name)?.0)
    };

    stream_file.rewind()?;
    let mut magic = [0u8; 8];
    stream_file.read_exact(&mut magic)?;
    if magic != STREAM_MAGIC {
        return Err(invalid("unsupported handoff delta stream header"));
    }

    ensure_dir_owned(root, owner, 0o755)?;
    let root_dev = fs::symlink_metadata(root)?.dev();

    let stage_tmp = tempfile::Builder::new()
        .prefix(".pock-stage-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(root)?;
    let stage = StageDir(stage_tmp.keep());
    let blobs_dir = stage.0.join("blobs");
    let files_dir = stage.0.join("files");
    fs::create_dir(&blobs_dir)?;
    fs::create_dir(&files_dir)?;

    let mut gz = GzDecoder::new(BufReader::new(stream_file));
    let mut plan: Option<ApplyPlan> = None;
    let mut expected_blobs: HashSet<String> = HashSet::new();
    let mut received_blobs: HashSet<String> = HashSet::new();
    let mut received_blob_bytes = 0u64;
    let mut saw_end = false;

    while let Some((tag, payload)) = read_frame(&mut gz)? {
        check_connected(client)?;
        match tag {
            TAG_PLAN_JSON => {
                if plan.is_some() {
                    return Err(invalid("duplicate plan frame in handoff stream"));
                }
                let parsed: ApplyPlan = serde_json::from_slice(&payload)
                    .map_err(|e| invalid(format!("invalid apply plan JSON: {e}")))?;
                if parsed.ops.len() > MAX_HANDOFF_ENTRIES {
                    return Err(limit("apply plan exceeds maximum entry limit"));
                }
                // Pre-validate entire plan (bounds, chunk sizes, paths, symlink chains) BEFORE accepting blobs!
                let mut planned_bytes = 0u64;
                let mut planned_links = HashMap::new();
                for op in &parsed.ops {
                    let _ = validate_rel_path(&op.path)?;
                    match op.op.as_str() {
                        "mkdir" | "delete" | "chmod" => {}
                        "symlink" => {
                            validate_symlink_target(&op.path, &op.target)?;
                            planned_links.insert(op.path.clone(), op.target.clone());
                        }
                        "put_file" => {
                            if !is_valid_hex_sha256(&op.sha256) {
                                return Err(invalid("put_file requires valid sha256"));
                            }
                            planned_bytes = planned_bytes.saturating_add(op.size);
                            if planned_bytes > MAX_BYTES {
                                return Err(Fault::new("FILE_TOO_LARGE", "planned handoff output exceeds 4 GiB"));
                            }
                            expected_blobs.insert(op.sha256.clone());
                        }
                        "copy_local" => {
                            if !is_valid_hex_sha256(&op.sha256) {
                                return Err(invalid("copy_local requires valid sha256"));
                            }
                            let _ = validate_rel_path(&op.source_path)?;
                            planned_bytes = planned_bytes.saturating_add(op.size);
                            if planned_bytes > MAX_BYTES {
                                return Err(Fault::new("FILE_TOO_LARGE", "planned handoff output exceeds 4 GiB"));
                            }
                        }
                        "assemble_chunks" => {
                            if !is_valid_hex_sha256(&op.sha256) {
                                return Err(invalid("assemble_chunks requires valid sha256"));
                            }
                            let mut sum = 0u64;
                            for c in &op.chunks {
                                if !is_valid_hex_sha256(&c.sha256) || (c.size as usize) > CDC_MAX_CHUNK {
                                    return Err(invalid("invalid or oversized assemble chunk"));
                                }
                                sum = sum.saturating_add(c.size as u64);
                                match c.source.as_str() {
                                    "remote" => {
                                        let _ = validate_rel_path(&c.source_path)?;
                                    }
                                    "stream" => {
                                        expected_blobs.insert(c.sha256.clone());
                                    }
                                    other => return Err(invalid(format!("unknown chunk source {other:?}"))),
                                }
                            }
                            if sum != op.size {
                                return Err(invalid("assemble_chunks sizes do not match file size"));
                            }
                            planned_bytes = planned_bytes.saturating_add(op.size);
                            if planned_bytes > MAX_BYTES {
                                return Err(Fault::new("FILE_TOO_LARGE", "planned handoff output exceeds 4 GiB"));
                            }
                        }
                        other => return Err(invalid(format!("unknown handoff op {other:?}"))),
                    }
                }
                validate_symlink_chains(&planned_links)?;
                plan = Some(parsed);
            }
            TAG_BLOB_CHUNK => {
                if plan.is_none() {
                    return Err(invalid("blob chunk arrived before PLAN_JSON"));
                }
                if payload.len() < 32 {
                    return Err(invalid("truncated blob chunk frame"));
                }
                let mut raw_digest = [0u8; 32];
                raw_digest.copy_from_slice(&payload[..32]);
                let hex = encode_hex_32(&raw_digest);
                if !expected_blobs.contains(&hex) {
                    return Err(invalid(format!("unrequested blob {hex} in handoff stream")));
                }
                let data = &payload[32..];
                received_blob_bytes = received_blob_bytes.saturating_add(data.len() as u64);
                if received_blob_bytes > MAX_BYTES {
                    return Err(Fault::new("FILE_TOO_LARGE", "decoded handoff payload exceeds 4 GiB"));
                }
                let blob_path = blobs_dir.join(&hex);
                let mut f = OpenOptions::new().create(true).append(true).open(&blob_path)?;
                f.write_all(data)?;
                received_blobs.insert(hex);
            }
            TAG_STREAM_END => {
                saw_end = true;
                break;
            }
            other => return Err(invalid(format!("unknown handoff frame tag {other}"))),
        }
    }

    if !saw_end {
        return Err(invalid("handoff stream ended without STREAM_END marker"));
    }
    // Drain gzip reader to EOF to verify gzip CRC32/ISIZE trailer and reject trailing data.
    let mut trailing = [0u8; 1];
    if gz.read(&mut trailing)? != 0 {
        return Err(invalid("unexpected trailing bytes after STREAM_END"));
    }

    let plan = plan.ok_or_else(|| invalid("handoff stream missing PLAN_JSON frame"))?;

    // Verify every received blob against its content-addressed SHA-256 before staging any file.
    for hex in &received_blobs {
        check_connected(client)?;
        let p = blobs_dir.join(hex);
        let mut f = File::open(&p)?;
        let mut hasher = Sha256::new();
        io::copy(&mut f, &mut hasher)?;
        let actual = format!("{:x}", hasher.finalize());
        if &actual != hex {
            return Err(Fault::new(
                "FILE_DIGEST_MISMATCH",
                format!("streamed blob {hex} failed SHA-256 verification"),
            ));
        }
    }

    // Phase A (Stage): build and SHA-256-verify every target file inside staging BEFORE mutating root.
    struct StagedFile {
        staged_path: PathBuf,
        dest_rel: PathBuf,
    }
    let mut staged_files: Vec<StagedFile> = Vec::new();
    let mut deletes: Vec<PathBuf> = Vec::new();
    let mut mkdirs: Vec<(PathBuf, u32)> = Vec::new();
    let mut symlinks: Vec<(PathBuf, String)> = Vec::new();
    let mut chmods: Vec<(PathBuf, u32)> = Vec::new();

    let mut files_written = 0usize;
    let mut files_copied_local = 0usize;
    let mut chunks_reused = 0usize;
    let mut chunks_streamed = 0usize;

    for (idx, op) in plan.ops.iter().enumerate() {
        check_connected(client)?;
        let rel = validate_rel_path(&op.path)?;
        match op.op.as_str() {
            "mkdir" => {
                mkdirs.push((rel, if op.mode == 0 { 0o755 } else { op.mode & 0o777 }));
            }
            "delete" => {
                deletes.push(rel);
            }
            "chmod" => {
                chmods.push((rel, op.mode & 0o777));
            }
            "symlink" => {
                symlinks.push((rel, op.target.clone()));
            }
            "put_file" => {
                let blob_path = blobs_dir.join(&op.sha256);
                let bmeta = fs::metadata(&blob_path).map_err(|_| {
                    Fault::new("FILE_DIGEST_MISMATCH", format!("missing streamed blob for {:?}", op.path))
                })?;
                if bmeta.len() != op.size {
                    return Err(Fault::new("FILE_DIGEST_MISMATCH", format!("blob size mismatch for {:?}", op.path)));
                }
                let staged_path = files_dir.join(format!("f-{idx}"));
                fs::copy(&blob_path, &staged_path)?;
                let f = OpenOptions::new().write(true).open(&staged_path)?;
                let mode = if op.mode == 0 { 0o644 } else { op.mode & 0o777 };
                f.set_permissions(fs::Permissions::from_mode(mode))?;
                if let Some(o) = owner {
                    fchown(&f, Some(o.uid), Some(o.gid))?;
                }
                staged_files.push(StagedFile { staged_path, dest_rel: rel });
                files_written += 1;
            }
            "copy_local" => {
                let src_rel = validate_rel_path(&op.source_path)?;
                let (mut src, smeta) = open_regular_pinned(root, &src_rel, root_dev)?;
                if smeta.size() != op.size {
                    return Err(Fault::new("FILE_CHANGED", format!("local copy source {:?} size mismatch", op.source_path)));
                }
                let staged_path = files_dir.join(format!("f-{idx}"));
                let mut dst = OpenOptions::new().create_new(true).write(true).open(&staged_path)?;
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut copied = 0u64;
                loop {
                    let n = src.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    copied = copied.saturating_add(n as u64);
                    if copied > op.size {
                        return Err(Fault::new("FILE_CHANGED", format!("local copy source {:?} grew during read", op.source_path)));
                    }
                    dst.write_all(&buf[..n])?;
                    hasher.update(&buf[..n]);
                }
                let actual = format!("{:x}", hasher.finalize());
                if copied != op.size || actual != op.sha256 {
                    return Err(Fault::new(
                        "FILE_CHANGED",
                        format!("local copy source {:?} hash mismatch", op.source_path),
                    ));
                }
                let mode = if op.mode == 0 { 0o644 } else { op.mode & 0o777 };
                dst.set_permissions(fs::Permissions::from_mode(mode))?;
                if let Some(o) = owner {
                    fchown(&dst, Some(o.uid), Some(o.gid))?;
                }
                staged_files.push(StagedFile { staged_path, dest_rel: rel });
                files_copied_local += 1;
            }
            "assemble_chunks" => {
                let staged_path = files_dir.join(format!("f-{idx}"));
                let mut dst = OpenOptions::new().create_new(true).write(true).open(&staged_path)?;
                let mut whole_hasher = Sha256::new();
                let mut total_written = 0u64;
                let mut buf = vec![0u8; CDC_MAX_CHUNK];

                for chunk in &op.chunks {
                    let csize = chunk.size as usize;
                    match chunk.source.as_str() {
                        "remote" => {
                            let src_rel = validate_rel_path(&chunk.source_path)?;
                            let (mut src, smeta) = open_regular_pinned(root, &src_rel, root_dev)?;
                            if chunk.offset.saturating_add(csize as u64) > smeta.size() {
                                return Err(Fault::new("FILE_CHANGED", "reused remote chunk out of range"));
                            }
                            src.seek(SeekFrom::Start(chunk.offset))?;
                            src.read_exact(&mut buf[..csize])?;
                            let ch = format!("{:x}", Sha256::digest(&buf[..csize]));
                            if ch != chunk.sha256 {
                                return Err(Fault::new(
                                    "FILE_CHANGED",
                                    format!("reused remote chunk in {:?} changed concurrently", chunk.source_path),
                                ));
                            }
                            chunks_reused += 1;
                        }
                        "stream" => {
                            let bp = blobs_dir.join(&chunk.sha256);
                            let mut bf = File::open(&bp).map_err(|_| {
                                Fault::new("FILE_DIGEST_MISMATCH", format!("missing streamed chunk {}", chunk.sha256))
                            })?;
                            bf.read_exact(&mut buf[..csize])?;
                            chunks_streamed += 1;
                        }
                        other => return Err(invalid(format!("unknown chunk source {other:?}"))),
                    }
                    dst.write_all(&buf[..csize])?;
                    whole_hasher.update(&buf[..csize]);
                    total_written += csize as u64;
                }
                let actual = format!("{:x}", whole_hasher.finalize());
                if total_written != op.size || actual != op.sha256 {
                    return Err(Fault::new(
                        "FILE_DIGEST_MISMATCH",
                        format!("assembled file {:?} failed full SHA-256 verification", op.path),
                    ));
                }
                let mode = if op.mode == 0 { 0o644 } else { op.mode & 0o777 };
                dst.set_permissions(fs::Permissions::from_mode(mode))?;
                if let Some(o) = owner {
                    fchown(&dst, Some(o.uid), Some(o.gid))?;
                }
                staged_files.push(StagedFile { staged_path, dest_rel: rel });
                files_written += 1;
            }
            _ => unreachable!("pre-validated"),
        }
    }

    // Phase B (Transition): atomically apply verified changes within root (no symlink traversal).
    deletes.sort_by(|a, b| b.components().count().cmp(&a.components().count()).then_with(|| b.cmp(a)));
    let mut deleted = 0usize;
    for rel in &deletes {
        ensure_no_symlink_components(root, rel, root_dev, true)?;
        let full = root.join(rel);
        if fs::symlink_metadata(&full).is_ok() {
            safe_remove_entry(&full, root_dev, 0)?;
            deleted += 1;
        }
    }

    mkdirs.sort_by(|a, b| a.0.components().count().cmp(&b.0.components().count()).then_with(|| a.0.cmp(&b.0)));
    let mut dirs_created = 0usize;
    for (rel, mode) in &mkdirs {
        ensure_no_symlink_components(root, rel, root_dev, true)?;
        let full = root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.dev() != root_dev {
                return Err(Fault::new("FILE_CROSS_DEVICE", "target crosses mount boundary"));
            }
            if meta.file_type().is_symlink() || !meta.is_dir() {
                fs::remove_file(&full)?;
            }
        }
        if fs::symlink_metadata(&full).is_err() {
            ensure_dir_owned(&full, owner, *mode)?;
            dirs_created += 1;
        }
    }

    for sf in staged_files {
        if let Some(parent_rel) = sf.dest_rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_no_symlink_components(root, parent_rel, root_dev, true)?;
            ensure_dir_owned(&root.join(parent_rel), owner, 0o755)?;
        }
        ensure_no_symlink_components(root, &sf.dest_rel, root_dev, true)?;
        let full = root.join(&sf.dest_rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.is_dir() {
                safe_remove_entry(&full, root_dev, 0)?;
            }
        }
        fs::rename(&sf.staged_path, &full)?;
    }

    let mut symlinks_written = 0usize;
    for (idx, (rel, target)) in symlinks.iter().enumerate() {
        if let Some(parent_rel) = rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_no_symlink_components(root, parent_rel, root_dev, true)?;
            ensure_dir_owned(&root.join(parent_rel), owner, 0o755)?;
        }
        ensure_no_symlink_components(root, rel, root_dev, true)?;
        let full = root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.is_dir() {
                safe_remove_entry(&full, root_dev, 0)?;
            }
        }
        let tmp_link = files_dir.join(format!("l-{idx}"));
        symlink(target, &tmp_link)?;
        if let Some(o) = owner {
            lchown(&tmp_link, Some(o.uid), Some(o.gid))?;
        }
        fs::rename(&tmp_link, &full)?;
        symlinks_written += 1;
    }

    for (rel, mode) in &chmods {
        ensure_no_symlink_components(root, rel, root_dev, false)?;
        let full = root.join(rel);
        let meta = fs::symlink_metadata(&full)?;
        if meta.is_file() && meta.nlink() == 1 {
            fs::set_permissions(&full, fs::Permissions::from_mode(*mode))?;
        }
    }

    drop(stage);

    Ok(reply(ApplyReceipt {
        root: root.to_string_lossy().into_owned(),
        applied_ops: plan.ops.len(),
        files_written,
        files_copied_local,
        chunks_reused,
        chunks_streamed,
        dirs_created,
        symlinks_written,
        deleted,
        bytes_received,
        stream_sha256,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn fastcdc_boundaries_survive_prefix_insertion() {
        let mut base = vec![0u8; 700 * 1024];
        let mut s: u64 = 0x123456789abcdef0;
        for b in &mut base {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (s >> 33) as u8;
        }
        let dir = tempfile::tempdir().unwrap();
        let dev = fs::symlink_metadata(dir.path()).unwrap().dev();
        let p1 = dir.path().join("a.bin");
        let p2 = dir.path().join("b.bin");
        fs::write(&p1, &base).unwrap();
        let mut modified = b"INSERTED_HEADER_BYTES_12345".to_vec();
        modified.extend_from_slice(&base);
        fs::write(&p2, &modified).unwrap();

        let (_, c1) = hash_file_with_cdc(&p1, dir.path(), Path::new("a.bin"), base.len() as u64, dev).unwrap();
        let (_, c2) = hash_file_with_cdc(&p2, dir.path(), Path::new("b.bin"), modified.len() as u64, dev).unwrap();
        assert!(c1.len() >= 4, "expected >=4 chunks, got {}", c1.len());
        let set1: HashSet<_> = c1.iter().map(|c| c.sha256.as_str()).collect();
        let shared = c2.iter().filter(|c| set1.contains(c.sha256.as_str())).count();
        assert!(shared >= c1.len() - 2, "expected almost all chunks reused after prefix insert: shared={shared}/{}", c1.len());
    }

    #[test]
    fn protocol_deserializes_go_omitted_default_fields() {
        // Simulates Go JSON when all=false, include_git=false, or blobs=[] are omitted.
        let scan_json = r#"{"operation":"handoff_scan","path":"L2hvbWUvcG9jay93b3Jrc3BhY2UvYXBw"}"#;
        let parsed: smolvm_protocol::system_files_v2::Request = serde_json::from_str(scan_json).unwrap();
        assert!(matches!(
            parsed,
            smolvm_protocol::system_files_v2::Request::HandoffScan { include_git: false, all: false, .. }
        ));
        let fetch_json = r#"{"operation":"handoff_fetch","path":"L2hvbWUvcG9jay93b3Jrc3BhY2UvYXBw"}"#;
        let parsed_fetch: smolvm_protocol::system_files_v2::Request = serde_json::from_str(fetch_json).unwrap();
        assert!(matches!(
            parsed_fetch,
            smolvm_protocol::system_files_v2::Request::HandoffFetch { blobs, .. } if blobs.is_empty()
        ));
    }

    #[test]
    fn rejects_symlink_chain_escape_and_oversized_chunk_and_trailing_bytes() {
        let mut links = HashMap::new();
        links.insert("a/b".to_owned(), "..".to_owned());
        links.insert("a/escape".to_owned(), "b/../..".to_owned());
        assert!(validate_symlink_chains(&links).is_err());

        let (_peer, agent) = UnixStream::pair().unwrap();
        let fd = agent.as_raw_fd();
        let ws = tempfile::tempdir().unwrap();
        // Trailing bytes after STREAM_END must be rejected before applying.
        let plan = ApplyPlan {
            root: ws.path().to_string_lossy().into_owned(),
            owner: String::new(),
            create_parents: false,
            ops: Vec::new(),
        };
        let mut raw = Vec::new();
        raw.extend_from_slice(&STREAM_MAGIC);
        {
            let mut gz = GzEncoder::new(&mut raw, Compression::fast());
            write_frame(&mut gz, TAG_PLAN_JSON, &serde_json::to_vec(&plan).unwrap()).unwrap();
            write_frame(&mut gz, TAG_STREAM_END, &[]).unwrap();
            gz.write_all(b"TRAILING").unwrap();
            gz.finish().unwrap();
        }
        let sha = format!("{:x}", Sha256::digest(&raw));
        let mut tmp = tempfile::tempfile().unwrap();
        tmp.write_all(&raw).unwrap();
        assert!(apply_stream(ws.path(), tmp, raw.len() as u64, sha, "", fd).is_err());
    }

    #[test]
    fn scan_respects_gitignore_hard_excludes_and_apply_reassembles_fastcdc_chunks() {
        let (_peer, agent) = UnixStream::pair().unwrap();
        let fd = agent.as_raw_fd();
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join(".gitignore"), "*.log\nignored_dir/\n!secret.env\n").unwrap();
        fs::write(ws.path().join("keep.txt"), b"hello").unwrap();
        fs::write(ws.path().join("secret.env"), b"TOP=SECRET").unwrap();
        fs::write(ws.path().join("skip.log"), b"noise").unwrap();
        fs::create_dir(ws.path().join("ignored_dir")).unwrap();
        fs::write(ws.path().join("ignored_dir/x.txt"), b"secret").unwrap();
        fs::create_dir(ws.path().join("node_modules")).unwrap();
        fs::write(ws.path().join("node_modules/pkg.js"), b"dep").unwrap();

        let mut big = vec![0u8; 400 * 1024];
        for (i, b) in big.iter_mut().enumerate() {
            *b = ((i * 31 + 17) & 0xff) as u8;
        }
        fs::write(ws.path().join("big.bin"), &big).unwrap();

        let snap = scan_workspace(ws.path(), true, false, &["secret.env".to_owned()], fd).unwrap();
        let paths: Vec<_> = snap.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"keep.txt"));
        assert!(paths.contains(&"big.bin"));
        assert!(!paths.contains(&"secret.env"), "explicit --exclude must win over .gitignore negation");
        assert!(!paths.contains(&"skip.log"));
        assert!(!paths.contains(&"ignored_dir/x.txt"));
        assert!(!paths.contains(&"node_modules/pkg.js"));

        let big_entry = snap.entries.iter().find(|e| e.path == "big.bin").unwrap();
        assert!(big_entry.chunks.len() >= 2);

        let mut new_big = big.clone();
        let c0_len = big_entry.chunks[0].size as usize;
        new_big[0] ^= 0xff;
        let new_c0 = &new_big[..c0_len];
        let new_c0_sha = format!("{:x}", Sha256::digest(new_c0));
        let new_big_sha = format!("{:x}", Sha256::digest(&new_big));
        let keep_sha = format!("{:x}", Sha256::digest(b"hello"));

        let mut assemble_chunks = vec![AssembleChunk {
            source: "stream".to_owned(),
            source_path: String::new(),
            offset: 0,
            size: c0_len as u32,
            sha256: new_c0_sha.clone(),
        }];
        for c in big_entry.chunks.iter().skip(1) {
            assemble_chunks.push(AssembleChunk {
                source: "remote".to_owned(),
                source_path: "big.bin".to_owned(),
                offset: c.offset,
                size: c.size,
                sha256: c.sha256.clone(),
            });
        }

        let plan = ApplyPlan {
            root: ws.path().to_string_lossy().into_owned(),
            owner: String::new(),
            create_parents: false,
            ops: vec![
                ApplyOp {
                    op: "assemble_chunks".to_owned(),
                    path: "big.bin".to_owned(),
                    source_path: String::new(),
                    mode: 0o644,
                    size: new_big.len() as u64,
                    sha256: new_big_sha.clone(),
                    target: String::new(),
                    chunks: assemble_chunks,
                },
                ApplyOp {
                    op: "copy_local".to_owned(),
                    path: "copied.txt".to_owned(),
                    source_path: "keep.txt".to_owned(),
                    mode: 0o644,
                    size: 5,
                    sha256: keep_sha,
                    target: String::new(),
                    chunks: Vec::new(),
                },
            ],
        };

        let mut raw_stream = Vec::new();
        raw_stream.extend_from_slice(&STREAM_MAGIC);
        {
            let mut gz = GzEncoder::new(&mut raw_stream, Compression::fast());
            write_frame(&mut gz, TAG_PLAN_JSON, &serde_json::to_vec(&plan).unwrap()).unwrap();
            let mut blob_frame = decode_hex_32(&new_c0_sha).unwrap().to_vec();
            blob_frame.extend_from_slice(new_c0);
            write_frame(&mut gz, TAG_BLOB_CHUNK, &blob_frame).unwrap();
            write_frame(&mut gz, TAG_STREAM_END, &[]).unwrap();
            gz.finish().unwrap();
        }
        let stream_sha = format!("{:x}", Sha256::digest(&raw_stream));
        let mut tmp = tempfile::tempfile().unwrap();
        tmp.write_all(&raw_stream).unwrap();

        let resp = apply_stream(ws.path(), tmp, raw_stream.len() as u64, stream_sha, "", fd).unwrap();
        assert!(matches!(resp, AgentResponse::Ok { .. }));
        assert_eq!(fs::read(ws.path().join("big.bin")).unwrap(), new_big);
        assert_eq!(fs::read(ws.path().join("copied.txt")).unwrap(), b"hello");

        for entry in fs::read_dir(ws.path()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(".pock-stage-"), "leftover stage dir {name}");
        }
    }
}
