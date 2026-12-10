//! Non-Destructive, Anti-Overkill Stale Git & Disk Space Reclaimer.
//!
//! Principle: **"Lossless Compact by Default — Purge Only Provable 4-of-4 Stale Clones."**
//! - `ProtectedActiveOrDirty`: Active (`inactive_days < threshold`), dirty working tree,
//!   active stashes, unpushed commits, no remote, or protected workspace. Never deleted.
//! - `BloatedCompactable`: `.git` directory `>= min_compact_git_mb`. Eligible for lossless
//!   `git worktree prune` + `git gc --prune=30.days.ago` (`0` commits, branches, or files lost).
//! - `ProvableStaleClone4Of4`: Requires ALL 4 deterministic proofs simultaneously:
//!   (1) `inactive_days >= stale_days_threshold` (or `>= 7` inside `%TEMP%`),
//!   (2) `is_working_tree_clean == true` (`0` modified, `0` staged, `0` untracked),
//!   (3) `stash_count == 0`,
//!   (4) `remote_count > 0 && unpushed_commits == 0 && !is_protected_workspace`.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const MAX_SCAN_DEPTH: usize = 3;
const MAX_DIR_WALK_ENTRIES: usize = 40_000;
const SKIP_DIR_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "appdata",
    "$recycle.bin",
    "system volume information",
];
const HEAVY_ARTIFACT_DIRS: &[&str] = &["target", "node_modules", ".next", "dist"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitRepoTier {
    ProtectedActiveOrDirty,
    BloatedCompactable,
    ProvableStaleClone4Of4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitRepoProbe {
    pub path: String,
    pub git_dir_mb: f64,
    pub heavy_artifacts_mb: f64,
    pub inactive_days: u64,
    pub effective_stale_threshold_days: u64,
    pub is_working_tree_clean: bool,
    pub stash_count: usize,
    pub remote_count: usize,
    pub unpushed_commits: usize,
    pub is_protected_workspace: bool,
    pub can_lossless_compact: bool,
    pub tier: GitRepoTier,
    pub proof_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitDiskScanReport {
    pub ok: bool,
    pub scanned_roots: Vec<String>,
    pub stale_days_threshold: u64,
    pub min_compact_git_mb: f64,
    pub total_repos: usize,
    pub total_git_dir_mb: f64,
    pub total_heavy_artifacts_mb: f64,
    pub compactable_count: usize,
    pub stale_clone_count: usize,
    pub stale_reclaimable_mb: f64,
    pub repos: Vec<GitRepoProbe>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCompactReceipt {
    pub path: String,
    pub before_mb: f64,
    pub after_mb: f64,
    pub freed_mb: f64,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCompactReport {
    pub ok: bool,
    pub scanned_repos: usize,
    pub compacted_count: usize,
    pub total_freed_mb: f64,
    pub receipts: Vec<GitCompactReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitPurgeReceipt {
    pub path: String,
    pub freed_mb: f64,
    pub dry_run: bool,
    pub purged: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitPurgeReport {
    pub ok: bool,
    pub dry_run: bool,
    pub stale_days_threshold: u64,
    pub candidate_count: usize,
    pub purged_count: usize,
    pub total_freed_mb: f64,
    pub purged_repos: Vec<GitPurgeReceipt>,
}

fn round1(v: f64) -> f64 {
    let r = (v * 10.0).round() / 10.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalize_path_key(p: &Path) -> String {
    let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    resolved.to_string_lossy().to_ascii_lowercase()
}

/// Returns existing common developer root directories, deduplicated cleanly.
pub fn default_git_scan_roots() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from(r"D:\Projects")];

    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(profile);
        candidates.push(base.join("Projects"));
        candidates.push(base.join("source").join("repos"));
        candidates.push(base.join("repos"));
    }

    candidates.push(std::env::temp_dir());

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in candidates {
        if dir.is_dir() {
            let key = normalize_path_key(&dir);
            if seen.insert(key) {
                out.push(dir);
            }
        }
    }
    out
}

fn run_git(repo: &Path, args: &[&str]) -> Option<std::process::Output> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo).args(args);
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output().ok()
}

fn dir_size_bytes_bounded(root: &Path, max_entries: usize) -> u64 {
    if !root.exists() {
        return 0;
    }
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if visited >= max_entries {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited > max_entries {
                break;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() && !meta.file_type().is_symlink() {
                stack.push(entry.path());
            }
        }
    }
    total
}

fn bytes_to_mb(bytes: u64) -> f64 {
    round1(bytes as f64 / (1024.0 * 1024.0))
}

fn is_inside_temp(path: &Path) -> bool {
    let temp_key = normalize_path_key(&std::env::temp_dir());
    let path_key = normalize_path_key(path);
    path_key.starts_with(&temp_key)
}

fn has_child_git_repo(repo: &Path) -> bool {
    let Ok(rd) = fs::read_dir(repo) else {
        return false;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == ".git" || SKIP_DIR_NAMES.iter().any(|s| *s == name) {
            continue;
        }
        if p.is_dir() && p.join(".git").is_dir() {
            return true;
        }
    }
    false
}

fn is_protected_workspace_path(repo: &Path) -> bool {
    if let Ok(cwd) = std::env::current_dir() {
        let cwd_key = normalize_path_key(&cwd);
        let repo_key = normalize_path_key(repo);
        if cwd_key == repo_key
            || cwd_key.starts_with(&format!("{repo_key}\\"))
            || cwd_key.starts_with(&format!("{repo_key}/"))
        {
            return true;
        }
    }
    // Protect active BSL Studio workspace markers and any parent folder containing child git repos
    if repo.join(".brain").join("session.json").is_file() || has_child_git_repo(repo) {
        return true;
    }
    false
}

fn discover_git_repos_under(
    root: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
) {
    if depth > max_depth || !root.is_dir() {
        return;
    }
    if root.join(".git").is_dir() {
        let key = normalize_path_key(root);
        if seen.insert(key) {
            out.push(root.to_path_buf());
        }
        // Only stop descending once we are inside a discovered child repo (depth >= 1);
        // at depth == 0 (e.g. D:\Projects having an accidental stray .git), keep scanning child folders!
        if depth >= 1 {
            return;
        }
    }
    if depth >= max_depth {
        return;
    }
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if SKIP_DIR_NAMES.iter().any(|skip| *skip == name_lower) {
            continue;
        }
        discover_git_repos_under(&entry.path(), depth + 1, max_depth, out, seen);
    }
}

fn probe_git_repository(
    repo: &Path,
    stale_days_threshold: u64,
    min_compact_git_mb: f64,
) -> GitRepoProbe {
    let git_dir = repo.join(".git");
    let git_dir_mb = bytes_to_mb(dir_size_bytes_bounded(&git_dir, MAX_DIR_WALK_ENTRIES));

    let mut heavy_bytes = 0u64;
    for art in HEAVY_ARTIFACT_DIRS {
        let art_path = repo.join(art);
        if art_path.is_dir() {
            heavy_bytes = heavy_bytes.saturating_add(dir_size_bytes_bounded(&art_path, MAX_DIR_WALK_ENTRIES));
        }
    }
    let heavy_artifacts_mb = bytes_to_mb(heavy_bytes);

    let now_secs = now_unix_secs();
    let last_commit_secs = run_git(repo, &["log", "-1", "--format=%ct"])
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
        .or_else(|| {
            fs::metadata(&git_dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
        })
        .unwrap_or(now_secs);

    let inactive_days = now_secs.saturating_sub(last_commit_secs) / 86_400;

    let is_working_tree_clean = run_git(repo, &["status", "--porcelain"])
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);

    let stash_count = run_git(repo, &["stash", "list"])
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count()
        })
        .unwrap_or(1);

    let remote_count = run_git(repo, &["remote"])
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count()
        })
        .unwrap_or(0);

    let unpushed_commits = if remote_count > 0 {
        run_git(repo, &["log", "HEAD", "--branches", "--not", "--remotes", "--oneline"])
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count()
            })
            .unwrap_or(1)
    } else {
        0
    };

    let is_protected_workspace = is_protected_workspace_path(repo);
    let effective_stale_threshold_days = if is_inside_temp(repo) {
        stale_days_threshold.min(7)
    } else {
        stale_days_threshold
    };

    let can_lossless_compact = git_dir_mb >= min_compact_git_mb;

    let proof_1_stale = inactive_days >= effective_stale_threshold_days;
    let proof_2_clean = is_working_tree_clean;
    let proof_3_no_stash = stash_count == 0;
    let proof_4_backed_up = remote_count > 0 && unpushed_commits == 0 && !is_protected_workspace;

    let (tier, proof_summary) = if proof_1_stale && proof_2_clean && proof_3_no_stash && proof_4_backed_up {
        (
            GitRepoTier::ProvableStaleClone4Of4,
            format!(
                "4_of_4_verified:inactive={}d>={}d+clean+0_stash+pushed_to_{}_remote(s)",
                inactive_days, effective_stale_threshold_days, remote_count
            ),
        )
    } else {
        let mut reasons = Vec::new();
        if !proof_1_stale {
            reasons.push(format!("active({}d<{}d)", inactive_days, effective_stale_threshold_days));
        }
        if !proof_2_clean {
            reasons.push("dirty_tree".to_string());
        }
        if !proof_3_no_stash {
            reasons.push(format!("stashes={stash_count}"));
        }
        if remote_count == 0 {
            reasons.push("no_remote".to_string());
        } else if unpushed_commits > 0 {
            reasons.push(format!("unpushed={unpushed_commits}"));
        }
        if is_protected_workspace {
            reasons.push("protected_workspace".to_string());
        }
        if can_lossless_compact {
            (
                GitRepoTier::BloatedCompactable,
                format!("compactable_git_dir({:.1}MB);protected:{}", git_dir_mb, reasons.join("+")),
            )
        } else {
            (
                GitRepoTier::ProtectedActiveOrDirty,
                format!("protected:{}", reasons.join("+")),
            )
        }
    };

    GitRepoProbe {
        path: repo.to_string_lossy().into_owned(),
        git_dir_mb,
        heavy_artifacts_mb,
        inactive_days,
        effective_stale_threshold_days,
        is_working_tree_clean,
        stash_count,
        remote_count,
        unpushed_commits,
        is_protected_workspace,
        can_lossless_compact,
        tier,
        proof_summary,
    }
}

/// Scans all Git repositories under `roots` and classifies them using the 3-Tier Anti-Overkill model.
pub fn scan_git_repositories(
    roots: &[PathBuf],
    stale_days_threshold: u64,
    min_compact_git_mb: f64,
) -> GitDiskScanReport {
    let mut repo_paths = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        let max_depth = if is_inside_temp(root) { 1 } else { MAX_SCAN_DEPTH };
        discover_git_repos_under(root, 0, max_depth, &mut repo_paths, &mut seen);
    }

    let worker_count = repo_paths.len().clamp(1, 8);
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(Vec::with_capacity(repo_paths.len()));
    let paths_ref = &repo_paths;

    std::thread::scope(|s| {
        for _ in 0..worker_count {
            let idx_ref = &next_idx;
            let res_ref = &results;
            s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= paths_ref.len() {
                        break;
                    }
                    local.push(probe_git_repository(
                        &paths_ref[i],
                        stale_days_threshold,
                        min_compact_git_mb,
                    ));
                }
                if !local.is_empty() {
                    if let Ok(mut guard) = res_ref.lock() {
                        guard.extend(local);
                    }
                }
            });
        }
    });

    let mut repos: Vec<GitRepoProbe> = results.into_inner().unwrap_or_default();

    repos.sort_by(|a, b| {
        let a_total = a.git_dir_mb + a.heavy_artifacts_mb;
        let b_total = b.git_dir_mb + b.heavy_artifacts_mb;
        b_total
            .partial_cmp(&a_total)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let total_git_dir_mb = round1(repos.iter().map(|r| r.git_dir_mb).sum());
    let total_heavy_artifacts_mb = round1(repos.iter().map(|r| r.heavy_artifacts_mb).sum());
    let compactable_count = repos.iter().filter(|r| r.can_lossless_compact).count();
    let stale_clone_count = repos
        .iter()
        .filter(|r| r.tier == GitRepoTier::ProvableStaleClone4Of4)
        .count();
    let stale_reclaimable_mb = round1(
        repos
            .iter()
            .filter(|r| r.tier == GitRepoTier::ProvableStaleClone4Of4)
            .map(|r| r.git_dir_mb + r.heavy_artifacts_mb)
            .sum(),
    );

    GitDiskScanReport {
        ok: true,
        scanned_roots: roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect(),
        stale_days_threshold,
        min_compact_git_mb,
        total_repos: repos.len(),
        total_git_dir_mb,
        total_heavy_artifacts_mb,
        compactable_count,
        stale_clone_count,
        stale_reclaimable_mb,
        repos,
    }
}

/// Runs lossless `git worktree prune` + `git gc --prune=30.days.ago --quiet` on repositories
/// whose `.git` directory is `>= min_compact_git_mb`. Zero commits, branches, or files are deleted.
pub fn compact_git_repositories(roots: &[PathBuf], min_compact_git_mb: f64) -> GitCompactReport {
    let scan = scan_git_repositories(roots, 60, min_compact_git_mb);
    let mut receipts = Vec::new();
    let mut total_freed_mb = 0.0f64;

    for repo in &scan.repos {
        if !repo.can_lossless_compact {
            continue;
        }
        let repo_path = PathBuf::from(&repo.path);
        let git_dir = repo_path.join(".git");
        let before_mb = bytes_to_mb(dir_size_bytes_bounded(&git_dir, MAX_DIR_WALK_ENTRIES));

        let _ = run_git(&repo_path, &["worktree", "prune"]);
        let gc_ok = run_git(&repo_path, &["gc", "--prune=30.days.ago", "--quiet"])
            .map(|o| o.status.success())
            .unwrap_or(false);

        let after_mb = bytes_to_mb(dir_size_bytes_bounded(&git_dir, MAX_DIR_WALK_ENTRIES));
        let freed_mb = round1((before_mb - after_mb).max(0.0));
        total_freed_mb += freed_mb;

        receipts.push(GitCompactReceipt {
            path: repo.path.clone(),
            before_mb,
            after_mb,
            freed_mb,
            ok: gc_ok,
        });
    }

    GitCompactReport {
        ok: true,
        scanned_repos: scan.total_repos,
        compacted_count: receipts.len(),
        total_freed_mb: round1(total_freed_mb),
        receipts,
    }
}

fn clear_readonly_recursive(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        if meta.is_dir() {
            if let Ok(rd) = fs::read_dir(path) {
                for entry in rd.flatten() {
                    clear_readonly_recursive(&entry.path());
                }
            }
        }
    }
}

fn remove_dir_all_clearing_readonly(path: &Path) -> std::io::Result<()> {
    clear_readonly_recursive(path);
    fs::remove_dir_all(path)
}

/// Re-verifies all 4 deterministic proofs right before deleting any `ProvableStaleClone4Of4`.
/// Never deletes any repository that fails even 1 of the 4 proofs.
pub fn purge_stale_git_clones(
    roots: &[PathBuf],
    stale_days_threshold: u64,
    dry_run: bool,
) -> GitPurgeReport {
    let scan = scan_git_repositories(roots, stale_days_threshold, 50.0);
    let mut receipts = Vec::new();
    let mut total_freed_mb = 0.0f64;
    let mut purged_count = 0usize;

    for candidate in &scan.repos {
        if candidate.tier != GitRepoTier::ProvableStaleClone4Of4 {
            continue;
        }
        let repo_path = PathBuf::from(&candidate.path);

        // Re-verify 4-of-4 proofs right before any destructive action
        let recheck = probe_git_repository(&repo_path, stale_days_threshold, 50.0);
        if recheck.tier != GitRepoTier::ProvableStaleClone4Of4 {
            receipts.push(GitPurgeReceipt {
                path: candidate.path.clone(),
                freed_mb: 0.0,
                dry_run,
                purged: false,
                reason: format!("aborted_recheck_failed:{}", recheck.proof_summary),
            });
            continue;
        }

        let repo_size_mb = bytes_to_mb(dir_size_bytes_bounded(&repo_path, MAX_DIR_WALK_ENTRIES * 2));
        if dry_run {
            receipts.push(GitPurgeReceipt {
                path: candidate.path.clone(),
                freed_mb: repo_size_mb,
                dry_run: true,
                purged: false,
                reason: recheck.proof_summary,
            });
            total_freed_mb += repo_size_mb;
        } else {
            match remove_dir_all_clearing_readonly(&repo_path) {
                Ok(()) => {
                    purged_count += 1;
                    total_freed_mb += repo_size_mb;
                    receipts.push(GitPurgeReceipt {
                        path: candidate.path.clone(),
                        freed_mb: repo_size_mb,
                        dry_run: false,
                        purged: true,
                        reason: recheck.proof_summary,
                    });
                }
                Err(e) => {
                    receipts.push(GitPurgeReceipt {
                        path: candidate.path.clone(),
                        freed_mb: 0.0,
                        dry_run: false,
                        purged: false,
                        reason: format!("remove_failed:{e}"),
                    });
                }
            }
        }
    }

    GitPurgeReport {
        ok: true,
        dry_run,
        stale_days_threshold,
        candidate_count: receipts.len(),
        purged_count,
        total_freed_mb: round1(total_freed_mb),
        purged_repos: receipts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_temp_test_root(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "win_gov_git_cleaner_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = remove_dir_all_clearing_readonly(&dir);
        fs::create_dir_all(&dir).expect("create temp test root");
        dir
    }

    fn git_with_date(repo: &Path, args: &[&str], unix_ts: u64) {
        let ts = format!("{unix_ts} +0000");
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "BSL Test")
            .env("GIT_AUTHOR_EMAIL", "test@bsl.local")
            .env("GIT_COMMITTER_NAME", "BSL Test")
            .env("GIT_COMMITTER_EMAIL", "test@bsl.local")
            .env("GIT_AUTHOR_DATE", &ts)
            .env("GIT_COMMITTER_DATE", &ts);
        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let out = cmd.output().expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_pushed_old_repo(root: &Path, name: &str, days_old: u64) -> PathBuf {
        let bare = root.join(format!("{name}-remote.git"));
        fs::create_dir_all(&bare).unwrap();
        git_with_date(&bare, &["init", "--bare"], now_unix_secs());

        let repo = root.join(name);
        fs::create_dir_all(&repo).unwrap();
        let old_ts = now_unix_secs().saturating_sub(days_old * 86_400);
        git_with_date(&repo, &["init"], old_ts);
        fs::write(repo.join("README.md"), "hello\n").unwrap();
        git_with_date(&repo, &["add", "README.md"], old_ts);
        git_with_date(&repo, &["commit", "-m", "initial old commit"], old_ts);
        git_with_date(
            &repo,
            &["remote", "add", "origin", bare.to_string_lossy().as_ref()],
            old_ts,
        );
        git_with_date(&repo, &["push", "-u", "origin", "HEAD"], old_ts);
        repo
    }

    #[test]
    fn dirty_or_untracked_repo_is_never_classified_as_stale_clone() {
        let root = make_temp_test_root("dirty");
        let repo = init_pushed_old_repo(&root, "old-dirty", 365);

        // Add untracked file
        fs::write(repo.join("WIP.txt"), "uncommitted work").unwrap();
        let probe = probe_git_repository(&repo, 60, 50.0);
        assert!(!probe.is_working_tree_clean);
        assert_ne!(probe.tier, GitRepoTier::ProvableStaleClone4Of4);

        // Remove untracked file, modify tracked file
        fs::remove_file(repo.join("WIP.txt")).unwrap();
        fs::write(repo.join("README.md"), "modified content\n").unwrap();
        let probe2 = probe_git_repository(&repo, 60, 50.0);
        assert!(!probe2.is_working_tree_clean);
        assert_ne!(probe2.tier, GitRepoTier::ProvableStaleClone4Of4);

        let _ = remove_dir_all_clearing_readonly(&root);
    }

    #[test]
    fn unpushed_or_no_remote_repo_is_never_classified_as_stale_clone() {
        let root = make_temp_test_root("unpushed");

        // Case A: clean & 365 days old, but NO remote
        let no_remote = root.join("no-remote");
        fs::create_dir_all(&no_remote).unwrap();
        let old_ts = now_unix_secs().saturating_sub(365 * 86_400);
        git_with_date(&no_remote, &["init"], old_ts);
        fs::write(no_remote.join("a.txt"), "local only").unwrap();
        git_with_date(&no_remote, &["add", "a.txt"], old_ts);
        git_with_date(&no_remote, &["commit", "-m", "local only"], old_ts);

        let probe_no_remote = probe_git_repository(&no_remote, 60, 50.0);
        assert!(probe_no_remote.is_working_tree_clean);
        assert_eq!(probe_no_remote.remote_count, 0);
        assert_ne!(probe_no_remote.tier, GitRepoTier::ProvableStaleClone4Of4);

        // Case B: has remote, clean & 365 days old, but has 1 unpushed local commit
        let unpushed = init_pushed_old_repo(&root, "has-unpushed", 365);
        fs::write(unpushed.join("local.txt"), "unpushed").unwrap();
        git_with_date(&unpushed, &["add", "local.txt"], old_ts);
        git_with_date(&unpushed, &["commit", "-m", "unpushed commit"], old_ts);

        let probe_unpushed = probe_git_repository(&unpushed, 60, 50.0);
        assert!(probe_unpushed.is_working_tree_clean);
        assert_eq!(probe_unpushed.remote_count, 1);
        assert_eq!(probe_unpushed.unpushed_commits, 1);
        assert_ne!(probe_unpushed.tier, GitRepoTier::ProvableStaleClone4Of4);

        let _ = remove_dir_all_clearing_readonly(&root);
    }

    #[test]
    fn clean_pushed_stale_clone_passes_4_of_4_and_respects_dry_run() {
        let root = make_temp_test_root("stale_purge");
        let repo = init_pushed_old_repo(&root, "clean-pushed-stale", 90);

        let scan = scan_git_repositories(&[root.clone()], 60, 50.0);
        let found = scan
            .repos
            .iter()
            .find(|r| r.path.ends_with("clean-pushed-stale"))
            .expect("repo should be discovered");
        assert_eq!(found.tier, GitRepoTier::ProvableStaleClone4Of4);
        assert!(found.inactive_days >= 89);
        assert!(found.is_working_tree_clean);
        assert_eq!(found.stash_count, 0);
        assert_eq!(found.remote_count, 1);
        assert_eq!(found.unpushed_commits, 0);

        // dry_run = true must NOT delete the repo
        let dry = purge_stale_git_clones(&[root.clone()], 60, true);
        assert_eq!(dry.candidate_count, 1);
        assert_eq!(dry.purged_count, 0);
        assert!(repo.is_dir(), "dry_run must keep repo intact");

        // dry_run = false reclaims the 4-of-4 verified stale clone
        let live = purge_stale_git_clones(&[root.clone()], 60, false);
        assert_eq!(live.candidate_count, 1);
        assert_eq!(live.purged_count, 1);
        assert!(!repo.exists(), "stale clone should be reclaimed");

        let _ = remove_dir_all_clearing_readonly(&root);
    }
}
