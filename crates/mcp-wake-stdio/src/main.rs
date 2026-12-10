//! `mcp-wake-stdio` — Native Rust MCP Stdio Lazy-Wake Proxy (`< 2 MB` RAM vs `~50 MB` Node.js V8).
//!
//! Drop-in binary replacement for interpreted `mcp-wake-stdio.mjs` wrappers:
//! - Answers `initialize`, `ping`, `tools/list`, `resources/list`, and `prompts/list` locally in `< 50 µs`
//!   from `mcp-schema-manifest.json` (with automatic `mtime` hot-reload) without waking any backend engine.
//! - Forwards `tools/call` over HTTP/1.1 to the shared MCP WakeHub (`127.0.0.1:6975` by default) with
//!   Bearer token handshake, worktree isolation headers, chunked/Content-Length HTTP decoding, and
//!   atomic lockfile cold-boot recovery.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn server_alias(raw: &str) -> String {
    match raw {
        "search" | "search-protocol" | "search-spine" => "bsl-search-mcp".to_string(),
        "brain-cognitive-mcp" | "brain-core" => "bsl-brain-cognitive-mcp".to_string(),
        "fel-mcp" => "bsl-fel-mcp".to_string(),
        "code-atlas-mcp" => "bsl-code-atlas-mcp".to_string(),
        "doc-radar-mcp" => "bsl-doc-radar-mcp".to_string(),
        "oss-scout-mcp" => "bsl-oss-scout-mcp".to_string(),
        "context-engine-mcp" => "bsl-context-engine-mcp".to_string(),
        "quality-loop-mcp" => "bsl-quality-loop-mcp".to_string(),
        "adversarial-crucible-mcp" => "bsl-adversarial-crucible-mcp".to_string(),
        "gateway-guard" | "gateway-guard-mcp" => "bsl-gateway-guard-mcp".to_string(),
        "cloud-vault-mcp" => "bsl-cloud-vault-mcp".to_string(),
        "cinema-drama-3d-mcp" => "bsl-cinema-drama-3d-mcp".to_string(),
        "creative-writing-mcp" => "bsl-creative-writing-mcp".to_string(),
        "game-studio-mcp" => "bsl-game-studio-mcp".to_string(),
        "music-studio-mcp" => "bsl-music-studio-mcp".to_string(),
        "post-production-mcp" => "bsl-post-production-mcp".to_string(),
        "visual-brand-mcp" => "bsl-visual-brand-mcp".to_string(),
        "sovereign-ops-mcp" | "sovereign-ops" => "bsl-sovereign-ops-mcp".to_string(),
        other if other.starts_with("bsl-") => other.to_string(),
        other => format!("bsl-{other}"),
    }
}

fn canonical_to_wire_alias(server: &str, tool_name: &str) -> Option<&'static str> {
    match (server, tool_name) {
        ("bsl-adversarial-crucible-mcp", "crucible_anonymize_trade_secrets") => {
            Some("crucible_anonymize_secrets")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_self_attack_and_upgrade") => {
            Some("crucible_self_attack_upgrade")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_evaluate_loop_convergence") => {
            Some("crucible_eval_convergence")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_audit_monetization_feasibility") => {
            Some("crucible_audit_monetization")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_audit_trading_and_betting_edge") => {
            Some("crucible_audit_trading_edge")
        }
        ("bsl-post-production-mcp", "postprod_deconstruct_05s_micro_motion") => {
            Some("postprod_deconstruct_05s_motion")
        }
        ("bsl-post-production-mcp", "postprod_detect_subframe_micro_glitches") => {
            Some("postprod_detect_subframe_glitches")
        }
        ("bsl-post-production-mcp", "postprod_arrange_hook_multitrack_sequence") => {
            Some("postprod_arrange_hook_multitrack")
        }
        _ => None,
    }
}

fn wire_to_canonical_alias(server: &str, wire_name: &str) -> Option<&'static str> {
    match (server, wire_name) {
        ("bsl-adversarial-crucible-mcp", "crucible_anonymize_secrets") => {
            Some("crucible_anonymize_trade_secrets")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_self_attack_upgrade") => {
            Some("crucible_self_attack_and_upgrade")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_eval_convergence") => {
            Some("crucible_evaluate_loop_convergence")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_audit_monetization") => {
            Some("crucible_audit_monetization_feasibility")
        }
        ("bsl-adversarial-crucible-mcp", "crucible_audit_trading_edge") => {
            Some("crucible_audit_trading_and_betting_edge")
        }
        ("bsl-post-production-mcp", "postprod_deconstruct_05s_motion") => {
            Some("postprod_deconstruct_05s_micro_motion")
        }
        ("bsl-post-production-mcp", "postprod_detect_subframe_glitches") => {
            Some("postprod_detect_subframe_micro_glitches")
        }
        ("bsl-post-production-mcp", "postprod_arrange_hook_multitrack") => {
            Some("postprod_arrange_hook_multitrack_sequence")
        }
        _ => None,
    }
}

fn resolve_manifest_path() -> PathBuf {
    if let Ok(p) = env::var("BSL_MCP_MANIFEST_PATH").or_else(|_| env::var("MCP_MANIFEST_PATH")) {
        let pb = PathBuf::from(p.trim());
        if pb.is_file() {
            return pb;
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local = dir.join("mcp-schema-manifest.json");
            if local.is_file() {
                return local;
            }
            // Walk up to workspace root if running inside packages/win-governor-rs/target/release
            let mut cur = Some(dir);
            while let Some(d) = cur {
                let candidate = d
                    .join("packages")
                    .join("studio-cli")
                    .join("src")
                    .join("mcp")
                    .join("mcp-schema-manifest.json");
                if candidate.is_file() {
                    return candidate;
                }
                cur = d.parent();
            }
        }
    }
    PathBuf::from("./mcp-schema-manifest.json")
}

fn resolve_workspace_root(manifest_path: &Path) -> PathBuf {
    if let Ok(wt) = env::var("MCP_WORKSPACE_ROOT") {
        let p = PathBuf::from(wt.trim());
        if p.is_dir() {
            return p;
        }
    }
    // `<root>/packages/studio-cli/src/mcp/mcp-schema-manifest.json` -> `<root>`
    let mut cur = manifest_path.parent();
    for _ in 0..4 {
        cur = cur.and_then(|p| p.parent());
    }
    cur.map(Path::to_path_buf)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

fn is_ide_binary_dir(cwd: &Path) -> bool {
    if cwd.join(".git").exists() || cwd.join("AGENTS.md").exists() {
        return false;
    }
    let s = cwd.to_string_lossy().to_ascii_lowercase();
    [
        "blacksand-code",
        "blacksand-studio",
        "antigravity",
        "anthropicclaude",
        "program files",
        "appdata",
    ]
    .iter()
    .any(|tok| s.contains(tok))
}

fn resolve_caller_worktree(default_root: &Path) -> String {
    let cwd = env::current_dir().unwrap_or_else(|_| default_root.to_path_buf());
    if !is_ide_binary_dir(&cwd) {
        return cwd.to_string_lossy().into_owned();
    }
    if let Ok(wt) = env::var("CONTEXT_ENGINE_WORKTREE") {
        let trimmed = wt.trim();
        if !trimmed.is_empty() && Path::new(trimmed).exists() {
            return trimmed.to_string();
        }
    }
    default_root.to_string_lossy().into_owned()
}

fn is_valid_token(tok: &str) -> bool {
    tok.len() >= 32 && tok.len() <= 4096 && !tok.chars().any(char::is_whitespace)
}

fn resolve_bearer_token(auth_state_dir: &Path, canonical_name: &str) -> Option<String> {
    if let Ok(env_tok) =
        env::var("BSL_MCP_WAKE_HUB_TOKEN").or_else(|_| env::var("MCP_WAKE_HUB_TOKEN"))
    {
        if is_valid_token(env_tok.trim()) {
            return Some(env_tok.trim().to_string());
        }
    }

    if let Ok(policy_path) = env::var("BSL_MCP_WAKE_HUB_POLICY_PATH") {
        if let Ok(raw) = fs::read_to_string(&policy_path) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(arr) = val.get("principals").and_then(Value::as_array) {
                    for p in arr {
                        let op = p.get("operator").and_then(Value::as_bool).unwrap_or(false);
                        let allows = p
                            .get("servers")
                            .and_then(Value::as_object)
                            .map(|m| m.contains_key(canonical_name))
                            .unwrap_or(false);
                        if !op && !allows {
                            continue;
                        }
                        if let Some(env_key) = p.get("tokenEnv").and_then(Value::as_str) {
                            if let Ok(v) = env::var(env_key) {
                                if is_valid_token(v.trim()) {
                                    return Some(v.trim().to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let hs_path = auth_state_dir.join("wake-hub-local-auth.json");
    if let Ok(raw) = fs::read_to_string(&hs_path) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(tok) = val.get("token").and_then(Value::as_str) {
                if is_valid_token(tok) {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

fn resolve_timeout_ms(canonical_name: &str, payload: &str) -> u64 {
    if canonical_name == "bsl-search-mcp" {
        if let Ok(val) = serde_json::from_str::<Value>(payload) {
            let tool = val
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if tool == "search_t5_start" || tool == "search_t5_result" {
                return 2_715_000;
            }
            if matches!(
                tool,
                "search_t3" | "search_deep" | "search_t4" | "search_tree" | "search_auto"
            ) {
                return 615_000;
            }
        }
        return 180_000;
    }
    120_000
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&raw[pos..pos + rel_crlf]);
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = (end + 2).min(raw.len());
    }
    out
}

fn http_post_local(
    port: u16,
    path: &str,
    headers: &[(&str, String)],
    body: &str,
    timeout_ms: u64,
) -> Result<(u16, String), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("connect 127.0.0.1:{port} failed: {e}"))?;
    let dur = Some(Duration::from_millis(timeout_ms));
    let _ = stream.set_read_timeout(dur);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        let clean_v: String = v.chars().filter(|&c| c != '\r' && c != '\n').collect();
        req.push_str(&format!("{k}: {clean_v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body.as_bytes()))
        .map_err(|e| format!("write failed: {e}"))?;

    let mut buf = Vec::with_capacity(8192);
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;

    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response".to_string());
    };
    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
    let body_bytes = &buf[hdr_end + 4..];

    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("HTTP/1.1 502");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let is_chunked = lines.any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let decoded = if is_chunked {
        decode_chunked_body(body_bytes)
    } else {
        body_bytes.to_vec()
    };

    Ok((status_code, String::from_utf8_lossy(&decoded).into_owned()))
}

struct ManifestCache {
    path: PathBuf,
    canonical_name: String,
    raw_name: String,
    last_mtime: Option<SystemTime>,
    server_entry: Option<Value>,
}

impl ManifestCache {
    fn refresh(&mut self) {
        let Ok(meta) = fs::metadata(&self.path) else {
            return;
        };
        let mtime = meta.modified().ok();
        if self.server_entry.is_some() && mtime == self.last_mtime {
            return;
        }
        if let Ok(raw) = fs::read_to_string(&self.path) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                let entry = parsed
                    .get("servers")
                    .and_then(|s| s.get(&self.canonical_name).or_else(|| s.get(&self.raw_name)))
                    .cloned();
                if entry.is_some() {
                    self.server_entry = entry;
                    self.last_mtime = mtime;
                }
            }
        }
    }
}

fn try_acquire_boot_lock(lock_path: &Path) -> bool {
    if let Some(p) = lock_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Ok(meta) = fs::metadata(lock_path) {
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| SystemTime::now().duration_since(m).ok())
            .map(|d| d > Duration::from_secs(10))
            .unwrap_or(true);
        if stale {
            let _ = fs::remove_file(lock_path);
        }
    }
    let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    else {
        return false;
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let _ = write!(f, r#"{{"pid":{},"ts":{}}}"#, std::process::id(), ts);
    true
}

fn release_boot_lock(lock_path: &Path) {
    if let Ok(raw) = fs::read_to_string(lock_path) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if v.get("pid").and_then(Value::as_u64) == Some(std::process::id() as u64) {
                let _ = fs::remove_file(lock_path);
            }
        }
    }
}

#[derive(Clone)]
struct HubBridgeContext {
    hub_port: u16,
    canonical_name: String,
    caller_worktree: String,
    caller_cwd: String,
    caller_pid: String,
    auth_state_dir: PathBuf,
    boot_lock_path: PathBuf,
    workspace_root: PathBuf,
    hub_script_path: PathBuf,
}

impl HubBridgeContext {
    fn post_to_hub(&self, payload: &str) -> Result<(u16, String), String> {
        let token = resolve_bearer_token(&self.auth_state_dir, &self.canonical_name);
        let mut headers = vec![
            ("X-BSL-Worktree", self.caller_worktree.clone()),
            ("X-BSL-Caller-Cwd", self.caller_cwd.clone()),
            ("X-BSL-Caller-Pid", self.caller_pid.clone()),
        ];
        if let Some(ref t) = token {
            headers.push(("Authorization", format!("Bearer {t}")));
        }
        let path = format!("/mcp/{}", self.canonical_name);
        let timeout_ms = resolve_timeout_ms(&self.canonical_name, payload);
        let first = http_post_local(self.hub_port, &path, &headers, payload, timeout_ms)?;
        if first.0 == 401 {
            let refreshed = resolve_bearer_token(&self.auth_state_dir, &self.canonical_name);
            if refreshed.is_some() && refreshed != token {
                let mut retry_headers = vec![
                    ("X-BSL-Worktree", self.caller_worktree.clone()),
                    ("X-BSL-Caller-Cwd", self.caller_cwd.clone()),
                    ("X-BSL-Caller-Pid", self.caller_pid.clone()),
                ];
                if let Some(t2) = refreshed {
                    retry_headers.push(("Authorization", format!("Bearer {t2}")));
                }
                return http_post_local(self.hub_port, &path, &retry_headers, payload, timeout_ms);
            }
        }
        Ok(first)
    }

    fn ensure_hub_and_post(&self, payload: &str) -> Result<(u16, String), String> {
        if let Ok(res) = self.post_to_hub(payload) {
            return Ok(res);
        }

        let acquired = try_acquire_boot_lock(&self.boot_lock_path);
        if acquired {
            let mut started_via_sandbox = false;
            if env::var("BSL_MCP_DISABLE_SANDBOX_AUTOSTART").unwrap_or_default() != "1" {
                let sb_body = r#"{"action":"start","serviceIds":["bsl-mcp-wake-hub"]}"#;
                if let Ok((code, _)) =
                    http_post_local(8789, "/api/services/action", &[], sb_body, 3000)
                {
                    if (200..300).contains(&code) {
                        started_via_sandbox = true;
                    }
                }
            }

            if !started_via_sandbox && self.hub_script_path.is_file() {
                let root_str = self
                    .workspace_root
                    .to_string_lossy()
                    .replace('\\', "/");
                let preflight = format!("{root_str}/node_modules/tsx/dist/preflight.cjs");
                let loader = format!(
                    "file:///{}/node_modules/tsx/dist/loader.mjs",
                    root_str.replace(' ', "%20")
                );
                let mut cmd = Command::new("node");
                cmd.current_dir(&self.workspace_root)
                    .args([
                        "--expose-gc",
                        "--require",
                        &preflight,
                        "--import",
                        &loader,
                        &self.hub_script_path.to_string_lossy(),
                    ])
                    .env("BSL_MCP_WAKE_HUB_STATE_DIR", &self.auth_state_dir);
                if let Some(tok) = resolve_bearer_token(&self.auth_state_dir, &self.canonical_name)
                {
                    cmd.env("BSL_MCP_WAKE_HUB_TOKEN", tok);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                let _ = cmd.spawn();
            }
        }

        for _ in 0..35 {
            thread::sleep(Duration::from_millis(150));
            if let Ok((code, _)) =
                self.post_to_hub(r#"{"jsonrpc":"2.0","id":0,"method":"ping"}"#)
            {
                if code == 200 {
                    break;
                }
            }
        }

        if acquired {
            release_boot_lock(&self.boot_lock_path);
        }

        self.post_to_hub(payload)
    }
}

fn write_json_line(out: &Arc<Mutex<std::io::Stdout>>, val: &Value) {
    if let Ok(s) = serde_json::to_string(val) {
        if let Ok(mut guard) = out.lock() {
            let _ = writeln!(guard, "{s}");
            let _ = guard.flush();
        }
    }
}

fn write_raw_line(out: &Arc<Mutex<std::io::Stdout>>, line: &str) {
    if let Ok(mut guard) = out.lock() {
        let _ = writeln!(guard, "{line}");
        let _ = guard.flush();
    }
}

fn main() {
    let raw_arg = env::args().nth(1).unwrap_or_default().trim().to_string();
    if raw_arg.is_empty() {
        eprintln!("[mcp-wake-stdio] Usage: mcp-wake-stdio <server-name>");
        std::process::exit(1);
    }
    let canonical_name = server_alias(&raw_arg);
    let manifest_path = resolve_manifest_path();
    let workspace_root = resolve_workspace_root(&manifest_path);
    let hub_script_path = manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("mcp-wake-hub.ts");

    let mut cache = ManifestCache {
        path: manifest_path,
        canonical_name: canonical_name.clone(),
        raw_name: raw_arg.clone(),
        last_mtime: None,
        server_entry: None,
    };
    cache.refresh();

    if cache.server_entry.is_none() {
        eprintln!("[mcp-wake-stdio] Unknown server in manifest: {raw_arg}");
        std::process::exit(1);
    }

    let hub_port = env::var("BSL_MCP_WAKE_HUB_PORT")
        .or_else(|_| env::var("MCP_WAKE_HUB_PORT"))
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(6975);

    let auth_state_dir = env::var("BSL_MCP_WAKE_HUB_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            workspace_root
                .join(".brain")
                .join("scratch")
                .join("wake-hub-auth")
        });

    let boot_lock_path = env::var("BSL_MCP_WAKE_HUB_BOOT_LOCK_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            env::temp_dir().join("mcp-wake-hub.boot.lock")
        });

    let caller_cwd = env::current_dir()
        .unwrap_or_else(|_| workspace_root.clone())
        .to_string_lossy()
        .into_owned();

    let ctx = HubBridgeContext {
        hub_port,
        canonical_name: canonical_name.clone(),
        caller_worktree: resolve_caller_worktree(&workspace_root),
        caller_cwd,
        caller_pid: std::process::id().to_string(),
        auth_state_dir,
        boot_lock_path,
        workspace_root,
        hub_script_path,
    };

    let stdout = Arc::new(Mutex::new(std::io::stdout()));
    let stdin = BufReader::new(std::io::stdin());
    let mut extra_headers_check: HashMap<&str, &str> = HashMap::new();
    extra_headers_check.clear();

    for line_res in stdin.lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(mut msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(id) = msg.get("id").cloned() else {
            continue;
        };
        if id.is_null() {
            continue;
        }
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if method.starts_with("notifications/") {
            continue;
        }

        match method.as_str() {
            "initialize" => {
                cache.refresh();
                let entry = cache.server_entry.as_ref().unwrap();
                let proto = msg
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .unwrap_or("2024-11-05");
                let caps = entry
                    .get("capabilities")
                    .cloned()
                    .unwrap_or_else(|| json!({ "tools": {} }));
                let info = entry.get("serverInfo").cloned().unwrap_or_else(|| {
                    json!({ "name": canonical_name, "version": "1.0.0" })
                });
                write_json_line(
                    &stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": proto,
                            "capabilities": caps,
                            "serverInfo": info,
                        }
                    }),
                );
            }
            "ping" => {
                write_json_line(
                    &stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {}
                    }),
                );
            }
            "tools/list" => {
                cache.refresh();
                let entry = cache.server_entry.as_ref().unwrap();
                let mut tools = entry
                    .get("tools")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for tool in &mut tools {
                    if let Some(name) = tool.get("name").and_then(Value::as_str) {
                        if let Some(wire) = canonical_to_wire_alias(&canonical_name, name) {
                            if let Some(obj) = tool.as_object_mut() {
                                obj.insert("name".to_string(), Value::String(wire.to_string()));
                            }
                        }
                    }
                }
                write_json_line(
                    &stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "tools": tools }
                    }),
                );
            }
            "resources/list" => {
                write_json_line(
                    &stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "resources": [] }
                    }),
                );
            }
            "prompts/list" => {
                write_json_line(
                    &stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "prompts": [] }
                    }),
                );
            }
            _ => {
                let mut outbound = trimmed.to_string();
                if method == "tools/call" {
                    if let Some(wire_name) = msg
                        .get("params")
                        .and_then(|p| p.get("name"))
                        .and_then(Value::as_str)
                        .map(String::from)
                    {
                        if let Some(canon_tool) =
                            wire_to_canonical_alias(&canonical_name, &wire_name)
                        {
                            if let Some(params_obj) =
                                msg.get_mut("params").and_then(Value::as_object_mut)
                            {
                                params_obj.insert(
                                    "name".to_string(),
                                    Value::String(canon_tool.to_string()),
                                );
                                if let Ok(s) = serde_json::to_string(&msg) {
                                    outbound = s;
                                }
                            }
                        }
                    }
                }

                let call_ctx = ctx.clone();
                let call_out = Arc::clone(&stdout);
                thread::spawn(move || match call_ctx.ensure_hub_and_post(&outbound) {
                    Ok((status, text)) if status < 400 => {
                        let t = text.trim();
                        if !t.is_empty() {
                            write_raw_line(&call_out, t);
                        }
                    }
                    Ok((status, text)) => {
                        let preview: String = text.chars().take(512).collect();
                        write_json_line(
                            &call_out,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32603,
                                    "message": format!("WakeHub HTTP {status}: {preview}")
                                }
                            }),
                        );
                    }
                    Err(err) => {
                        write_json_line(
                            &call_out,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {
                                    "code": -32603,
                                    "message": err
                                }
                            }),
                        );
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_aliases_and_chunked_decoding() {
        assert_eq!(server_alias("search"), "bsl-search-mcp");
        assert_eq!(
            canonical_to_wire_alias(
                "bsl-adversarial-crucible-mcp",
                "crucible_anonymize_trade_secrets"
            ),
            Some("crucible_anonymize_secrets")
        );
        assert_eq!(
            wire_to_canonical_alias("bsl-adversarial-crucible-mcp", "crucible_anonymize_secrets"),
            Some("crucible_anonymize_trade_secrets")
        );

        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked), b"hello world");
    }
}
