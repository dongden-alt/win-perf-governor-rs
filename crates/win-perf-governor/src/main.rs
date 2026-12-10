//! `win-perf-governor` — CLI, Background Safe-Trim Daemon & Localhost HTTP Control Plane (`127.0.0.1:10905`).

mod ui;

use governor_core::git_cleaner::{
    compact_git_repositories, default_git_scan_roots, purge_stale_git_clones,
    scan_git_repositories,
};
use governor_core::win11_bloat::{apply_win11_safe_debloat, restore_win11_bloat_defaults};
use governor_core::{execute_governance_sweep, GovernanceSweepReport, GovernorPolicy};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:10905";

struct DaemonState {
    policy: GovernorPolicy,
    throttled_pids: HashSet<u32>,
    last_report: Option<GovernanceSweepReport>,
    total_sweeps: u64,
    cumulative_freed_mb: f64,
}

fn load_policy_with_optional_override() -> GovernorPolicy {
    let path = env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::temp_dir())
        .join("WinPerfGovernor")
        .join("policy.json");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(p) = serde_json::from_str::<GovernorPolicy>(&raw) {
            return p;
        }
    }
    GovernorPolicy::default()
}

fn is_allowed_host(host: &str, listen_addr: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let port = listen_addr.rsplit(':').next().unwrap_or("10905");
    h == listen_addr.to_ascii_lowercase()
        || h == format!("localhost:{port}")
        || h == "127.0.0.1"
        || h == "localhost"
}

fn is_safe_same_origin(origin: Option<&str>, sec_fetch_site: Option<&str>, listen_addr: &str) -> bool {
    if let Some(sfs) = sec_fetch_site {
        let s = sfs.trim().to_ascii_lowercase();
        if s == "cross-site" {
            return false;
        }
    }
    if let Some(orig) = origin {
        let o = orig.trim().to_ascii_lowercase();
        let port = listen_addr.rsplit(':').next().unwrap_or("10905");
        let ok1 = format!("http://127.0.0.1:{port}");
        let ok2 = format!("http://localhost:{port}");
        if o != ok1 && o != ok2 {
            return false;
        }
    }
    true
}

async fn send_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes()).await;
    let _ = stream.write_all(body).await;
}

async fn handle_http_client(mut stream: TcpStream, state: Arc<Mutex<DaemonState>>, listen_addr: String) {
    let mut buf = vec![0u8; 32_768];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut buf)).await else {
        return;
    };
    if n == 0 {
        return;
    }
    let raw = &buf[..n];
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return;
    };
    let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = hdr_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let mut host = None;
    let mut origin = None;
    let mut sec_fetch_site = None;
    let mut content_type = None;
    let mut content_len = 0usize;

    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            match kl.as_str() {
                "host" => host = Some(vt.to_string()),
                "origin" => origin = Some(vt.to_string()),
                "sec-fetch-site" => sec_fetch_site = Some(vt.to_string()),
                "content-type" => content_type = Some(vt.to_ascii_lowercase()),
                "content-length" => content_len = vt.parse::<usize>().unwrap_or(0),
                _ => {}
            }
        }
    }

    if content_len > 65_536 {
        let b = br#"{"ok":false,"error":"PAYLOAD_TOO_LARGE"}"#;
        send_http_response(&mut stream, 413, "application/json", b).await;
        return;
    }

    if !host.as_deref().map(|h| is_allowed_host(h, &listen_addr)).unwrap_or(false) {
        let b = br#"{"ok":false,"error":"DNS_REBINDING_BLOCKED"}"#;
        send_http_response(&mut stream, 403, "application/json", b).await;
        return;
    }

    if !is_safe_same_origin(origin.as_deref(), sec_fetch_site.as_deref(), &listen_addr) {
        let b = br#"{"ok":false,"error":"CSRF_BLOCKED"}"#;
        send_http_response(&mut stream, 403, "application/json", b).await;
        return;
    }

    if method == "POST"
        && !content_type
            .as_deref()
            .map(|ct| ct.starts_with("application/json"))
            .unwrap_or(false)
    {
        let b = br#"{"ok":false,"error":"JSON_CONTENT_TYPE_REQUIRED"}"#;
        send_http_response(&mut stream, 400, "application/json", b).await;
        return;
    }

    let body_slice = &raw[hdr_end + 4..];

    match (method, path) {
        ("GET", "/") | ("GET", "/ui") => {
            send_http_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                ui::GOVERNOR_UI_HTML.as_bytes(),
            )
            .await;
        }
        ("GET", "/health") => {
            let payload = {
                let st = state.lock().unwrap();
                json!({
                    "ok": true,
                    "service": "win-perf-governor",
                    "listen": listen_addr,
                    "total_sweeps": st.total_sweeps,
                    "cumulative_freed_mb": (st.cumulative_freed_mb * 10.0).round() / 10.0,
                    "active_ecoqos_pids": st.throttled_pids.len(),
                })
            };
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        ("GET", "/v1/status") => {
            let st_clone = Arc::clone(&state);
            let rep = tokio::task::spawn_blocking(move || {
                let mut st = st_clone.lock().unwrap();
                let mut pol = st.policy.clone();
                pol.cpu_sample_ms = 120;
                let mut pids = st.throttled_pids.clone();
                let r = execute_governance_sweep(&pol, true, &mut pids);
                st.last_report = Some(r.clone());
                r
            })
            .await
            .unwrap();
            let bytes = serde_json::to_vec(&rep).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        ("POST", "/v1/sweep") => {
            let parsed: Value = serde_json::from_slice(body_slice).unwrap_or_else(|_| json!({}));
            let dry_run = parsed.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            let reap = parsed
                .get("reap_orphans")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let st_clone = Arc::clone(&state);
            let rep = tokio::task::spawn_blocking(move || {
                let mut st = st_clone.lock().unwrap();
                let mut pol = st.policy.clone();
                pol.reap_orphans = reap;
                let mut throttled = std::mem::take(&mut st.throttled_pids);
                let r = execute_governance_sweep(&pol, dry_run, &mut throttled);
                st.throttled_pids = throttled;
                if !dry_run {
                    st.total_sweeps += 1;
                    st.cumulative_freed_mb += r.process_working_set_freed_mb;
                }
                st.last_report = Some(r.clone());
                r
            })
            .await
            .unwrap();
            let bytes = serde_json::to_vec(&rep).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        ("POST", "/v1/win11/debloat") => {
            let rep = tokio::task::spawn_blocking(apply_win11_safe_debloat)
                .await
                .unwrap();
            let bytes = serde_json::to_vec(&rep).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        ("POST", "/v1/win11/restore") => {
            let rep = tokio::task::spawn_blocking(restore_win11_bloat_defaults)
                .await
                .unwrap();
            let bytes = serde_json::to_vec(&rep).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        ("GET", "/v1/git/scan") => {
            let rep = tokio::task::spawn_blocking(|| {
                scan_git_repositories(&default_git_scan_roots(), 60, 50.0)
            })
            .await
            .unwrap();
            let bytes = serde_json::to_vec(&rep).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        ("POST", "/v1/git/compact") => {
            let rep = tokio::task::spawn_blocking(|| {
                compact_git_repositories(&default_git_scan_roots(), 50.0)
            })
            .await
            .unwrap();
            let bytes = serde_json::to_vec(&rep).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        ("POST", "/v1/git/purge-stale") => {
            let parsed: Value = serde_json::from_slice(body_slice).unwrap_or_else(|_| json!({}));
            let stale_days = parsed
                .get("stale_days")
                .and_then(Value::as_u64)
                .unwrap_or(60);
            let dry_run = parsed
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rep = tokio::task::spawn_blocking(move || {
                purge_stale_git_clones(&default_git_scan_roots(), stale_days, dry_run)
            })
            .await
            .unwrap();
            let bytes = serde_json::to_vec(&rep).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &bytes).await;
        }
        _ => {
            let b = br#"{"ok":false,"error":"NOT_FOUND"}"#;
            send_http_response(&mut stream, 404, "application/json", b).await;
        }
    }
}

async fn run_daemon(listen_addr: String, interval_secs: u64, policy: GovernorPolicy) {
    let listener = TcpListener::bind(&listen_addr)
        .await
        .expect("Failed to bind win-perf-governor control port");

    let state = Arc::new(Mutex::new(DaemonState {
        policy,
        throttled_pids: HashSet::new(),
        last_report: None,
        total_sweeps: 0,
        cumulative_freed_mb: 0.0,
    }));

    println!(
        "{}",
        json!({
            "event": "WIN_PERF_GOVERNOR_READY",
            "ok": true,
            "listen": listen_addr,
            "ui": format!("http://{listen_addr}/ui"),
            "interval_secs": interval_secs,
            "mode": "safe_trim_and_ecoqos"
        })
    );

    // Periodic non-destructive background sweep loop
    let bg_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(20)));
        loop {
            ticker.tick().await;
            let st_inner = Arc::clone(&bg_state);
            let _ = tokio::task::spawn_blocking(move || {
                let mut st = st_inner.lock().unwrap();
                let pol = st.policy.clone();
                let mut throttled = std::mem::take(&mut st.throttled_pids);
                let r = execute_governance_sweep(&pol, false, &mut throttled);
                st.throttled_pids = throttled;
                st.total_sweeps += 1;
                st.cumulative_freed_mb += r.process_working_set_freed_mb;
                st.last_report = Some(r);
            })
            .await;
        }
    });

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                if let Ok((stream, _)) = accept_res {
                    let st = Arc::clone(&state);
                    let addr = listen_addr.clone();
                    tokio::spawn(async move {
                        handle_http_client(stream, st, addr).await;
                    });
                }
            }
            _ = tokio::signal::ctrl_c() => {
                // Restore normal QoS on exit so zero processes remain throttled if daemon stops
                let st = state.lock().unwrap();
                for &pid in &st.throttled_pids {
                    let _ = governor_core::win32_probe::restore_normal_qos(pid);
                }
                break;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut policy = load_policy_with_optional_override();

    if args.iter().any(|a| a == "--reap-orphans") {
        policy.reap_orphans = true;
    }

    if args.iter().any(|a| a == "--debloat-win11") {
        let rep = apply_win11_safe_debloat();
        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        return;
    }

    if args.iter().any(|a| a == "--restore-win11") {
        let rep = restore_win11_bloat_defaults();
        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        return;
    }

    let parse_git_args = || -> (Vec<PathBuf>, u64) {
        let mut roots = Vec::new();
        let mut stale_days = 60u64;
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--git-root" && i + 1 < args.len() {
                roots.push(PathBuf::from(&args[i + 1]));
                i += 1;
            } else if args[i] == "--stale-days" && i + 1 < args.len() {
                stale_days = args[i + 1].parse().unwrap_or(60);
                i += 1;
            }
            i += 1;
        }
        if roots.is_empty() {
            roots = default_git_scan_roots();
        }
        (roots, stale_days)
    };

    if args.iter().any(|a| a == "--scan-git") {
        let (roots, stale_days) = parse_git_args();
        let rep = scan_git_repositories(&roots, stale_days, 50.0);
        println!(
            "{:<52} {:>8} {:>10} {:>6} {:<26} {}",
            "REPO", ".git MB", "ARTIF MB", "AGE(d)", "TIER", "4-OF-4 PROOF"
        );
        println!("{}", "-".repeat(120));
        for r in &rep.repos {
            let tier_str = match r.tier {
                governor_core::git_cleaner::GitRepoTier::ProtectedActiveOrDirty => "protected_active_or_dirty",
                governor_core::git_cleaner::GitRepoTier::BloatedCompactable => "bloated_compactable",
                governor_core::git_cleaner::GitRepoTier::ProvableStaleClone4Of4 => "provable_stale_clone_4_of_4",
            };
            println!(
                "{:<52} {:>8.1} {:>10.1} {:>6} {:<26} {}",
                r.path, r.git_dir_mb, r.heavy_artifacts_mb, r.inactive_days, tier_str, r.proof_summary
            );
        }
        println!(
            "\nSummary: {} repos | .git total: {:.1} MB | artifacts total: {:.1} MB | compactable: {} | 4/4 stale clones: {} ({:.1} MB reclaimable)",
            rep.total_repos,
            rep.total_git_dir_mb,
            rep.total_heavy_artifacts_mb,
            rep.compactable_count,
            rep.stale_clone_count,
            rep.stale_reclaimable_mb
        );
        return;
    }

    if args.iter().any(|a| a == "--compact-git") {
        let (roots, _) = parse_git_args();
        let rep = compact_git_repositories(&roots, 50.0);
        println!(
            "Compacted {}/{} Git repos — freed {:.1} MB (0 commits/branches/files lost).",
            rep.compacted_count, rep.scanned_repos, rep.total_freed_mb
        );
        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        return;
    }

    if args.iter().any(|a| a == "--purge-stale-git") {
        let (roots, stale_days) = parse_git_args();
        let rep = purge_stale_git_clones(&roots, stale_days, false);
        println!(
            "Purged {}/{} 4-of-4 verified stale Git clones (>= {}d, clean & pushed) — freed {:.1} MB.",
            rep.purged_count, rep.candidate_count, rep.stale_days_threshold, rep.total_freed_mb
        );
        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        return;
    }

    if args.iter().any(|a| a == "--daemon") {
        let mut listen = DEFAULT_LISTEN_ADDR.to_string();
        let mut interval = 90u64;
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--listen" && i + 1 < args.len() {
                listen = args[i + 1].clone();
                i += 1;
            } else if args[i] == "--interval-secs" && i + 1 < args.len() {
                interval = args[i + 1].parse().unwrap_or(90);
                i += 1;
            }
            i += 1;
        }
        run_daemon(listen, interval, policy).await;
        return;
    }

    let dry_run = !args.iter().any(|a| a == "--trim-now");
    let mut throttled = HashSet::new();
    let rep = execute_governance_sweep(&policy, dry_run, &mut throttled);
    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
}
