//! `governor-core` — Non-Destructive Windows 11 Performance Governor Core.
//!
//! Principle: **"Trim & Throttle by Default — Kill Only Provable 4-of-4 Orphans."**
//! - Tier 0 (`Sacred`): Foreground window family, system/kernel/audio/GPU processes, active listening
//!   servers, and protected user apps. Automatically restored to Normal QoS if previously throttled.
//! - Tier 1 (`IdleBackground`): Idle background Chromium/WebView2 renderers & background Node/Python
//!   workers (`CPU <= 0.5%`, `RAM >= 25 MB`). Applies non-destructive Win32 `K32EmptyWorkingSet` +
//!   `EcoQoS` without closing a single socket, login session, or browser tab.
//! - Tier 2 (`StructuralShrink`): High-overhead interpreted stdio wrappers (e.g. `node mcp-wake-stdio.mjs`)
//!   replaceable by the `< 2 MB` native Rust `mcp-wake-stdio.exe` binary (also safely trimmed).
//! - Tier 3 (`ProvableOrphan`): Must satisfy ALL 4 proofs simultaneously:
//!   (1) transient worker pattern, (2) dead `ParentProcessId`, (3) `0` listening ports & `0` active TCP
//!   streams, and (4) headless (`HWND == 0`) with `<= 0.1%` CPU. Reported/trimmed only by default;
//!   terminated only when `reap_orphans = true` is explicitly requested.

pub mod git_cleaner;
pub mod win11_bloat;
pub mod win32_probe;

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use win32_probe::{
    apply_safe_trim_and_ecoqos, collect_live_process_probes, query_system_memory,
    restore_normal_qos, terminate_verified_orphan, ProcessLiveProbe, SystemMemorySnapshot,
    TrimExecutionReceipt,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceTier {
    Sacred,
    IdleBackground,
    StructuralShrink,
    ProvableOrphan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernorPolicy {
    pub cpu_sample_ms: u64,
    pub idle_cpu_threshold_pct: f64,
    pub min_trim_working_set_mb: f64,
    pub enable_ecoqos: bool,
    pub reap_orphans: bool,
    pub protect_listening_servers_from_ecoqos: bool,
    pub sacred_process_names: Vec<String>,
    pub sacred_ports: Vec<u16>,
    pub orphan_worker_keywords: Vec<String>,
}

impl Default for GovernorPolicy {
    fn default() -> Self {
        Self {
            cpu_sample_ms: 220,
            idle_cpu_threshold_pct: 0.5,
            min_trim_working_set_mb: 22.0,
            enable_ecoqos: true,
            reap_orphans: false,
            protect_listening_servers_from_ecoqos: true,
            sacred_process_names: vec![
                "system",
                "registry",
                "smss.exe",
                "csrss.exe",
                "wininit.exe",
                "winlogon.exe",
                "services.exe",
                "lsass.exe",
                "svchost.exe",
                "dwm.exe",
                "explorer.exe",
                "sihost.exe",
                "taskhostw.exe",
                "fontdrvhost.exe",
                "audiodg.exe",
                "spoolsv.exe",
                "msmpeng.exe",
                "nissrv.exe",
                "securityhealthservice.exe",
                "ctfmon.exe",
                "wlanext.exe",
                "zalo.exe",
                "telegram.exe",
                "blacksand-browser.exe",
                "blacksand-browser-daemon.exe",
                "win-perf-governor.exe",
                "win-perf-governor-gui.exe",
                "mcp-wake-stdio.exe",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            sacred_ports: vec![3000, 5173, 5432, 6379, 8000, 8080, 10905],
            orphan_worker_keywords: vec![
                "playwright",
                "vitest",
                "jest",
                "pytest",
                "tsx\\dist\\cli",
                "tsx/dist/cli",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassifiedProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub parent_alive: bool,
    pub name: String,
    pub working_set_mb: f64,
    pub cpu_pct: f64,
    pub is_foreground: bool,
    pub has_visible_window: bool,
    pub listening_ports: Vec<u16>,
    pub established_tcp_count: usize,
    pub tier: GovernanceTier,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceSweepReport {
    pub ok: bool,
    pub dry_run: bool,
    pub reap_orphans_enabled: bool,
    pub timestamp_unix_ms: u64,
    pub memory_before: SystemMemorySnapshot,
    pub memory_after: SystemMemorySnapshot,
    pub system_avail_gain_mb: f64,
    pub process_working_set_freed_mb: f64,
    pub structural_shrink_savable_mb: f64,
    pub counts_by_tier: TierSummaryCounts,
    pub trimmed_processes: Vec<TrimExecutionReceipt>,
    pub reaped_orphan_pids: Vec<u32>,
    pub top_classified: Vec<ClassifiedProcess>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TierSummaryCounts {
    pub total_processes: usize,
    pub sacred: usize,
    pub idle_background: usize,
    pub structural_shrink: usize,
    pub provable_orphan: usize,
    pub trimmed_count: usize,
    pub reaped_count: usize,
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Pure, deterministic 4-Tier Anti-Overkill classification function.
pub fn classify_process(probe: &ProcessLiveProbe, policy: &GovernorPolicy) -> (GovernanceTier, String) {
    if probe.pid <= 4 {
        return (GovernanceTier::Sacred, "kernel_system_pid".to_string());
    }

    if probe.is_foreground {
        return (
            GovernanceTier::Sacred,
            "active_foreground_window_family".to_string(),
        );
    }

    let lower_name = probe.name.to_ascii_lowercase();
    let lower_cmd = probe.command_line.to_ascii_lowercase();

    if policy
        .sacred_process_names
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&lower_name))
    {
        return (
            GovernanceTier::Sacred,
            format!("protected_sacred_binary:{lower_name}"),
        );
    }

    if probe
        .listening_ports
        .iter()
        .any(|p| policy.sacred_ports.contains(p))
    {
        return (
            GovernanceTier::Sacred,
            format!("protected_core_port:{:?}", probe.listening_ports),
        );
    }

    // Protect Chromium main browser coordinator, GPU compositor, AudioService & personal DailyDriver browser window
    if lower_name == "chrome.exe" || lower_name == "msedgewebview2.exe" {
        if lower_cmd.contains("audio.mojom.audioservice")
            || lower_cmd.contains("video_capture.mojom")
            || lower_cmd.contains("--type=gpu-process")
        {
            return (
                GovernanceTier::Sacred,
                "browser_gpu_audio_media_pipeline".to_string(),
            );
        }
        // Main browser parent process (no `--type=` child flag) with visible window or DailyDriver profile
        if !lower_cmd.is_empty() && !lower_cmd.contains("--type=") {
            return (
                GovernanceTier::Sacred,
                "browser_root_coordinator_process".to_string(),
            );
        }
    }

    // Protect active IDE language_server
    if lower_name.starts_with("language_server") {
        return (
            GovernanceTier::Sacred,
            "active_ide_language_server".to_string(),
        );
    }

    // Tier 2: Structural Shrink detection (`node mcp-wake-stdio.mjs`)
    if lower_name == "node.exe" && lower_cmd.contains("mcp-wake-stdio.mjs") {
        return (
            GovernanceTier::StructuralShrink,
            "node_mcp_stdio_wrapper_replaceable_by_rust_shim".to_string(),
        );
    }

    // Tier 3: Provable 4-of-4 Orphan Check (strictly headless, dead-parent, zero-port, zero-TCP, idle worker)
    let is_worker_runtime = lower_name == "node.exe" || lower_name == "python.exe";
    let matches_transient_worker = !lower_cmd.is_empty()
        && policy
            .orphan_worker_keywords
            .iter()
            .any(|kw| lower_cmd.contains(&kw.to_ascii_lowercase()));

    if is_worker_runtime
        && matches_transient_worker
        && !probe.parent_alive
        && probe.listening_ports.is_empty()
        && probe.established_tcp_count == 0
        && !probe.has_visible_window
        && probe.cpu_pct <= 0.1
    {
        return (
            GovernanceTier::ProvableOrphan,
            "4_of_4_orphan_proof:dead_parent+zero_ports+zero_tcp+headless_idle".to_string(),
        );
    }

    // Active high-CPU workloads stay Sacred while actively computing
    if probe.cpu_pct > policy.idle_cpu_threshold_pct {
        return (
            GovernanceTier::Sacred,
            format!("actively_computing_cpu:{:.2}%", probe.cpu_pct),
        );
    }

    // Eligible background runtime / renderer targets for non-destructive Trim + EcoQoS
    let is_trimmable_runtime = matches!(
        lower_name.as_str(),
        "chrome.exe"
            | "msedgewebview2.exe"
            | "node.exe"
            | "python.exe"
            | "conhost.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "searchhost.exe"
            | "phoneexperiencehost.exe"
            | "widgetservice.exe"
            | "widgets.exe"
            | "startmenuexperiencehost.exe"
    );

    if is_trimmable_runtime && probe.working_set_mb >= policy.min_trim_working_set_mb {
        return (
            GovernanceTier::IdleBackground,
            format!(
                "idle_background_trim_eligible:cpu={:.2}%,ram={:.1}MB",
                probe.cpu_pct, probe.working_set_mb
            ),
        );
    }

    (
        GovernanceTier::Sacred,
        "below_trim_threshold_or_unmanaged_app".to_string(),
    )
}

/// Runs a full inspection (and optional non-destructive trim + EcoQoS sweep).
pub fn execute_governance_sweep(
    policy: &GovernorPolicy,
    dry_run: bool,
    previously_throttled_pids: &mut HashSet<u32>,
) -> GovernanceSweepReport {
    let memory_before = query_system_memory();
    let probes = collect_live_process_probes(policy.cpu_sample_ms);

    let mut counts = TierSummaryCounts {
        total_processes: probes.len(),
        ..Default::default()
    };

    let mut classified_all = Vec::with_capacity(probes.len());
    let mut trimmed_receipts = Vec::new();
    let mut reaped_pids = Vec::new();
    let mut structural_savable_mb = 0.0f64;

    for probe in &probes {
        let (tier, reason) = classify_process(probe, policy);

        // If a previously EcoQoS-throttled PID became Foreground / Sacred, immediately restore full Turbo QoS!
        if tier == GovernanceTier::Sacred && previously_throttled_pids.remove(&probe.pid) && !dry_run {
            let _ = restore_normal_qos(probe.pid);
        }

        match tier {
            GovernanceTier::Sacred => counts.sacred += 1,
            GovernanceTier::IdleBackground => {
                counts.idle_background += 1;
                if !dry_run {
                    let allow_ecoqos = policy.enable_ecoqos
                        && !(policy.protect_listening_servers_from_ecoqos
                            && !probe.listening_ports.is_empty());
                    if let Some(receipt) =
                        apply_safe_trim_and_ecoqos(probe.pid, &probe.name, allow_ecoqos)
                    {
                        if receipt.ecoqos_applied {
                            previously_throttled_pids.insert(probe.pid);
                        }
                        counts.trimmed_count += 1;
                        trimmed_receipts.push(receipt);
                    }
                }
            }
            GovernanceTier::StructuralShrink => {
                counts.structural_shrink += 1;
                // Native Rust mcp-wake-stdio.exe uses ~1.8 MB vs Node's current working set
                structural_savable_mb += (probe.working_set_mb - 1.8).max(0.0);
                if !dry_run && probe.working_set_mb >= 10.0 {
                    if let Some(receipt) =
                        apply_safe_trim_and_ecoqos(probe.pid, &probe.name, policy.enable_ecoqos)
                    {
                        if receipt.ecoqos_applied {
                            previously_throttled_pids.insert(probe.pid);
                        }
                        counts.trimmed_count += 1;
                        trimmed_receipts.push(receipt);
                    }
                }
            }
            GovernanceTier::ProvableOrphan => {
                counts.provable_orphan += 1;
                if !dry_run {
                    if policy.reap_orphans {
                        if terminate_verified_orphan(probe.pid) {
                            previously_throttled_pids.remove(&probe.pid);
                            counts.reaped_count += 1;
                            reaped_pids.push(probe.pid);
                        }
                    } else if let Some(receipt) =
                        apply_safe_trim_and_ecoqos(probe.pid, &probe.name, true)
                    {
                        // In Safe Default mode (`reap_orphans = false`), even orphans are only trimmed + EcoQoS'd!
                        counts.trimmed_count += 1;
                        trimmed_receipts.push(receipt);
                    }
                }
            }
        }

        classified_all.push(ClassifiedProcess {
            pid: probe.pid,
            parent_pid: probe.parent_pid,
            parent_alive: probe.parent_alive,
            name: probe.name.clone(),
            working_set_mb: probe.working_set_mb,
            cpu_pct: probe.cpu_pct,
            is_foreground: probe.is_foreground,
            has_visible_window: probe.has_visible_window,
            listening_ports: probe.listening_ports.clone(),
            established_tcp_count: probe.established_tcp_count,
            tier,
            reason,
        });
    }

    classified_all.sort_by(|a, b| {
        b.working_set_mb
            .partial_cmp(&a.working_set_mb)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    classified_all.truncate(60);

    trimmed_receipts.sort_by(|a, b| {
        b.freed_mb
            .partial_cmp(&a.freed_mb)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let ws_freed_mb: f64 = ((trimmed_receipts.iter().map(|r| r.freed_mb).sum::<f64>()) * 10.0)
        .round()
        / 10.0;
    let memory_after = query_system_memory();
    let avail_gain =
        (((memory_after.avail_phys_mb - memory_before.avail_phys_mb).max(0.0)) * 10.0).round()
            / 10.0;

    GovernanceSweepReport {
        ok: true,
        dry_run,
        reap_orphans_enabled: policy.reap_orphans,
        timestamp_unix_ms: now_unix_ms(),
        memory_before,
        memory_after,
        system_avail_gain_mb: avail_gain,
        process_working_set_freed_mb: ws_freed_mb,
        structural_shrink_savable_mb: (structural_savable_mb * 10.0).round() / 10.0,
        counts_by_tier: counts,
        trimmed_processes: trimmed_receipts,
        reaped_orphan_pids: reaped_pids,
        top_classified: classified_all,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_probe() -> ProcessLiveProbe {
        ProcessLiveProbe {
            pid: 4200,
            parent_pid: 1000,
            parent_alive: true,
            name: "chrome.exe".to_string(),
            exe_path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
            command_line: r#""chrome.exe" --type=renderer --user-data-dir="C:\Temp\HeadlessBrowserPool""#
                .to_string(),
            working_set_bytes: 180 * 1024 * 1024,
            working_set_mb: 180.0,
            cpu_pct: 0.0,
            is_foreground: false,
            has_visible_window: false,
            listening_ports: vec![],
            established_tcp_count: 0,
        }
    }

    #[test]
    fn protects_foreground_audio_gpu_and_sacred_ports() {
        let policy = GovernorPolicy::default();

        // Foreground window is always Sacred
        let mut fg = sample_probe();
        fg.is_foreground = true;
        assert_eq!(classify_process(&fg, &policy).0, GovernanceTier::Sacred);

        // AudioService is always Sacred
        let mut audio = sample_probe();
        audio.command_line =
            r#""chrome.exe" --type=utility --utility-sub-type=audio.mojom.AudioService"#
                .to_string();
        assert_eq!(classify_process(&audio, &policy).0, GovernanceTier::Sacred);

        // Core listening port (:6970 Forge) is always Sacred
        let mut forge = sample_probe();
        forge.name = "python.exe".to_string();
        forge.listening_ports = vec![8080];
        assert_eq!(classify_process(&forge, &policy).0, GovernanceTier::Sacred);
    }

    #[test]
    fn classifies_idle_background_renderer_for_non_destructive_trim() {
        let policy = GovernorPolicy::default();
        let renderer = sample_probe();
        let (tier, reason) = classify_process(&renderer, &policy);
        assert_eq!(tier, GovernanceTier::IdleBackground);
        assert!(reason.contains("idle_background_trim_eligible"));
    }

    #[test]
    fn classifies_node_mcp_wake_stdio_as_structural_shrink() {
        let policy = GovernorPolicy::default();
        let mut mcp = sample_probe();
        mcp.name = "node.exe".to_string();
        mcp.command_line =
            r#"node "./scripts/mcp-wake-stdio.mjs" bsl-search-mcp"#
                .to_string();
        mcp.working_set_mb = 52.0;
        assert_eq!(
            classify_process(&mcp, &policy).0,
            GovernanceTier::StructuralShrink
        );
    }

    #[test]
    fn requires_all_four_proofs_for_provable_orphan() {
        let policy = GovernorPolicy::default();
        let mut orphan = sample_probe();
        orphan.name = "node.exe".to_string();
        orphan.command_line =
            r#"C:\Users\Admin\site-packages\playwright\driver\node.exe cli.js"#.to_string();
        orphan.parent_alive = false;
        orphan.listening_ports = vec![];
        orphan.established_tcp_count = 0;
        orphan.has_visible_window = false;
        orphan.cpu_pct = 0.0;

        // All 4 proofs hold -> ProvableOrphan
        assert_eq!(
            classify_process(&orphan, &policy).0,
            GovernanceTier::ProvableOrphan
        );

        // Proof 1 fails: parent is still alive -> NOT orphan (IdleBackground instead)
        let mut with_parent = orphan.clone();
        with_parent.parent_alive = true;
        assert_ne!(
            classify_process(&with_parent, &policy).0,
            GovernanceTier::ProvableOrphan
        );

        // Proof 2 fails: owns a listening port -> NOT orphan
        let mut with_port = orphan.clone();
        with_port.listening_ports = vec![8123];
        assert_ne!(
            classify_process(&with_port, &policy).0,
            GovernanceTier::ProvableOrphan
        );

        // Proof 3 fails: active ESTABLISHED TCP stream -> NOT orphan
        let mut with_tcp = orphan.clone();
        with_tcp.established_tcp_count = 1;
        assert_ne!(
            classify_process(&with_tcp, &policy).0,
            GovernanceTier::ProvableOrphan
        );

        // Proof 4 fails: visible window -> NOT orphan
        let mut with_hwnd = orphan;
        with_hwnd.has_visible_window = true;
        assert_ne!(
            classify_process(&with_hwnd, &policy).0,
            GovernanceTier::ProvableOrphan
        );
    }
}
