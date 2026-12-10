//! Reversible User-Scope (`HKCU`) Windows 11 Bloatware & Background Consumer Telemetry Toggle.
//!
//! - Zero Elevation / Admin required (modifies user-scope `HKCU` keys only).
//! - Snapshots every original registry value into `%LOCALAPPDATA%\WinPerfGovernor\win11-bloat-backup.json`
//!   before applying any tweak, enabling 1-click deterministic `--restore-win11` rollback.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryEntryBackup {
    pub key_path: String,
    pub value_name: String,
    pub existed_before: bool,
    pub previous_dword: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Win11BloatBackupManifest {
    pub created_at_unix_ms: u64,
    pub entries: Vec<RegistryEntryBackup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Win11BloatActionReport {
    pub ok: bool,
    pub mode: String,
    pub backup_path: String,
    pub applied_items: Vec<String>,
    pub stopped_bloat_processes: Vec<String>,
}

struct BloatRule {
    label: &'static str,
    key_path: &'static str,
    value_name: &'static str,
    debloat_dword: u32,
}

const SAFE_HKCU_BLOAT_RULES: &[BloatRule] = &[
    BloatRule {
        label: "Disable Bing Web Search in Windows 11 Start Menu (SearchHost RAM saver)",
        key_path: r"HKCU\Software\Policies\Microsoft\Windows\Explorer",
        value_name: "DisableSearchBoxSuggestions",
        debloat_dword: 1,
    },
    BloatRule {
        label: "Disable Bing Search Cortana/Web Telemetry",
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Search",
        value_name: "BingSearchEnabled",
        debloat_dword: 0,
    },
    BloatRule {
        label: "Disable Windows 11 Widgets Background Prelaunch (WidgetService)",
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name: "TaskbarDa",
        debloat_dword: 0,
    },
    BloatRule {
        label: "Disable Windows Tips, Lockscreen Fun Facts & Consumer Suggestions",
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SubscribedContent-338389Enabled",
        debloat_dword: 0,
    },
    BloatRule {
        label: "Disable Silent Consumer App Auto-Install",
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        value_name: "SilentInstalledAppsEnabled",
        debloat_dword: 0,
    },
    BloatRule {
        label: "Disable Xbox GameDVR Background Capture Buffer",
        key_path: r"HKCU\System\GameConfigStore",
        value_name: "GameDVR_Enabled",
        debloat_dword: 0,
    },
];

const SAFE_SUSPENDABLE_BLOAT_EXES: &[&str] = &[
    "PhoneExperienceHost.exe",
    "WidgetService.exe",
    "Widgets.exe",
    "GameBar.exe",
    "GameBarFTServer.exe",
];

pub fn default_bloat_backup_path() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("WinPerfGovernor")
        .join("win11-bloat-backup.json")
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn query_reg_dword(key_path: &str, value_name: &str) -> Option<u32> {
    let out = Command::new("reg.exe")
        .args(["query", key_path, "/v", value_name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains(value_name) && line.contains("REG_DWORD") {
            let tok = line.split_whitespace().last()?;
            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                return u32::from_str_radix(hex, 16).ok();
            }
            return tok.parse::<u32>().ok();
        }
    }
    None
}

fn set_reg_dword(key_path: &str, value_name: &str, val: u32) -> bool {
    Command::new("reg.exe")
        .args([
            "add",
            key_path,
            "/v",
            value_name,
            "/t",
            "REG_DWORD",
            "/d",
            &val.to_string(),
            "/f",
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn delete_reg_value(key_path: &str, value_name: &str) -> bool {
    Command::new("reg.exe")
        .args(["delete", key_path, "/v", value_name, "/f"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn apply_win11_safe_debloat() -> Win11BloatActionReport {
    let backup_path = default_bloat_backup_path();
    if let Some(parent) = backup_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    // Preserve the earliest clean baseline backup if one already exists
    if !backup_path.is_file() {
        let mut entries = Vec::with_capacity(SAFE_HKCU_BLOAT_RULES.len());
        for rule in SAFE_HKCU_BLOAT_RULES {
            let prev = query_reg_dword(rule.key_path, rule.value_name);
            entries.push(RegistryEntryBackup {
                key_path: rule.key_path.to_string(),
                value_name: rule.value_name.to_string(),
                existed_before: prev.is_some(),
                previous_dword: prev,
            });
        }
        let manifest = Win11BloatBackupManifest {
            created_at_unix_ms: now_unix_ms(),
            entries,
        };
        if let Ok(json) = serde_json::to_string_pretty(&manifest) {
            let _ = fs::write(&backup_path, json);
        }
    }

    let mut applied = Vec::new();
    for rule in SAFE_HKCU_BLOAT_RULES {
        if set_reg_dword(rule.key_path, rule.value_name, rule.debloat_dword) {
            applied.push(rule.label.to_string());
        }
    }

    let mut stopped = Vec::new();
    for exe in SAFE_SUSPENDABLE_BLOAT_EXES {
        let ok = Command::new("taskkill.exe")
            .args(["/IM", exe, "/F"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            stopped.push((*exe).to_string());
        }
    }

    Win11BloatActionReport {
        ok: true,
        mode: "debloat_applied".to_string(),
        backup_path: backup_path.to_string_lossy().into_owned(),
        applied_items: applied,
        stopped_bloat_processes: stopped,
    }
}

pub fn restore_win11_bloat_defaults() -> Win11BloatActionReport {
    let backup_path = default_bloat_backup_path();
    let mut restored = Vec::new();
    if let Ok(raw) = fs::read_to_string(&backup_path) {
        if let Ok(manifest) = serde_json::from_str::<Win11BloatBackupManifest>(&raw) {
            for entry in manifest.entries {
                if entry.existed_before {
                    if let Some(prev) = entry.previous_dword {
                        if set_reg_dword(&entry.key_path, &entry.value_name, prev) {
                            restored.push(format!("{} -> {}", entry.value_name, prev));
                        }
                    }
                } else if delete_reg_value(&entry.key_path, &entry.value_name) {
                    restored.push(format!("{} (deleted added key)", entry.value_name));
                }
            }
        }
    }

    Win11BloatActionReport {
        ok: true,
        mode: "restored_from_backup".to_string(),
        backup_path: backup_path.to_string_lossy().into_owned(),
        applied_items: restored,
        stopped_bloat_processes: Vec::new(),
    }
}
