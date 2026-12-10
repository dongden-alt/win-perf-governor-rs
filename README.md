<div align="center">

<img src="./assets/hero-banner.svg" alt="win-perf-governor-rs live telemetry" width="100%" />

<br />

# ⚡ `win-perf-governor-rs`

### Stop Feeding 10 GB of Your RAM to Idle Chromium Tabs & Node.js MCP Wrappers.

[![Download v0.2.0](https://img.shields.io/badge/Download_Win11_x64-v0.2.0_Release-10b981?logo=github)](https://github.com/dongden-alt/win-perf-governor-rs/releases/latest)
[![Rust 2021](https://img.shields.io/badge/Rust-2021_Edition-f97316?logo=rust)](./Cargo.toml)
[![Platform](https://img.shields.io/badge/Windows_11-x64_Native-0078D4?logo=windows11)](./crates/governor-core/src/win32_probe.rs)
[![Binary Size](https://img.shields.io/badge/Binary-798_KB-22c55e)](./crates/win-perf-governor)
[![Admin Rights](https://img.shields.io/badge/Admin_Required-NO_(User_Scope)-38bdf8)](./crates/governor-core/src/win11_bloat.rs)
[![License: MIT](https://img.shields.io/badge/License-MIT-eab308)](./LICENSE)

**A `798 KB` pure-Rust Windows 11 RAM & `EcoQoS` performance governor built for AI Coding IDEs (Cursor, Claude Code, Windsurf, VS Code) and heavy multi-browser workstations.**

[30-Second Quickstart](#-30-second-quickstart) • [Why Not MemReduct / Process Lasso?](#-why-existing-ram-cleaners-hurt-developers) • [4-Tier Anti-Overkill Engine](#-how-it-never-overkills-the-4-tier-classifier) • [Cut AI MCP RAM by 96%](#-bonus-shrink-1520-ai-mcp-servers-from-850-mb-to-26-mb)

</div>

---

## 💥 The 2026 Windows 11 Developer RAM Tax

Open Task Manager on any modern AI developer workstation and you will see the exact same quiet disaster:

1. **`6 – 10 GB` trapped in idle Chromium / Edge WebView2 renderers** (background documentation tabs, Playwright/CDP browser pools, Electron chat apps sitting at `0.0% CPU` for hours).
2. **`800 MB – 1.2 GB` burned by `15–20` idle `node.exe` processes** doing nothing except acting as `stdio` pipe wrappers for **Model Context Protocol (MCP)** tools in Cursor, Claude Desktop, or Windsurf.
3. **`400 – 600 MB` wasted on Windows 11 consumer prelaunch bloat** (`SearchHost` Bing web indexing, `PhoneExperienceHost`, `WidgetService`, GameDVR capture buffers).

Traditional "RAM cleaners" make things **worse**: they blindly flush your active foreground IDE, audio service, or database, causing micro-stutters and audio crackles — or they kill background automation tabs that immediately respawn 10 seconds later.

**`win-perf-governor-rs` fixes all three in `< 4 MB` of RAM using one strict engineering law:**

> ***"Trim & Throttle by Default — Kill Only Provable 4-of-4 Orphans."***

---

## 📊 Real Measured Sweep (Intel Core i7-10850H · 32 GB RAM · 439 Processes)

```text
Scan Duration               : 228 ms (Direct Win32 Toolhelp32 + GetExtendedTcpTable, 0% WMI lag)
Total Processes Classified  : 439
  ├─ Tier 0 (Sacred)        : 325  (Untouched: Foreground Window, GPU, Audio, Active Dev Ports)
  ├─ Tier 1 (IdleBackground):  96  (Non-Destructive K32EmptyWorkingSet + Win11 EcoQoS Efficiency Mode)
  ├─ Tier 2 (MCP Node Shims):  17  (Replaceable by 398 KB Rust mcp-wake-stdio.exe -> -96% RAM)
  └─ Tier 3 (4/4 Orphans)   :   1  (Trimmed only in safe mode; 0 processes or tabs killed!)

Cold Working Sets Paged Out : 10,203.5 MB (9.96 GB) across 114 idle background processes
  • chrome.exe (idle renderer) : 662.2 MB -> 0.3 MB  (login & WebSocket 100% intact, wakes in <15 ms)
  • chrome.exe (idle renderer) : 605.0 MB -> 0.7 MB  (EcoQoS green leaf applied)
  • python.exe (idle worker)   : 417.0 MB -> 1.2 MB  (listening socket untouched)
Immediate Net Free RAM Gain : +1,437.6 MB (+1.44 GB physical free RAM after kernel cache settle)
Processes / Tabs Killed     : 0
```

---

## ⚔️ Why Existing RAM Cleaners Hurt Developers

| Feature | `MemReduct` / `PC Manager` | `Process Lasso` | **`win-perf-governor-rs`** |
| :--- | :--- | :--- | :--- |
| **License & Footprint** | C / C# (`~5–45 MB`) | Closed-source paid nagware (`$39+`) | **MIT Open-Source · `798 KB` pure Rust (`< 4 MB` RAM)** |
| **Requires Admin / UAC?** | Yes (kernel memory list flush) | Yes (system service installer) | **No — runs 100% unprivileged in user space** |
| **Protects Foreground App, Audio & GPU?** | ❌ Flushes active game/IDE/audio | ⚠️ Manual rules required | **✅ Automatic `GetForegroundWindow` + Audio/GPU immunity** |
| **Protects Localhost Dev Servers (`:3000`, `:5432`, `:8080`)?** | ❌ Blind to TCP socket tables | ❌ Blind to TCP socket tables | **✅ Live IPv4/IPv6 `GetExtendedTcpTable` port shield** |
| **Auto-Restores Full Turbo CPU on `Alt+Tab`?** | ❌ No `EcoQoS` lifecycle tracking | ✅ Yes | **✅ Instant `NORMAL_PRIORITY_CLASS` + `EcoQoS` unthrottle** |
| **Shrinks `node.exe` AI MCP Wrappers by `96%`?** | ❌ No | ❌ No | **✅ Ships `398 KB` `mcp-wake-stdio.exe` (`50 MB -> <2 MB`)** |
| **Reversible 1-Click Win11 `HKCU` Debloat?** | ❌ No | ❌ No | **✅ JSON registry snapshot + `--restore-win11` rollback** |

---

## 🛡️ How It Never Overkills: The 4-Tier Classifier

```mermaid
flowchart LR
    SCAN["Win32 Kernel Probe (230 ms)
Toolhelp32 + GetProcessTimes
EnumWindows + GetExtendedTcpTable"] --> T0
    SCAN --> T1
    SCAN --> T2
    SCAN --> T3

    T0["TIER 0: SACRED (Hands-Off)
• Foreground window family
• Browser GPU & AudioService
• Active dev ports (:3000, :5432, :8080)
• Auto-restores Turbo QoS on focus"]
    T1["TIER 1: IDLE_BACKGROUND (Default)
• CPU <= 0.5% & RAM >= 22 MB
• K32EmptyWorkingSet + Win11 EcoQoS
• 0 tabs closed • Wakes in < 15 ms"]
    T2["TIER 2: STRUCTURAL_SHRINK
• Detects 50 MB Node MCP wrappers
• Swap in 398 KB mcp-wake-stdio.exe"]
    T3["TIER 3: PROVABLE_ORPHAN
• Requires ALL 4 proofs:
  1. Transient worker (playwright/vitest/tsx)
  2. Dead ParentProcessId
  3. 0 listening + 0 ESTABLISHED TCP
  4. Headless (HWND == 0) & CPU <= 0.1%"]
```

Even when a process matches **Tier 3 (`ProvableOrphan`)**, default mode **never kills it** — it only trims its working set unless you explicitly opt in with `--reap-orphans`.

---

## 🚀 30-Second Quickstart

### Option 1: Run Prebuilt Binary (or Build from Source in ~20s)

```powershell
git clone https://github.com/dongden-alt/win-perf-governor-rs.git
cd win-perf-governor-rs
cargo build --release

# 1. Inspect your laptop's 4-Tier breakdown (100% read-only Dry-Run)
.\target\release\win-perf-governor.exe

# 2. Reclaim gigabytes right now (Safe Trim + EcoQoS, 0 kills)
.\target\release\win-perf-governor.exe --trim-now

# 3. Launch background daemon + Live Tactical Dashboard at http://127.0.0.1:10905/ui
.\target\release\win-perf-governor-gui.exe
```

### Option 2: Reversible Windows 11 `HKCU` Bloat Toggle (Zero Admin Needed)

Safely disables Start Menu Bing Web Search (`SearchHost` RAM hog), `WidgetService` background prelaunch, `PhoneExperienceHost`, silent consumer app installs, and GameDVR capture buffers — backing up your exact original values to `%LOCALAPPDATA%\WinPerfGovernor\win11-bloat-backup.json` first:

```powershell
# Apply safe user-scope debloat
.\target\release\win-perf-governor.exe --debloat-win11

# Restore your exact original Windows 11 registry values anytime
.\target\release\win-perf-governor.exe --restore-win11
```

---

## 🧠 Bonus: Shrink 15–20 AI MCP Servers from `850 MB` to `26 MB`

If your AI IDE launches `node` MCP `stdio` proxy scripts toward a local HTTP MCP hub, each idle `node.exe` instance burns `~45–55 MB` of V8 heap. Point your `mcp_config.json` at **`mcp-wake-stdio.exe` (`398 KB`, `< 2 MB` RAM)**:

```json
{
  "mcpServers": {
    "my-code-search-mcp": {
      "type": "stdio",
      "command": "C:/Tools/win-perf-governor/mcp-wake-stdio.exe",
      "args": ["my-code-search-mcp"],
      "env": {
        "MCP_MANIFEST_PATH": "C:/Tools/win-perf-governor/mcp-schema-manifest.json",
        "MCP_WAKE_HUB_PORT": "6975"
      }
    }
  }
}
```

- Answers `initialize`, `ping`, `tools/list`, `resources/list`, and `prompts/list` locally in **`< 50 µs`** without waking any backend server.
- Wakes and forwards `tools/call` over HTTP/1.1 only when an agent actually invokes a tool.

---

## 💾 Bonus 2: Anti-Overkill `4-of-4` Stale Git & SSD/HDD Reclaimer

Developer drives quietly accumulate **`5 – 20 GB`** of bloated `.git/objects` packs and forgotten temporary clones — yet naive disk cleaners risk deleting uncommitted local work. `win-perf-governor-rs` brings the same **Anti-Overkill** proof engine to your SSD/HDD (via CLI and `http://127.0.0.1:10905/ui`):

```powershell
# 1. Audit all Git repos (.git size, build artifacts, and 4-of-4 safety proofs)
.\target\release\win-perf-governor.exe --scan-git --git-root D:\Projects

# 2. Lossless .git compaction (git worktree prune + git gc --prune=30.days.ago -> 0 commits or files lost!)
.\target\release\win-perf-governor.exe --compact-git --git-root D:\Projects

# 3. Reclaim old clones ONLY when ALL 4 proofs pass:
#    (1) Inactive >= 60 days  (2) Clean working tree  (3) 0 stashes  (4) Remote exists & 0 unpushed commits
.\target\release\win-perf-governor.exe --purge-stale-git --stale-days 60
```

---

## ⚙️ Custom Policy Override (`%LOCALAPPDATA%\WinPerfGovernor\policy.json`)

Works out of the box with zero configuration. Power users can customize thresholds and protected ports via `%LOCALAPPDATA%\WinPerfGovernor\policy.json`:

```json
{
  "cpu_sample_ms": 220,
  "idle_cpu_threshold_pct": 0.5,
  "min_trim_working_set_mb": 22.0,
  "enable_ecoqos": true,
  "reap_orphans": false,
  "protect_listening_servers_from_ecoqos": true,
  "sacred_ports": [3000, 5173, 5432, 6379, 8000, 8080, 10905]
}
```

---

## 🔒 Security Architecture

- **Zero Elevation**: Uses `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION` and `HKCU` registry keys only.
- **Hardened Localhost UI (`127.0.0.1:10905`)**: Enforces DNS-rebinding `Host` validation, `Sec-Fetch-Site` / `Origin` CSRF guards, `64 KB` payload caps, and strict HTML output escaping.

## 📄 License

MIT © Blacksand Labs
