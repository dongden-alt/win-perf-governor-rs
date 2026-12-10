//! Tactical Web UI for `win-perf-governor` (`http://127.0.0.1:10905/ui`).

pub const GOVERNOR_UI_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>WinPerfGovernor — Non-Destructive Rust Windows 11 Governor</title>
<style>
  :root {
    --bg: #0b0e14;
    --panel: #121722;
    --border: #20293a;
    --text: #e6edf7;
    --muted: #8a99b2;
    --green: #22c55e;
    --cyan: #38bdf8;
    --amber: #f59e0b;
    --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  .wrap { max-width: 1180px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 18px;
  }
  h1 { font-size: 20px; margin: 0; letter-spacing: -0.01em; }
  .sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
  .btns { display: flex; flex-wrap: wrap; gap: 8px; }
  button {
    background: #1a2233;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 8px 14px;
    font-weight: 600;
    cursor: pointer;
  }
  button.primary { background: #15803d; border-color: #22c55e; }
  button:hover { filter: brightness(1.12); }
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .k { color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; }
  .v { font-size: 24px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }
  table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
  th, td {
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    font-size: 12.5px;
  }
  th { color: var(--muted); font-weight: 600; background: #0f141e; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
  }
  .sacred { background: rgba(56,189,248,0.15); color: var(--cyan); }
  .idle_background { background: rgba(34,197,94,0.16); color: var(--green); }
  .structural_shrink { background: rgba(245,158,11,0.16); color: var(--amber); }
  .provable_orphan { background: rgba(239,68,68,0.18); color: var(--red); }
  .protected_active_or_dirty { background: rgba(56,189,248,0.15); color: var(--cyan); }
  .bloated_compactable { background: rgba(245,158,11,0.16); color: var(--amber); }
  .provable_stale_clone_4_of_4 { background: rgba(239,68,68,0.18); color: var(--red); }
  .section-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    background: #0f141e;
  }
  .section-title { font-size: 14.5px; font-weight: 700; }
  button.danger { background: #7f1d1d; border-color: #ef4444; }
  #toast { color: var(--green); font-size: 12.5px; margin-bottom: 12px; min-height: 18px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>WinPerfGovernor — Non-Destructive Rust Windows 11 Governor</h1>
      <div class="sub">Trim &amp; EcoQoS by Default · 4-of-4 Orphan Proof · Zero Active Session Kills</div>
    </div>
    <div class="btns">
      <button class="primary" id="btnTrim">Safe Trim + EcoQoS Now</button>
      <button id="btnRefresh">Inspect (Dry-Run)</button>
      <button id="btnDebloat">Disable Win11 Bloat</button>
      <button id="btnRestore">Restore Win11 Defaults</button>
    </div>
  </header>
  <div id="toast"></div>
  <div class="cards">
    <div class="card"><div class="k">RAM Used / Total</div><div class="v" id="mUsed">--</div></div>
    <div class="card"><div class="k">Free Physical RAM</div><div class="v" id="mFree">--</div></div>
    <div class="card"><div class="k">Last Sweep Freed</div><div class="v" id="mFreed">0.0 MB</div></div>
    <div class="card"><div class="k">Tier Breakdown (S / T1 / T2 / T3)</div><div class="v" id="mTiers">--</div></div>
  </div>
  <div class="panel">
    <table>
      <thead>
        <tr>
          <th>PID</th>
          <th>Process</th>
          <th>RAM (MB)</th>
          <th>CPU %</th>
          <th>Tier</th>
          <th>Ports</th>
          <th>Classification Proof</th>
        </tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
  </div>

  <div class="panel" style="margin-top: 20px;">
    <div class="section-bar">
      <div>
        <div class="section-title">Git &amp; SSD/HDD Space Reclaimer (4-of-4 Anti-Overkill Guard)</div>
        <div class="sub" id="gitSummary">Click "Scan Git Disk Usage" to inspect .git bloat &amp; 4/4 verified stale clones.</div>
      </div>
      <div class="btns">
        <button id="btnGitScan">Scan Git Disk Usage</button>
        <button class="primary" id="btnGitCompact">Safe Compact .git (git gc, 0 Code Loss)</button>
        <button class="danger" id="btnGitPurge">Purge 4/4 Verified Stale Clones (&gt;=60d, Clean &amp; Pushed)</button>
      </div>
    </div>
    <table>
      <thead>
        <tr>
          <th>Repository Path</th>
          <th>.git (MB)</th>
          <th>Artifacts (MB)</th>
          <th>Age (d)</th>
          <th>Tier</th>
          <th>4-of-4 Safety Proof</th>
        </tr>
      </thead>
      <tbody id="gitRows"></tbody>
    </table>
  </div>
</div>
<script>
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function api(method, path, body) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  return await res.json();
}
function render(rep) {
  const m = rep.memory_after || rep.memory_before || {};
  document.getElementById('mUsed').textContent =
    `${((m.used_phys_mb||0)/1024).toFixed(2)} / ${((m.total_phys_mb||0)/1024).toFixed(2)} GB (${m.memory_load_pct||0}%)`;
  document.getElementById('mFree').textContent = `${((m.avail_phys_mb||0)/1024).toFixed(2)} GB`;
  const freed = Math.max(rep.process_working_set_freed_mb||0, rep.system_avail_gain_mb||0);
  document.getElementById('mFreed').textContent = `${freed.toFixed(1)} MB`;
  const c = rep.counts_by_tier || {};
  document.getElementById('mTiers').textContent =
    `${c.sacred||0} / ${c.idle_background||0} / ${c.structural_shrink||0} / ${c.provable_orphan||0}`;
  const tbody = document.getElementById('rows');
  tbody.innerHTML = '';
  for (const p of (rep.top_classified || []).slice(0, 40)) {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${Number(p.pid)||0}</td>
      <td><strong>${esc(p.name)}</strong>${p.is_foreground ? ' (FG)' : ''}</td>
      <td>${Number(p.working_set_mb||0).toFixed(1)}</td>
      <td>${Number(p.cpu_pct||0).toFixed(2)}%</td>
      <td><span class="badge ${esc(p.tier)}">${esc(p.tier)}</span></td>
      <td>${esc((p.listening_ports||[]).join(', ') || '-')}</td>
      <td>${esc(p.reason)}</td>`;
    tbody.appendChild(tr);
  }
}
async function refresh() {
  const rep = await api('GET', '/v1/status');
  render(rep);
}
document.getElementById('btnRefresh').onclick = refresh;
document.getElementById('btnTrim').onclick = async () => {
  document.getElementById('toast').textContent = 'Running non-destructive Safe Trim + EcoQoS sweep...';
  const rep = await api('POST', '/v1/sweep', { dry_run: false, reap_orphans: false });
  render(rep);
  document.getElementById('toast').textContent =
    `Trimmed ${rep.counts_by_tier.trimmed_count} background processes — freed ${rep.process_working_set_freed_mb.toFixed(1)} MB working set (0 processes killed).`;
};
document.getElementById('btnDebloat').onclick = async () => {
  const r = await api('POST', '/v1/win11/debloat', {});
  document.getElementById('toast').textContent =
    `Win11 safe debloat applied (${(r.applied_items||[]).length} HKCU rules, backup saved at ${r.backup_path}).`;
  await refresh();
};
document.getElementById('btnRestore').onclick = async () => {
  const r = await api('POST', '/v1/win11/restore', {});
  document.getElementById('toast').textContent =
    `Restored ${(r.applied_items||[]).length} Win11 registry values from backup.`;
};
function renderGit(rep) {
  document.getElementById('gitSummary').textContent =
    `${rep.total_repos||0} repos scanned · .git total: ${Number(rep.total_git_dir_mb||0).toFixed(1)} MB · artifacts: ${Number(rep.total_heavy_artifacts_mb||0).toFixed(1)} MB · compactable: ${rep.compactable_count||0} · 4/4 stale clones: ${rep.stale_clone_count||0} (${Number(rep.stale_reclaimable_mb||0).toFixed(1)} MB reclaimable)`;
  const tbody = document.getElementById('gitRows');
  tbody.innerHTML = '';
  for (const r of (rep.repos || [])) {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${esc(r.path)}</strong></td>
      <td>${Number(r.git_dir_mb||0).toFixed(1)}</td>
      <td>${Number(r.heavy_artifacts_mb||0).toFixed(1)}</td>
      <td>${Number(r.inactive_days||0)}</td>
      <td><span class="badge ${esc(r.tier)}">${esc(r.tier)}</span></td>
      <td>${esc(r.proof_summary)}</td>`;
    tbody.appendChild(tr);
  }
}
document.getElementById('btnGitScan').onclick = async () => {
  document.getElementById('toast').textContent = 'Scanning Git repositories for .git bloat & 4-of-4 stale clones...';
  const rep = await api('GET', '/v1/git/scan');
  renderGit(rep);
  document.getElementById('toast').textContent =
    `Git scan complete: ${rep.total_repos||0} repos (${rep.compactable_count||0} compactable, ${rep.stale_clone_count||0} 4/4 stale clones).`;
};
document.getElementById('btnGitCompact').onclick = async () => {
  document.getElementById('toast').textContent = 'Running lossless git worktree prune + git gc --prune=30.days.ago...';
  const r = await api('POST', '/v1/git/compact', {});
  document.getElementById('toast').textContent =
    `Compacted ${r.compacted_count||0}/${r.scanned_repos||0} Git repos — freed ${Number(r.total_freed_mb||0).toFixed(1)} MB (0 code loss).`;
  const rep = await api('GET', '/v1/git/scan');
  renderGit(rep);
};
document.getElementById('btnGitPurge').onclick = async () => {
  if (!confirm('Purge ONLY 4-of-4 verified stale Git clones (>=60d inactive, clean working tree, 0 stashes, 100% pushed to remote)?')) {
    return;
  }
  document.getElementById('toast').textContent = 'Re-verifying 4-of-4 proofs and purging stale Git clones...';
  const r = await api('POST', '/v1/git/purge-stale', { stale_days: 60, dry_run: false });
  document.getElementById('toast').textContent =
    `Purged ${r.purged_count||0}/${r.candidate_count||0} verified stale Git clones — freed ${Number(r.total_freed_mb||0).toFixed(1)} MB.`;
  const rep = await api('GET', '/v1/git/scan');
  renderGit(rep);
};
refresh();
</script>
</body>
</html>"##;
