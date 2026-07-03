"use strict";

// --------------------------------------------------------------------------
// Tiny helpers
// --------------------------------------------------------------------------
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const el = (tag, cls, html) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (html != null) e.innerHTML = html;
  return e;
};
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" }, ...opts,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch (_) {}
    throw new Error(msg);
  }
  return res.status === 204 ? null : res.json();
}
const fmtDur = (s) => s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
const fmtTime = (iso) => iso ? new Date(iso).toLocaleString() : "—";

// --------------------------------------------------------------------------
// State
// --------------------------------------------------------------------------
const state = {
  hosts: [],
  selected: new Set(),
  scans: {},          // host_id -> ScanResult
  currentInstall: null,
};

// --------------------------------------------------------------------------
// Navigation
// --------------------------------------------------------------------------
$$(".tab").forEach(t => t.addEventListener("click", () => switchView(t.dataset.view)));
function switchView(name) {
  $$(".tab").forEach(t => t.classList.toggle("active", t.dataset.view === name));
  $$(".view").forEach(v => v.classList.toggle("active", v.id === `view-${name}`));
  if (name === "vulns") loadVulns();
  if (name === "health") loadHealth();
  if (name === "apps") populateAppsHosts();
  if (name === "jobs") loadJobs();
  if (name === "plan") updatePlanTarget();
  if (name === "schedules") loadSchedules();
  if (name === "rollback") loadRestorePoints();
  if (name === "packages") loadPackages();
}

// --------------------------------------------------------------------------
// Fleet
// --------------------------------------------------------------------------
async function loadHosts() {
  state.hosts = await api("/api/hosts");
  // pull cached scans for cards that have facts
  await Promise.all(state.hosts.map(async h => {
    try { state.scans[h.id] = await api(`/api/scans/${h.id}`); } catch (_) {}
  }));
  renderFleet();
}

function renderFleet() {
  const grid = $("#fleet-grid");
  grid.innerHTML = "";
  $("#fleet-empty").classList.toggle("hidden", state.hosts.length > 0);

  for (const h of state.hosts) {
    const scan = state.scans[h.id];
    const reachable = h.reachable;
    const dot = reachable === true ? "ok" : reachable === false ? "bad" : "unknown";
    const card = el("div", "card" + (state.selected.has(h.id) ? " selected" : ""));
    card.innerHTML = `
      <div class="card-head">
        <input type="checkbox" data-id="${h.id}" ${state.selected.has(h.id) ? "checked" : ""}/>
        <div style="flex:1">
          <div class="host-name"><span class="dot ${dot}"></span>${esc(h.name)}</div>
          <div class="host-sub">${esc(h.address)} · ${esc(h.pretty_name || h.distro || "unscanned")}</div>
          <div style="margin-top:6px">
            <span class="distro-badge">${esc(h.pkg_manager || "?")}</span>
            ${h.group ? `<span class="tag">${esc(h.group)}</span>` : ""}
            ${h.role ? `<span class="tag">${esc(h.role)}</span>` : ""}
            ${h.canary ? `<span class="tag canary">canary</span>` : ""}
            ${h.reboot_required ? `<span class="tag reboot">reboot</span>` : ""}
          </div>
        </div>
      </div>
      <div class="stat-row">
        <div class="stat"><div class="n">${h.updates_count ?? 0}</div><div class="l">updates</div></div>
        <div class="stat"><div class="n" style="color:var(--high)">${h.security_count ?? 0}</div><div class="l">security</div></div>
        <div class="stat"><div class="n">${scan ? scan.vulnerabilities.length : 0}</div><div class="l">CVEs</div></div>
      </div>
      ${h.last_error ? `<div class="note">${esc(h.last_error)}</div>` : ""}
      <div class="host-sub">Last scan: ${fmtTime(h.last_scan)}</div>
      <div class="test-result hidden" data-testbox="${h.id}"></div>
      <div class="card-actions">
        <div class="menu-wrap">
          <button class="btn small menu-btn" data-menu="${h.id}">Actions ▾</button>
          <div class="menu hidden" data-menu-for="${h.id}">
            <button data-act="scan" data-id="${h.id}">Scan updates</button>
            <button data-act="health" data-id="${h.id}">Health check</button>
            <button data-act="test" data-id="${h.id}">Test connection</button>
            <button data-act="ssh" data-id="${h.id}">SSH terminal</button>
            <button data-act="script" data-id="${h.id}">Run script…</button>
            <button data-act="reboot" data-id="${h.id}">Reboot…</button>
            <button data-act="edit" data-id="${h.id}">Edit host</button>
            <div class="menu-sep"></div>
            <button data-act="remove" data-id="${h.id}" class="danger">Remove host</button>
          </div>
        </div>
      </div>`;
    grid.appendChild(card);
  }

  grid.querySelectorAll(".menu-btn").forEach(b =>
    b.addEventListener("click", (e) => { e.stopPropagation(); toggleMenu(b.dataset.menu); }));
  grid.querySelectorAll(".menu [data-act]").forEach(b =>
    b.addEventListener("click", () => hostAction(b.dataset.act, +b.dataset.id)));

  grid.querySelectorAll("input[type=checkbox]").forEach(cb =>
    cb.addEventListener("change", () => {
      const id = +cb.dataset.id;
      cb.checked ? state.selected.add(id) : state.selected.delete(id);
      renderFleet(); updateSelectionInfo();
    }));
  updateSelectionInfo();
}

// Per-host actions menu ------------------------------------------------------
function closeMenus(except) {
  $$(".menu").forEach(m => { if (m.dataset.menuFor !== except) m.classList.add("hidden"); });
}
function toggleMenu(id) {
  const m = document.querySelector(`.menu[data-menu-for="${id}"]`);
  const wasHidden = m.classList.contains("hidden");
  closeMenus();
  m.classList.toggle("hidden", !wasHidden);
}
document.addEventListener("click", () => closeMenus());

async function hostAction(act, id) {
  closeMenus();
  const host = state.hosts.find(h => h.id === id);
  const name = host ? host.name : String(id);
  switch (act) {
    case "scan": startScan([id]); break;
    case "health": startHealth([id]); break;
    case "test": testHostCard(id); break;
    case "ssh": openTerminal(id); break;
    case "script": openScript([id], [name]); break;
    case "reboot": rebootHosts([id], [name]); break;
    case "edit": openEditHost(host); break;
    case "remove":
      if (!confirm(`Remove host "${name}"?\n\nThis deletes it from MLinux (the machine itself is not touched).`)) return;
      await api(`/api/hosts/${id}`, { method: "DELETE" });
      state.selected.delete(id);
      await loadHosts();
      break;
  }
}

function updateSelectionInfo() {
  $("#selection-info").textContent = `${state.selected.size} selected`;
  const badge = state.hosts.reduce((n, h) => n + (h.security_count || 0), 0);
  $("#vuln-badge").textContent = badge;
  $("#vuln-badge").classList.toggle("hidden", badge === 0);
}

$("#select-all").addEventListener("change", (e) => {
  state.selected = e.target.checked ? new Set(state.hosts.map(h => h.id)) : new Set();
  renderFleet();
});
$("#btn-scan-all").addEventListener("click", () => startScan(state.hosts.map(h => h.id)));
$("#btn-scan-selected").addEventListener("click", () => {
  if (state.selected.size === 0) return alert("Select hosts first");
  startScan([...state.selected]);
});

// ---- Run script -----------------------------------------------------------
let scriptTargets = [];
function openScript(ids, names) {
  if (!ids.length) return alert("Select hosts first (checkboxes)");
  scriptTargets = ids;
  $("#script-host-info").textContent = `Target: ${names.join(", ")}`;
  $("#script-error").textContent = "";
  $("#modal-script").classList.remove("hidden");
}
$("#btn-run-script").addEventListener("click", () =>
  openScript([...state.selected], state.hosts.filter(h => state.selected.has(h.id)).map(h => h.name)));
$("#script-cancel").addEventListener("click", () => $("#modal-script").classList.add("hidden"));
$("#script-go").addEventListener("click", async () => {
  const script = $("#script-body").value;
  if (!script.trim()) { $("#script-error").textContent = "Script is empty"; return; }
  try {
    const { job_id } = await api("/api/run-script", {
      method: "POST",
      body: JSON.stringify({ host_ids: scriptTargets, script, become: $("#script-become").checked }),
    });
    $("#modal-script").classList.add("hidden");
    openDrawer(job_id, "Run script", () => loadHosts());
  } catch (e) { $("#script-error").textContent = e.message; }
});

// ---- Reboot ---------------------------------------------------------------
async function rebootHosts(ids, names) {
  if (!ids.length) return alert("Select hosts first (checkboxes)");
  if (!confirm(`Reboot ${ids.length} host(s)?\n\n${names.join(", ")}`)) return;
  const { job_id } = await api("/api/reboot", {
    method: "POST", body: JSON.stringify({ host_ids: ids }),
  });
  openDrawer(job_id, "Reboot", () => loadHosts());
}
$("#btn-reboot-selected").addEventListener("click", () =>
  rebootHosts([...state.selected], state.hosts.filter(h => state.selected.has(h.id)).map(h => h.name)));

async function startScan(ids) {
  if (!ids.length) return alert("No hosts to scan");
  const { job_id } = await api("/api/scan", {
    method: "POST", body: JSON.stringify({ host_ids: ids }),
  });
  openDrawer(job_id, "Scanning", () => loadHosts());
}

// --------------------------------------------------------------------------
// Vulnerabilities
// --------------------------------------------------------------------------
async function loadVulns() {
  const data = await api("/api/vulnerabilities");
  const tb = $("#vuln-table tbody");
  tb.innerHTML = "";
  if (!data.vulnerabilities.length) {
    tb.innerHTML = `<tr><td colspan="5" class="muted">No vulnerabilities found. Scan hosts first.</td></tr>`;
    return;
  }
  for (const v of data.vulnerabilities) {
    const tr = el("tr");
    tr.innerHTML = `
      <td><span class="sev ${v.severity}">${v.severity}</span></td>
      <td>${esc(v.cve)}</td>
      <td>${esc(v.package)}</td>
      <td>${esc(v.fixed_version || "—")}</td>
      <td>${esc(v.host_name)}</td>`;
    tb.appendChild(tr);
  }
}
$("#btn-refresh-vulns").addEventListener("click", loadVulns);

// --------------------------------------------------------------------------
// Health / log diagnostics
// --------------------------------------------------------------------------
const RISK_SEV = { critical: "critical", high: "high", medium: "medium", low: "low", none: "low" };
let healthReports = {};

async function loadHealth() {
  const data = await api("/api/health");
  healthReports = {};
  data.reports.forEach(r => { healthReports[r.host_id] = r; });
  $("#health-info").textContent = data.at_risk
    ? `${data.at_risk} host(s) at risk` : (data.reports.length ? "all clear" : "");
  $("#health-badge").textContent = data.at_risk;
  $("#health-badge").classList.toggle("hidden", !data.at_risk);
  const tb = $("#health-table tbody");
  tb.innerHTML = "";
  if (!data.reports.length) {
    tb.innerHTML = `<tr><td colspan="7" class="muted">No health scans yet. Click “Scan all”.</td></tr>`;
    return;
  }
  for (const r of data.reports) {
    if (!r.ok) {
      const tr = el("tr");
      tr.innerHTML = `<td><span class="sev unknown">error</span></td><td><b>${esc(r.host_name)}</b></td>
        <td colspan="4" class="error">${esc(r.error || "scan failed")}</td>
        <td><button class="btn small" data-hrun="${r.host_id}">Retry</button></td>`;
      tb.appendChild(tr); continue;
    }
    const cats = [...new Set(r.findings.slice(0, 4).map(f => f.category))].join(", ");
    const tr = el("tr");
    tr.innerHTML = `
      <td><span class="sev ${RISK_SEV[r.risk] || "low"}">${r.risk}</span></td>
      <td><b>${esc(r.host_name)}</b></td>
      <td>${esc(r.system_state || "—")}</td>
      <td>${r.findings.length}</td>
      <td class="muted">${esc(cats || "clean")}</td>
      <td>${fmtTime(r.checked_at)}</td>
      <td style="white-space:nowrap">
        <button class="btn small" data-hview="${r.host_id}">Details</button>
        <button class="btn ghost small" data-hrun="${r.host_id}">Rescan</button>
      </td>`;
    tb.appendChild(tr);
  }
  tb.querySelectorAll("[data-hview]").forEach(b =>
    b.addEventListener("click", () => openHealthModal(healthReports[b.dataset.hview])));
  tb.querySelectorAll("[data-hrun]").forEach(b =>
    b.addEventListener("click", () => startHealth([+b.dataset.hrun])));
}

async function startHealth(ids) {
  if (!ids || !ids.length) return alert("No hosts selected");
  const { job_id } = await api("/api/health/scan", {
    method: "POST", body: JSON.stringify({ host_ids: ids }),
  });
  openDrawer(job_id, "Health / log scan", () => { loadHealth(); loadHosts(); });
}

function openHealthModal(r) {
  if (!r) return;
  $("#hd-host").textContent = r.host_name;
  const risk = $("#hd-risk");
  risk.textContent = r.risk; risk.className = `sev ${RISK_SEV[r.risk] || "low"}`;
  $("#hd-meta").innerHTML = `systemd state: <b>${esc(r.system_state || "n/a")}</b> · `
    + `${r.findings.length} finding(s) · checked ${fmtTime(r.checked_at)}`
    + (r.failed_units.length ? `<br>Failed units: ${esc(r.failed_units.join(", "))}` : "");
  const fd = $("#hd-findings");
  if (!r.findings.length) {
    fd.innerHTML = `<div class="note" style="border-color:var(--green)">No instability indicators found in the logs.</div>`;
  } else {
    fd.innerHTML = r.findings.map(f => `
      <div class="finding">
        <span class="sev ${f.severity}">${f.severity}</span>
        <b>${esc(f.title)}</b> <span class="tag">${esc(f.category)}</span>
        ${f.count > 1 ? `<span class="muted">×${f.count}</span>` : ""}
        ${f.source ? `<span class="muted"> · ${esc(f.source)}</span>` : ""}
        ${f.detail ? `<div class="muted">${esc(f.detail)}</div>` : ""}
        ${f.sample ? `<div class="log-sample">${esc(f.sample)}</div>` : ""}
      </div>`).join("");
  }
  $("#modal-health").classList.remove("hidden");
}
$("#hd-close").addEventListener("click", () => $("#modal-health").classList.add("hidden"));
$("#btn-health-all").addEventListener("click", () => startHealth(state.hosts.map(h => h.id)));
$("#btn-health-selected").addEventListener("click", () => {
  if (state.selected.size === 0) return alert("Select hosts in Fleet first");
  startHealth([...state.selected]);
});
$("#btn-health-refresh").addEventListener("click", loadHealth);

// --------------------------------------------------------------------------
// Plan & Upgrade
// --------------------------------------------------------------------------
function planTargets() {
  return state.selected.size ? [...state.selected] : null;
}
function updatePlanTarget() {
  const n = state.selected.size;
  $("#plan-target-info").textContent = n
    ? `Plan covers ${n} selected host(s).`
    : "Plan covers all scanned hosts (select hosts in Fleet to narrow).";
}
function planRequest() {
  return {
    host_ids: planTargets(),
    strategy: $("#plan-strategy").value,
    security_only: $("#plan-security-only").checked,
    max_group_parallel: +$("#plan-parallel").value || 1,
    reboot: $("#plan-reboot").value,
  };
}

$("#btn-build-plan").addEventListener("click", async () => {
  const plan = await api("/api/plan", {
    method: "POST", body: JSON.stringify(planRequest()),
  });
  renderPlan(plan);
  $("#btn-execute").disabled = plan.total_hosts === 0;
});

function renderPlan(plan) {
  const out = $("#plan-output");
  out.innerHTML = "";
  const cards = el("div", "summary-cards");
  cards.innerHTML = `
    <div class="summary-card"><div class="n">${plan.total_hosts}</div><div class="l">hosts</div></div>
    <div class="summary-card"><div class="n">${plan.total_updates}</div><div class="l">updates</div></div>
    <div class="summary-card"><div class="n" style="color:var(--high)">${plan.total_security}</div><div class="l">security</div></div>
    <div class="summary-card"><div class="n">${plan.phases.length}</div><div class="l">phases</div></div>
    <div class="summary-card"><div class="n">${fmtDur(plan.est_wallclock_s)}</div><div class="l">est. wallclock</div></div>
    <div class="summary-card"><div class="n" style="color:var(--red)">${plan.reboots_required}</div><div class="l">reboots</div></div>`;
  out.appendChild(cards);

  for (const note of plan.notes) out.appendChild(el("div", "note", esc(note)));

  for (const ph of plan.phases) {
    const div = el("div", "phase");
    let hostsHtml = ph.hosts.map(h => `
      <div class="phase-host">
        <span><b>${esc(h.host_name)}</b>
          <span class="sev ${h.highest_severity}" style="margin-left:6px">${h.highest_severity}</span>
        </span>
        <span class="muted">${h.updates} upd · ${h.security} sec ·
          ${h.reboot_required ? "reboot · " : ""}downtime ~${fmtDur(h.est_downtime_s)}</span>
      </div>`).join("");
    div.innerHTML = `
      <div class="phase-head">
        <span class="phase-num">${ph.index + 1}</span>
        <div style="flex:1"><b>${esc(ph.title)}</b><div class="muted">${esc(ph.reason)}</div></div>
        <span class="muted">${ph.parallel ? "parallel" : "sequential"} · ~${fmtDur(ph.est_duration_s)}</span>
      </div>${hostsHtml}`;
    out.appendChild(div);
  }
}

$("#btn-dry-run").addEventListener("click", () => runUpgrade(true));
$("#btn-execute").addEventListener("click", () => {
  if (confirm("Execute the upgrade on the planned hosts?")) runUpgrade(false);
});
async function runUpgrade(dryRun) {
  const { job_id } = await api("/api/upgrade", {
    method: "POST",
    body: JSON.stringify({ plan: planRequest(), dry_run: dryRun }),
  });
  openDrawer(job_id, dryRun ? "Dry-run upgrade" : "Upgrade", () => loadHosts());
}

// --------------------------------------------------------------------------
// Apps
// --------------------------------------------------------------------------
function populateAppsHosts() {
  const sel = $("#apps-host");
  sel.innerHTML = "";
  for (const h of state.hosts) {
    if (!h.pkg_manager) continue;
    const o = el("option");
    o.value = h.id; o.textContent = `${h.name} (${h.pkg_manager})`;
    sel.appendChild(o);
  }
  if (!sel.options.length) {
    sel.innerHTML = `<option disabled>Scan a host first</option>`;
  }
}
$("#btn-search").addEventListener("click", searchApps);
$("#apps-query").addEventListener("keydown", e => { if (e.key === "Enter") searchApps(); });

async function searchApps() {
  const hostId = $("#apps-host").value;
  const q = $("#apps-query").value.trim();
  if (!hostId || !q) return;
  const tb = $("#apps-table tbody");
  tb.innerHTML = `<tr><td colspan="5" class="muted">Searching…</td></tr>`;
  try {
    const data = await api(`/api/search?host_id=${hostId}&q=${encodeURIComponent(q)}`);
    tb.innerHTML = "";
    if (!data.results.length) {
      tb.innerHTML = `<tr><td colspan="5" class="muted">No matches.</td></tr>`;
      return;
    }
    for (const app of data.results) {
      const tr = el("tr");
      tr.innerHTML = `
        <td><b>${esc(app.name)}</b></td>
        <td>${esc(app.version || "—")}</td>
        <td>${esc(app.summary || "")}</td>
        <td>${app.installed ? '<span class="pill success">installed</span>' : '<span class="muted">available</span>'}</td>
        <td><button class="btn small" data-install="${esc(app.name)}">Install</button></td>`;
      tb.appendChild(tr);
    }
    tb.querySelectorAll("[data-install]").forEach(b =>
      b.addEventListener("click", () => openInstall(b.dataset.install, hostId)));
  } catch (e) {
    tb.innerHTML = `<tr><td colspan="5" class="error">${esc(e.message)}</td></tr>`;
  }
}

function openInstall(pkg, hostId) {
  state.currentInstall = { pkg, hostId };
  const host = state.hosts.find(h => h.id == hostId);
  $("#install-pkg").textContent = pkg;
  $("#install-host-info").textContent =
    `Target: ${host.name} (${host.pkg_manager})`;
  ["i-version", "i-repo", "i-extra"].forEach(id => $("#" + id).value = "");
  ["i-norec", "i-reinstall", "i-downgrade"].forEach(id => $("#" + id).checked = false);
  $("#modal-install").classList.remove("hidden");
}
$("#install-cancel").addEventListener("click", () => $("#modal-install").classList.add("hidden"));
$("#install-go").addEventListener("click", () => doInstall(false));
$("#install-dry").addEventListener("click", () => doInstall(true));

async function doInstall(dryRun) {
  const { pkg, hostId } = state.currentInstall;
  const options = {
    packages: [pkg],
    version: $("#i-version").value.trim() || null,
    from_repo: $("#i-repo").value.trim() || null,
    no_recommends: $("#i-norec").checked,
    reinstall: $("#i-reinstall").checked,
    allow_downgrade: $("#i-downgrade").checked,
    dry_run: dryRun,
    extra_flags: $("#i-extra").value.trim() ? $("#i-extra").value.trim().split(/\s+/) : [],
  };
  const { job_id } = await api("/api/install", {
    method: "POST", body: JSON.stringify({ host_ids: [+hostId], options }),
  });
  $("#modal-install").classList.add("hidden");
  openDrawer(job_id, `${dryRun ? "Dry-run install" : "Install"} ${pkg}`, () => loadHosts());
}

// --------------------------------------------------------------------------
// SSH connectivity self-test
// --------------------------------------------------------------------------
function renderTest(box, r, testing) {
  box.classList.remove("hidden", "ok", "bad", "testing");
  if (testing) { box.classList.add("testing"); box.textContent = "Testing connection…"; return; }
  box.classList.add(r.ok ? "ok" : "bad");
  if (r.ok) {
    const sudo = r.become_ok === null ? "" :
      ` · sudo: ${r.become_ok ? "ok" : "FAILED"}`;
    box.innerHTML = `✓ Connected in ${r.latency_ms}ms · ${esc(r.pretty_name || r.distro || "")} `
      + `<span class="distro-badge">${esc(r.pkg_manager || "?")}</span>${sudo}`;
  } else {
    box.innerHTML = `✗ ${esc(r.error || "unreachable")} (${r.latency_ms ?? "?"}ms)`;
  }
}

async function testHostCard(id) {
  const box = document.querySelector(`[data-testbox="${id}"]`);
  renderTest(box, null, true);
  try { renderTest(box, await api(`/api/hosts/${id}/test`, { method: "POST" })); }
  catch (e) { renderTest(box, { ok: false, error: e.message }); }
}

$("#host-test").addEventListener("click", async () => {
  const box = $("#host-test-result");
  renderTest(box, null, true);
  try { renderTest(box, await api("/api/hosts/test", { method: "POST", body: JSON.stringify(hostFormBody()) })); }
  catch (e) { renderTest(box, { ok: false, error: e.message }); }
});

// --------------------------------------------------------------------------
// Schedules (maintenance-window auto-upgrades)
// --------------------------------------------------------------------------
async function loadSchedules() {
  const data = await api("/api/schedules");
  const tb = $("#sched-table tbody");
  tb.innerHTML = "";
  if (!data.schedules.length) {
    tb.innerHTML = `<tr><td colspan="8" class="muted">No schedules. Click “New schedule”.</td></tr>`;
    return;
  }
  for (const s of data.schedules) {
    const scope = s.target_type === "group" ? esc(s.target_group || "?")
      : s.target_type === "hosts" ? `${(s.host_ids || []).length} host(s)` : "all";
    const tr = el("tr");
    tr.innerHTML = `
      <td><span class="pill ${s.enabled ? "success" : "cancelled"}">${s.enabled ? "on" : "off"}</span></td>
      <td><b>${esc(s.name)}</b>${s.dry_run ? ' <span class="tag">dry</span>' : ""}${s.security_only ? ' <span class="tag">sec</span>' : ""}</td>
      <td><code>${esc(s.cron)}</code></td>
      <td>${esc(s.target_type)}</td>
      <td>${scope}</td>
      <td>${s.next_run ? esc(s.next_run.replace("T", " ")) : "—"}</td>
      <td>${s.last_run ? fmtTime(s.last_run) : "never"}</td>
      <td style="white-space:nowrap">
        <button class="btn small" data-run="${s.id}">Run now</button>
        <button class="btn ghost small" data-edit="${s.id}">Edit</button>
        <button class="btn ghost small" data-delsched="${s.id}">✕</button>
      </td>`;
    tb.appendChild(tr);
  }
  tb.querySelectorAll("[data-run]").forEach(b => b.addEventListener("click", async () => {
    const { job_id } = await api(`/api/schedules/${b.dataset.run}/run`, { method: "POST" });
    switchView("jobs");
    openDrawer(job_id, "Scheduled upgrade (manual run)", () => loadHosts());
  }));
  tb.querySelectorAll("[data-edit]").forEach(b =>
    b.addEventListener("click", () => openScheduleModal(data.schedules.find(s => s.id == b.dataset.edit))));
  tb.querySelectorAll("[data-delsched]").forEach(b => b.addEventListener("click", async () => {
    if (!confirm("Delete this schedule?")) return;
    await api(`/api/schedules/${b.dataset.delsched}`, { method: "DELETE" });
    loadSchedules();
  }));
}

let editingScheduleId = null;
function openScheduleModal(s) {
  editingScheduleId = s ? s.id : null;
  $("#sched-title").textContent = s ? "Edit schedule" : "New schedule";
  $("#s-name").value = s?.name || "";
  $("#s-cron").value = s?.cron || "0 2 * * 0";
  $("#s-target").value = s?.target_type || "all";
  $("#s-group").value = s?.target_group || "";
  $("#s-strategy").value = s?.strategy || "rolling";
  $("#s-parallel").value = s?.max_group_parallel || 1;
  $("#s-reboot").value = s?.reboot || "if_required";
  $("#s-window").value = s?.window_minutes || 120;
  $("#s-security").checked = s ? s.security_only : true;
  $("#s-enabled").checked = s ? s.enabled : true;
  $("#s-dry").checked = s ? s.dry_run : false;
  toggleSchedGroup();
  $("#sched-error").textContent = "";
  $("#modal-schedule").classList.remove("hidden");
}
function toggleSchedGroup() {
  $("#wrap-s-group").classList.toggle("hidden", $("#s-target").value !== "group");
}
$("#s-target").addEventListener("change", toggleSchedGroup);
$("#btn-add-schedule").addEventListener("click", () => openScheduleModal(null));
$("#sched-cancel").addEventListener("click", () => $("#modal-schedule").classList.add("hidden"));
$("#sched-save").addEventListener("click", async () => {
  const body = {
    name: $("#s-name").value.trim(),
    cron: $("#s-cron").value.trim(),
    enabled: $("#s-enabled").checked,
    window_minutes: +$("#s-window").value || 120,
    target_type: $("#s-target").value,
    target_group: $("#s-group").value.trim() || null,
    host_ids: $("#s-target").value === "hosts" ? [...state.selected] : null,
    strategy: $("#s-strategy").value,
    security_only: $("#s-security").checked,
    max_group_parallel: +$("#s-parallel").value || 1,
    reboot: $("#s-reboot").value,
    dry_run: $("#s-dry").checked,
  };
  if (!body.name) { $("#sched-error").textContent = "Name is required"; return; }
  if (body.target_type === "hosts" && !body.host_ids.length) {
    $("#sched-error").textContent = "Select hosts in the Fleet tab first"; return;
  }
  try {
    const url = editingScheduleId ? `/api/schedules/${editingScheduleId}` : "/api/schedules";
    await api(url, { method: editingScheduleId ? "PUT" : "POST", body: JSON.stringify(body) });
    $("#modal-schedule").classList.add("hidden");
    loadSchedules();
  } catch (e) { $("#sched-error").textContent = e.message; }
});

// --------------------------------------------------------------------------
// Rollback / restore points
// --------------------------------------------------------------------------
async function loadRestorePoints() {
  const data = await api("/api/restore-points");
  const tb = $("#rp-table tbody");
  tb.innerHTML = "";
  if (!data.restore_points.length) {
    tb.innerHTML = `<tr><td colspan="6" class="muted">No restore points yet. They are captured before each real upgrade.</td></tr>`;
    return;
  }
  for (const rp of data.restore_points) {
    const pkgs = Object.entries(rp.packages).map(([n, v]) => `${n}=${v}`).join(", ");
    const tr = el("tr");
    tr.innerHTML = `
      <td>${fmtTime(rp.created_at)}</td>
      <td><b>${esc(rp.host_name)}</b></td>
      <td><span class="distro-badge">${esc(rp.pkg_manager)}</span></td>
      <td title="${esc(pkgs)}">${Object.keys(rp.packages).length} pkg — <span class="muted">${esc(pkgs.slice(0, 60))}${pkgs.length > 60 ? "…" : ""}</span></td>
      <td class="muted">${esc(rp.note || "")}</td>
      <td style="white-space:nowrap">
        <button class="btn small danger" data-rollback="${rp.id}">Roll back</button>
        <button class="btn ghost small" data-delrp="${rp.id}">✕</button>
      </td>`;
    tb.appendChild(tr);
  }
  tb.querySelectorAll("[data-rollback]").forEach(b => b.addEventListener("click", async () => {
    if (!confirm("Roll back these packages to their pre-upgrade versions?")) return;
    const { job_id } = await api("/api/rollback", {
      method: "POST", body: JSON.stringify({ restore_point_id: b.dataset.rollback }) });
    switchView("jobs");
    openDrawer(job_id, "Rollback", () => loadHosts());
  }));
  tb.querySelectorAll("[data-delrp]").forEach(b => b.addEventListener("click", async () => {
    await api(`/api/restore-points/${b.dataset.delrp}`, { method: "DELETE" });
    loadRestorePoints();
  }));
}
$("#btn-refresh-rp").addEventListener("click", loadRestorePoints);

// --------------------------------------------------------------------------
// Packages (upload → scan → disclaimer → install)
// --------------------------------------------------------------------------
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
function maxSeverity(findings) {
  return (findings || []).reduce((m, f) => SEV_RANK[f.severity] > SEV_RANK[m] ? f.severity : m, "unknown");
}
function isBlocking(pkg) {
  return (pkg.findings || []).some(f => ["critical", "high", "medium"].includes(f.severity));
}
function fmtSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}

async function loadPackages() {
  const data = await api("/api/packages");
  const tb = $("#pkg-table tbody");
  tb.innerHTML = "";
  if (!data.packages.length) {
    tb.innerHTML = `<tr><td colspan="7" class="muted">No uploaded packages yet.</td></tr>`;
    return;
  }
  for (const p of data.packages) {
    const blocking = isBlocking(p);
    const ready = !blocking || p.acknowledged;
    const sev = maxSeverity(p.findings);
    const scanCell = p.scan_status === "clean"
      ? `<span class="sev low">clean</span>`
      : p.scan_status === "error" ? `<span class="sev high">error</span>`
      : `<span class="sev ${sev}">${p.findings.length} finding(s)</span>`;
    const tr = el("tr");
    tr.innerHTML = `
      <td><b>${esc(p.filename)}</b><div class="host-sub">${esc(p.sha256.slice(0, 16))}…</div></td>
      <td>${esc(p.name || "?")} ${p.version ? esc(p.version) : ""}<br><span class="muted">${esc(p.arch || "")}</span></td>
      <td>${esc(p.pkg_type)}</td>
      <td>${fmtSize(p.size)}</td>
      <td>${scanCell}</td>
      <td>${ready ? '<span class="pill success">ready</span>' : '<span class="pill failed">review</span>'}</td>
      <td style="white-space:nowrap">
        <button class="btn small" data-pkg-scan="${p.id}">Details</button>
        <button class="btn small primary" data-pkg-install="${p.id}">Install</button>
        <button class="btn ghost small" data-pkg-del="${p.id}">✕</button>
      </td>`;
    tb.appendChild(tr);
  }
  tb.querySelectorAll("[data-pkg-scan]").forEach(b =>
    b.addEventListener("click", () => openScanModal(data.packages.find(p => p.id === b.dataset.pkgScan))));
  tb.querySelectorAll("[data-pkg-install]").forEach(b =>
    b.addEventListener("click", () => installPackage(data.packages.find(p => p.id === b.dataset.pkgInstall))));
  tb.querySelectorAll("[data-pkg-del]").forEach(b =>
    b.addEventListener("click", async () => {
      if (!confirm("Delete this uploaded package?")) return;
      await api(`/api/packages/${b.dataset.pkgDel}`, { method: "DELETE" });
      loadPackages();
    }));
}

$("#pkg-upload").addEventListener("click", async () => {
  const input = $("#pkg-file");
  const file = input.files[0];
  const status = $("#pkg-upload-status");
  if (!file) { status.textContent = "Choose a file first."; return; }
  status.textContent = `Uploading & scanning ${file.name}…`;
  try {
    const res = await fetch(`/api/packages?filename=${encodeURIComponent(file.name)}`, {
      method: "POST", body: file,
    });
    if (!res.ok) throw new Error((await res.json()).detail || res.statusText);
    const pkg = await res.json();
    status.textContent = "";
    input.value = "";
    await loadPackages();
    openScanModal(pkg);                 // show scan results + disclaimer immediately
  } catch (e) { status.textContent = "Error: " + e.message; }
});

let scanPkg = null;
function openScanModal(pkg) {
  scanPkg = pkg;
  const blocking = isBlocking(pkg);
  $("#ps-name").textContent = pkg.filename;
  $("#ps-meta").innerHTML = `${esc(pkg.name || "")} ${esc(pkg.version || "")} · ${esc(pkg.pkg_type)} · ${fmtSize(pkg.size)}<br>SHA-256: <code>${esc(pkg.sha256)}</code>`;
  const fdiv = $("#ps-findings");
  if (!pkg.findings.length) {
    fdiv.innerHTML = `<div class="note" style="border-color:var(--green)">No issues found by structural checks.</div>`;
  } else {
    fdiv.innerHTML = pkg.findings.map(f =>
      `<div class="finding"><span class="sev ${f.severity}">${f.severity}</span> <b>${esc(f.title)}</b>${f.detail ? `<div class="muted">${esc(f.detail)}</div>` : ""}</div>`).join("");
  }
  const needsDisclaimer = blocking && !pkg.acknowledged;
  $("#ps-disclaimer").classList.toggle("hidden", !needsDisclaimer);
  $("#ps-exit").classList.toggle("hidden", !needsDisclaimer);
  $("#ps-continue").classList.toggle("hidden", !needsDisclaimer);
  $("#ps-done").classList.toggle("hidden", needsDisclaimer);
  $("#modal-pkgscan").classList.remove("hidden");
}
$("#ps-done").addEventListener("click", () => $("#modal-pkgscan").classList.add("hidden"));
$("#ps-exit").addEventListener("click", async () => {
  await api(`/api/packages/${scanPkg.id}/acknowledge`, { method: "POST", body: JSON.stringify({ proceed: false }) });
  $("#modal-pkgscan").classList.add("hidden");
  loadPackages();
});
$("#ps-continue").addEventListener("click", async () => {
  await api(`/api/packages/${scanPkg.id}/acknowledge`, { method: "POST", body: JSON.stringify({ proceed: true }) });
  $("#modal-pkgscan").classList.add("hidden");
  loadPackages();
});

async function installPackage(pkg) {
  if (isBlocking(pkg) && !pkg.acknowledged) { openScanModal(pkg); return; }
  if (state.selected.size === 0) {
    return alert("Select target hosts in the Fleet tab first (checkboxes).");
  }
  const names = state.hosts.filter(h => state.selected.has(h.id)).map(h => h.name);
  if (!confirm(`Install ${pkg.filename} on ${names.length} host(s)?\n\n${names.join(", ")}`)) return;
  try {
    const { job_id } = await api(`/api/packages/${pkg.id}/install`, {
      method: "POST", body: JSON.stringify({ host_ids: [...state.selected] }),
    });
    openDrawer(job_id, `Install ${pkg.filename}`, () => loadHosts());
  } catch (e) { alert(e.message); }
}

// --------------------------------------------------------------------------
// Jobs
// --------------------------------------------------------------------------
async function loadJobs() {
  const data = await api("/api/jobs");
  const tb = $("#jobs-table tbody");
  tb.innerHTML = "";
  if (!data.jobs.length) {
    tb.innerHTML = `<tr><td colspan="5" class="muted">No jobs yet.</td></tr>`;
    return;
  }
  for (const j of data.jobs) {
    const tr = el("tr");
    tr.innerHTML = `
      <td><span class="pill ${j.state}">${j.state}</span></td>
      <td>${esc(j.kind)}</td>
      <td>${esc(j.title)}</td>
      <td>${fmtTime(j.created_at)}</td>
      <td><button class="btn small" data-job="${j.id}">View log</button></td>`;
    tb.appendChild(tr);
  }
  tb.querySelectorAll("[data-job]").forEach(b =>
    b.addEventListener("click", () => openDrawer(b.dataset.job, "Job log")));
}
$("#btn-refresh-jobs").addEventListener("click", loadJobs);

// --------------------------------------------------------------------------
// Job drawer + WebSocket streaming
// --------------------------------------------------------------------------
let activeWs = null;
let activeJobId = null;

function openDrawer(jobId, title, onDone) {
  if (activeWs) { try { activeWs.close(); } catch (_) {} }
  activeJobId = jobId;
  $("#drawer-title").textContent = title;
  $("#drawer-state").textContent = "running";
  $("#drawer-state").className = "pill running";
  $("#drawer-log").innerHTML = "";
  $("#drawer").classList.remove("hidden");

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/jobs/${jobId}`);
  activeWs = ws;
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "line") appendLog(msg);
    else if (msg.type === "done") {
      const st = $("#drawer-state");
      st.textContent = msg.state; st.className = `pill ${msg.state}`;
      if (onDone) onDone();
      loadJobs();
    }
  };
  ws.onerror = () => appendLog({ stream: "stderr", text: "[websocket error]" });
}

function appendLog(line) {
  const log = $("#drawer-log");
  const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 40;
  const host = line.host ? `<span class="host">${esc(line.host)}</span> ` : "";
  const div = el("div", line.stream);
  div.innerHTML = host + esc(line.text);
  log.appendChild(div);
  if (atBottom) log.scrollTop = log.scrollHeight;
}

$("#drawer-close").addEventListener("click", () => {
  if (activeWs) { try { activeWs.close(); } catch (_) {} }
  $("#drawer").classList.add("hidden");
});
$("#drawer-cancel").addEventListener("click", async () => {
  if (activeJobId) await api(`/api/jobs/${activeJobId}/cancel`, { method: "POST" });
});

// --------------------------------------------------------------------------
// Interactive SSH terminal (minimal VT100 emulator, no external deps)
// --------------------------------------------------------------------------
class Term {
  constructor(el) {
    this.el = el;
    this.lines = [""];
    this.row = 0; this.col = 0;
    this.maxScroll = 2000;
  }
  _line() { while (this.lines.length <= this.row) this.lines.push(""); return this.lines[this.row]; }
  _set(i, s) { this.lines[i] = s; }
  _put(ch) {
    let l = this._line();
    if (this.col > l.length) l = l.padEnd(this.col, " ");
    this._set(this.row, l.slice(0, this.col) + ch + l.slice(this.col + 1));
    this.col++;
  }
  feed(data) {
    for (let i = 0; i < data.length; i++) {
      const c = data[i], code = data.charCodeAt(i);
      if (c === "\x1b") { i = this._esc(data, i); continue; }
      if (c === "\n") { this.row++; this._line(); continue; }
      if (c === "\r") { this.col = 0; continue; }
      if (code === 8) { this.col = Math.max(0, this.col - 1); continue; }
      if (c === "\t") { this.col += 8 - (this.col % 8); continue; }
      if (code === 7) continue;                 // bell
      if (code < 32) continue;                  // other control chars
      this._put(c);
    }
    if (this.lines.length > this.maxScroll) {
      const drop = this.lines.length - this.maxScroll;
      this.lines.splice(0, drop); this.row -= drop;
    }
    this.render();
  }
  _esc(data, i) {
    const next = data[i + 1];
    if (next === "[") {                          // CSI
      let j = i + 2, params = "";
      while (j < data.length && /[0-9;?]/.test(data[j])) params += data[j++];
      const fin = data[j];
      this._csi(fin, params);
      return j;
    }
    if (next === "]") {                          // OSC (title) — skip to BEL/ST
      let j = i + 2;
      while (j < data.length && data.charCodeAt(j) !== 7 && data[j] !== "\x1b") j++;
      if (data[j] === "\x1b") j++;               // ST is ESC \
      return j;
    }
    if (next === "(" || next === ")") return i + 2;  // charset select
    return i + 1;
  }
  _csi(fin, params) {
    const n = parseInt(params, 10) || 1;
    const nums = params.split(";").map(x => parseInt(x, 10) || 0);
    switch (fin) {
      case "m": break;                           // colors — ignored
      case "K": {                                // erase in line
        const l = this._line(), mode = parseInt(params, 10) || 0;
        if (mode === 0) this._set(this.row, l.slice(0, this.col));
        else if (mode === 1) this._set(this.row, " ".repeat(this.col) + l.slice(this.col));
        else this._set(this.row, "");
        break;
      }
      case "J": {                                // erase display
        const mode = parseInt(params, 10) || 0;
        if (mode === 2 || mode === 3) { this.lines = [""]; this.row = 0; this.col = 0; }
        else this.lines = this.lines.slice(0, this.row + 1);
        break;
      }
      case "H": case "f":                        // cursor position (1-based)
        this.row = Math.max(0, (nums[0] || 1) - 1);
        this.col = Math.max(0, (nums[1] || 1) - 1); this._line(); break;
      case "A": this.row = Math.max(0, this.row - n); break;
      case "B": this.row += n; this._line(); break;
      case "C": this.col += n; break;
      case "D": this.col = Math.max(0, this.col - n); break;
      case "G": this.col = Math.max(0, n - 1); break;
      case "P": {                                // delete chars
        const l = this._line();
        this._set(this.row, l.slice(0, this.col) + l.slice(this.col + n)); break;
      }
      default: break;
    }
  }
  render() {
    const esc = s => s.replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
    const out = this.lines.map((l, r) => {
      if (r !== this.row) return esc(l);
      const padded = l.padEnd(this.col + 1, " ");
      return esc(padded.slice(0, this.col)) +
        `<span class="term-cursor">${esc(padded[this.col] || " ")}</span>` +
        esc(padded.slice(this.col + 1));
    }).join("\n");
    this.el.innerHTML = out;
    this.el.scrollTop = this.el.scrollHeight;
  }
}

let termWs = null, term = null;

function openTerminal(hostId) {
  const host = state.hosts.find(h => h.id === hostId);
  const screen = $("#term-screen");
  term = new Term(screen);
  term.lines = [""]; term.render();
  $("#term-title").textContent = `SSH — ${host ? host.name : hostId}`;
  const status = $("#term-status");
  status.textContent = "connecting…"; status.className = "pill running";
  $("#terminal").classList.remove("hidden");
  screen.focus();

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/terminal/${hostId}`);
  termWs = ws;
  const dims = termDims(screen);
  ws.onopen = () => {
    status.textContent = "connected"; status.className = "pill success";
    ws.send(JSON.stringify({ type: "resize", cols: dims.cols, rows: dims.rows }));
  };
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "output") term.feed(msg.data);
    else if (msg.type === "error") { term.feed(`\r\n[error] ${msg.text}\r\n`); status.textContent = "error"; status.className = "pill failed"; }
    else if (msg.type === "exit") { term.feed("\r\n[session closed]\r\n"); status.textContent = "closed"; status.className = "pill cancelled"; }
  };
  ws.onclose = () => { if (status.textContent === "connected") { status.textContent = "closed"; status.className = "pill cancelled"; } };
  ws.onerror = () => { status.textContent = "error"; status.className = "pill failed"; };
}

function termDims(screen) {
  const probe = el("span", null, "W".repeat(20));
  probe.style.cssText = "position:absolute;visibility:hidden;white-space:pre";
  screen.appendChild(probe);
  const cw = probe.getBoundingClientRect().width / 20;
  probe.remove();
  const cols = Math.max(20, Math.floor((screen.clientWidth - 16) / (cw || 8)));
  const rows = Math.max(6, Math.floor((screen.clientHeight - 12) / 18));
  return { cols, rows };
}

function sendKey(data) { if (termWs && termWs.readyState === 1) termWs.send(JSON.stringify({ type: "input", data })); }

$("#term-screen").addEventListener("keydown", (e) => {
  if (e.metaKey) return;                        // allow browser shortcuts (copy, etc.)
  let data = null;
  if (e.ctrlKey && e.key.length === 1 && /[a-z]/i.test(e.key)) {
    data = String.fromCharCode(e.key.toUpperCase().charCodeAt(0) - 64);   // Ctrl-A..Z
  } else switch (e.key) {
    case "Enter": data = "\r"; break;
    case "Backspace": data = "\x7f"; break;
    case "Tab": data = "\t"; break;
    case "Escape": data = "\x1b"; break;
    case "ArrowUp": data = "\x1b[A"; break;
    case "ArrowDown": data = "\x1b[B"; break;
    case "ArrowRight": data = "\x1b[C"; break;
    case "ArrowLeft": data = "\x1b[D"; break;
    case "Home": data = "\x1b[H"; break;
    case "End": data = "\x1b[F"; break;
    case "Delete": data = "\x1b[3~"; break;
    default: if (e.key.length === 1 && !e.ctrlKey) data = e.key;
  }
  if (data !== null) { e.preventDefault(); sendKey(data); }
});
$("#term-screen").addEventListener("paste", (e) => {
  e.preventDefault();
  sendKey((e.clipboardData || window.clipboardData).getData("text"));
});
function closeTerminal() {
  if (termWs) { try { termWs.close(); } catch (_) {} termWs = null; }
  $("#terminal").classList.add("hidden");
}
$("#term-close").addEventListener("click", closeTerminal);

// --------------------------------------------------------------------------
// Add / edit host modal
// --------------------------------------------------------------------------
let editingHostId = null;

function fillHostForm(h) {
  $("#h-name").value = h?.name || "";
  $("#h-address").value = h?.address || "";
  $("#h-port").value = h?.port || 22;
  $("#h-username").value = h?.username || "root";
  $("#h-auth").value = h?.auth_method || "key";
  $("#h-key").value = h?.key_path || "";
  $("#h-keypass").value = "";
  $("#h-password").value = "";
  $("#h-group").value = h?.group || "";
  $("#h-role").value = h?.role || "";
  $("#h-become").checked = h ? h.become : true;
  $("#h-becomepw").value = "";
  $("#h-canary").checked = h ? h.canary : false;
  toggleAuthFields();
}
function openAddHost() {
  editingHostId = null;
  $("#modal-host h2").textContent = "Add host";
  $("#host-save").textContent = "Save host";
  fillHostForm(null);
  $("#host-error").textContent = "";
  $("#host-test-result").classList.add("hidden");
  $("#modal-host").classList.remove("hidden");
}
function openEditHost(h) {
  if (!h) return;
  editingHostId = h.id;
  $("#modal-host h2").textContent = `Edit host — ${h.name}`;
  $("#host-save").textContent = "Save changes";
  fillHostForm(h);
  $("#host-error").textContent = "";
  $("#host-test-result").classList.add("hidden");
  $("#modal-host").classList.remove("hidden");
}
$("#btn-add-host").addEventListener("click", openAddHost);
$("#host-cancel").addEventListener("click", () => $("#modal-host").classList.add("hidden"));
$("#h-auth").addEventListener("change", toggleAuthFields);
$("#h-become").addEventListener("change", () =>
  $("#wrap-becomepw").classList.toggle("hidden", !$("#h-become").checked));
function toggleAuthFields() {
  const key = $("#h-auth").value === "key";
  $("#wrap-key").classList.toggle("hidden", !key);
  $("#wrap-keypass").classList.toggle("hidden", !key);
  $("#wrap-password").classList.toggle("hidden", key);
}

function hostFormBody() {
  return {
    name: $("#h-name").value.trim(),
    address: $("#h-address").value.trim() || "127.0.0.1",
    port: +$("#h-port").value || 22,
    username: $("#h-username").value.trim() || "root",
    auth_method: $("#h-auth").value,
    key_path: $("#h-key").value.trim() || null,
    key_passphrase: $("#h-keypass").value || null,
    password: $("#h-password").value || null,
    group: $("#h-group").value.trim() || null,
    role: $("#h-role").value.trim() || null,
    become: $("#h-become").checked,
    become_password: $("#h-becomepw").value || null,
    canary: $("#h-canary").checked,
  };
}

$("#host-save").addEventListener("click", async () => {
  const body = hostFormBody();
  if (!body.name) { $("#host-error").textContent = "Name is required"; return; }
  try {
    if (editingHostId) {
      await api(`/api/hosts/${editingHostId}`, { method: "PUT", body: JSON.stringify(body) });
    } else {
      await api("/api/hosts", { method: "POST", body: JSON.stringify(body) });
    }
    $("#modal-host").classList.add("hidden");
    await loadHosts();
  } catch (e) {
    $("#host-error").textContent = e.message;
  }
});

// --------------------------------------------------------------------------
// Boot
// --------------------------------------------------------------------------
(async function boot() {
  try {
    const meta = await api("/api/meta");
    $("#meta").textContent = `v${meta.version} · ${meta.package_managers.join(", ")}`;
  } catch (_) {}
  await loadHosts();
  // Light polling so the fleet reflects background jobs.
  setInterval(async () => {
    if ($("#view-fleet").classList.contains("active")) {
      try { state.hosts = await api("/api/hosts"); updateSelectionInfo(); } catch (_) {}
    }
  }, 8000);
})();
