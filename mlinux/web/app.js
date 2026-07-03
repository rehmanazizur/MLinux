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
  if (name === "apps") populateAppsHosts();
  if (name === "jobs") loadJobs();
  if (name === "plan") updatePlanTarget();
  if (name === "schedules") loadSchedules();
  if (name === "rollback") loadRestorePoints();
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
            ${h.simulated ? `<span class="tag">sim</span>` : ""}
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
        <button class="btn small" data-test="${h.id}">Test</button>
        <button class="btn small" data-scan="${h.id}">Scan</button>
        <button class="btn ghost small" data-del="${h.id}">Delete</button>
      </div>`;
    grid.appendChild(card);
  }

  grid.querySelectorAll("[data-test]").forEach(b =>
    b.addEventListener("click", () => testHostCard(+b.dataset.test)));

  grid.querySelectorAll("input[type=checkbox]").forEach(cb =>
    cb.addEventListener("change", () => {
      const id = +cb.dataset.id;
      cb.checked ? state.selected.add(id) : state.selected.delete(id);
      renderFleet(); updateSelectionInfo();
    }));
  grid.querySelectorAll("[data-scan]").forEach(b =>
    b.addEventListener("click", () => startScan([+b.dataset.scan])));
  grid.querySelectorAll("[data-del]").forEach(b =>
    b.addEventListener("click", async () => {
      if (!confirm("Delete this host?")) return;
      await api(`/api/hosts/${b.dataset.del}`, { method: "DELETE" });
      state.selected.delete(+b.dataset.del);
      await loadHosts();
    }));
  updateSelectionInfo();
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
$("#btn-run-script").addEventListener("click", () => {
  if (state.selected.size === 0) return alert("Select hosts first (checkboxes)");
  const names = state.hosts.filter(h => state.selected.has(h.id)).map(h => h.name);
  $("#script-host-info").textContent = `Target: ${names.join(", ")}`;
  $("#script-error").textContent = "";
  $("#modal-script").classList.remove("hidden");
});
$("#script-cancel").addEventListener("click", () => $("#modal-script").classList.add("hidden"));
$("#script-go").addEventListener("click", async () => {
  const script = $("#script-body").value;
  if (!script.trim()) { $("#script-error").textContent = "Script is empty"; return; }
  try {
    const { job_id } = await api("/api/run-script", {
      method: "POST",
      body: JSON.stringify({ host_ids: [...state.selected], script, become: $("#script-become").checked }),
    });
    $("#modal-script").classList.add("hidden");
    openDrawer(job_id, "Run script", () => loadHosts());
  } catch (e) { $("#script-error").textContent = e.message; }
});

// ---- Reboot ---------------------------------------------------------------
$("#btn-reboot-selected").addEventListener("click", async () => {
  if (state.selected.size === 0) return alert("Select hosts first (checkboxes)");
  const names = state.hosts.filter(h => state.selected.has(h.id)).map(h => h.name);
  if (!confirm(`Reboot ${names.length} host(s)?\n\n${names.join(", ")}`)) return;
  const { job_id } = await api("/api/reboot", {
    method: "POST", body: JSON.stringify({ host_ids: [...state.selected] }),
  });
  openDrawer(job_id, "Reboot", () => loadHosts());
});
$("#btn-seed").addEventListener("click", async () => {
  await api("/api/hosts/seed", { method: "POST", body: JSON.stringify({}) });
  await loadHosts();
});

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
// Add host modal
// --------------------------------------------------------------------------
$("#btn-add-host").addEventListener("click", () => {
  $("#host-error").textContent = "";
  $("#host-test-result").classList.add("hidden");
  $("#modal-host").classList.remove("hidden");
});
$("#host-cancel").addEventListener("click", () => $("#modal-host").classList.add("hidden"));
$("#h-auth").addEventListener("change", toggleAuthFields);
$("#h-sim").addEventListener("change", () =>
  $("#wrap-simdistro").classList.toggle("hidden", !$("#h-sim").checked));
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
    simulated: $("#h-sim").checked,
    sim_distro: $("#h-sim").checked ? $("#h-simdistro").value : null,
  };
}

$("#host-save").addEventListener("click", async () => {
  const body = hostFormBody();
  if (!body.name) { $("#host-error").textContent = "Name is required"; return; }
  try {
    await api("/api/hosts", { method: "POST", body: JSON.stringify(body) });
    $("#modal-host").classList.add("hidden");
    ["h-name", "h-address", "h-key", "h-password", "h-group", "h-role"].forEach(id => $("#" + id).value = "");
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
