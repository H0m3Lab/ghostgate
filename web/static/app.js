// The dashboard page. It talks only to this server's own API (web/app.py). Everything the server sends is put on the
// page as text, never as HTML, because event texts and file names can hold anything.

"use strict";
const $ = (s) => document.querySelector(s);
const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) { if (k === "class") e.className = v; else e.setAttribute(k, v); }
  for (const k of kids) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
};
// Signed out: the sign-in page is already showing, so callers stay quiet.
class AuthError extends Error {}
// One request to the server. With a body it is a POST, with the header the server asks for. Throws an error with a
// text to show.
async function api(path, body, timeoutMs = 60000) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  const opt = { signal: ctl.signal, credentials: "same-origin" };
  if (body !== undefined) {
    Object.assign(opt, { method: "POST", headers: { "Content-Type": "application/json", "X-GhostGate": "1" },
      body: JSON.stringify(body) });
  }
  let r;
  try { r = await fetch(path, opt); }
  catch (e) { throw new Error(e.name === "AbortError" ? "No answer from GhostGate (timed out)" : "Cannot reach GhostGate"); }
  finally { clearTimeout(timer); }
  let j = {};
  try { j = await r.json(); } catch (e) { /* not json */ }
  if (r.status === 401 && !path.startsWith("/api/login")) { signedOut(j.state); throw new AuthError("Signed out"); }
  if (!r.ok) { const err = new Error(j.error || `HTTP ${r.status}`); err.status = r.status; err.retry = j.retry; throw err; }
  return j;
}
const dur = (s) => {
  if (!s && s !== 0) return "—";
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
};
const bytes = (n) => { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${u[i]}`; };
const when = (t) => t ? new Date(t).toLocaleString() : "—";
const clock = () => new Date().toLocaleTimeString();
function msg(sel, text, ok) { const m = $(sel); m.textContent = text; m.className = "msg " + (ok ? "ok" : "bad"); }
// Fills a list of names and values.
function dl(target, rows) {
  const d = $(target); d.replaceChildren();
  for (const [k, v] of rows) { d.append(el("dt", {}, k), el("dd", {}, v)); }
}
// Shows one of the three views: sign in, recovery or the normal page.
function show(view) {
  for (const v of ["auth", "recovery", "app"]) $("#view-" + v).hidden = v !== view;
  $("#overall").hidden = view === "auth";
  $("#signout").hidden = view === "auth";
}
// Disable a button while an action runs (no double submits)
async function busy(btn, fn) {
  if (btn.disabled) return;
  btn.disabled = true;
  try { return await fn(); } finally { btn.disabled = false; }
}
// Styled confirmation dialog -> Promise<boolean>
function ask(title, text, yes) {
  return new Promise((resolve) => {
    $("#ctitle").textContent = title; $("#ctext").textContent = text; $("#cyes").textContent = yes;
    const d = $("#confirm");
    const done = (v) => { d.close(); $("#cyes").onclick = $("#cno").onclick = null; resolve(v); };
    $("#cyes").onclick = () => done(true); $("#cno").onclick = () => done(false);
    d.onclose = () => resolve(false);
    d.showModal(); $("#cno").focus();
  });
}
// Run a tab loader; on failure show the reason + Retry inside the tab instead of a blank panel
async function guard(tab, fn) {
  const sec = $("#tab-" + tab);
  sec.querySelector(".loaderr")?.remove();
  try { await fn(); } catch (e) {
    if (e instanceof AuthError) return;
    const retry = el("button", {}, "Retry");
    retry.addEventListener("click", () => guard(tab, fn));
    sec.prepend(el("div", { class: "banner bad loaderr", role: "alert" }, `Could not load this page: ${e.message} `, retry));
  }
}

// ---- sign in
function signedOut(state) {
  stopPolling();
  show("auth");
  const setup = state === "setup_required";
  $("#setup").hidden = !setup; $("#loginform").hidden = setup;
  if (!setup) {
    $("#loginnote").textContent = signedIn ? "You were signed out (8 hours without activity, 12 hours in all, or a new passphrase). Sign in again." : "";
    $("#pw").value = ""; $("#pw").focus();
  }
  signedIn = false;
}
let signedIn = false;
let lockedUntil = 0;
$("#loginform").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const b = $("#loginbtn");
  if (Date.now() < lockedUntil) return;
  let retry = 0;
  await busy(b, async () => {
    $("#loginerr").textContent = "";
    try {
      await api("/api/login", { passphrase: $("#pw").value });
      $("#pw").value = ""; signedIn = true; await startApp(true);
    } catch (e) {
      $("#loginerr").textContent = e.message;
      if (e.status === 429 && e.retry) retry = e.retry;
    }
  });
  if (retry) {                     // after busy() re-enabled the button: keep it off for the server's wait time
    lockedUntil = Date.now() + retry * 1000;
    b.disabled = true;
    setTimeout(() => { b.disabled = false; }, retry * 1000);
  }
});
$("#signout").addEventListener("click", async () => {
  try { await api("/api/logout", {}); } catch (e) { /* ignore */ }
  signedIn = false; signedOut("login");
});

// ---- tabs (WAI-ARIA tabs: roving tabindex, arrow keys)
const loaders = {};
const tabBtns = [...document.querySelectorAll(".tabs button")];
function selectTab(b, focus) {
  for (const x of tabBtns) {
    const on = x === b;
    x.classList.toggle("active", on); x.setAttribute("aria-selected", on); x.tabIndex = on ? 0 : -1;
    $("#tab-" + x.dataset.tab).classList.toggle("active", on);
  }
  if (focus) b.focus();
  b.scrollIntoView({ inline: "nearest", block: "nearest" });
  try { localStorage.setItem("gg-tab", b.dataset.tab); history.replaceState(null, "", "#" + b.dataset.tab); } catch (e) { /* ignore */ }
  if (loaders[b.dataset.tab]) guard(b.dataset.tab, loaders[b.dataset.tab]);
}
tabBtns.forEach((b, i) => {
  b.addEventListener("click", () => selectTab(b));
  b.addEventListener("keydown", (e) => {
    const n = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabBtns.length - 1 }[e.key];
    if (n === undefined) return;
    e.preventDefault(); selectTab(tabBtns[(n + tabBtns.length) % tabBtns.length], true);
  });
});

// ---- status
const MARK = { ok: "✓", warn: "!", fail: "✕", unknown: "?", info: "i" };
const MARKTXT = { ok: "OK", warn: "Warning", fail: "Failed", unknown: "Not verified", info: "Note" };
let lastGood = null, pollTimer = null, inflight = false;
function setPill(state, text) {
  const p = $("#overall");
  if (p.textContent !== text) p.textContent = text;
  p.className = "pill " + state;
}
// Reads the status and draws it. When the server doesn't answer, the old checks stay but are marked as not current.
async function loadStatus() {
  if (inflight) return;
  inflight = true;
  let j;
  try { j = await api("/api/status", undefined, 8000); }
  catch (e) {
    if (!(e instanceof AuthError)) {
      setPill("unknown", "Status unavailable" + (lastGood ? ` · last good ${lastGood}` : ""));
      const g = $("#checks"); g.classList.add("stale");
      g.querySelectorAll(".dot").forEach((d) => { d.textContent = "?"; });
      g.querySelectorAll(".marktxt").forEach((s) => { s.textContent = "Last known (not current): "; });
      $("#summary").textContent = "GhostGate cannot be reached right now - the checks below are old.";
      $("#summary").className = "summary unknown";
      $("#updated").textContent = `Could not update (${e.message}).`;
    }
    return;
  } finally { inflight = false; }
  if (j.recovery) return showRecovery();
  if ($("#view-app").hidden) show("app");
  $("#ver").textContent = "GhostGate " + j.version;
  const gw = j.gateway;
  setPill(gw.state, gw.text);
  if (gw.state === "ready") lastGood = clock();
  const byId = Object.fromEntries(j.checks.map((c) => [c.id, c]));
  const health = ["tor", "circuit", "socks", "policy", "e2e"];
  if (byId.exits && byId.exits.state !== "ok") health.push("exits");      // exits only shown when something is wrong
  const problems = j.checks.filter((c) => ["fail", "warn"].includes(c.state) && c.id !== "e2e").map((c) => c.title);
  $("#summary").textContent = gw.state === "ready"
    ? `${gw.text} - Tor is connected and the proxy answers. ${byId.circuit ? byId.circuit.text + "." : ""}`
    : gw.state === "unknown" ? `${gw.text} - GhostGate cannot read Tor right now.`
    : `${gw.text}: ${problems.join(", ") || "not everything could be verified"}. Details below.`;
  $("#summary").className = "summary " + gw.state;
  const g = $("#checks"); g.replaceChildren(); g.classList.toggle("stale", gw.state === "unknown");
  for (const id of health) {
    const c = byId[id]; if (!c) continue;
    g.append(el("div", { class: "check " + c.state }, el("div", { class: "dot", "aria-hidden": "true" }, MARK[c.state]),
      el("div", {}, el("b", {}, el("span", { class: "sr marktxt" }, MARKTXT[c.state] + ": "), c.title), el("span", {}, c.text))));
  }
  drawDevice(j.device);
  drawWatch(j.watch);
  drawStay(j.session);
  const about = $("#aboutlist"); about.replaceChildren();
  for (const id of ["failclosed", "enforcement"]) {
    const c = byId[id]; if (c) about.append(el("li", {}, el("b", {}, c.title + ". "), c.text));
  }
  let hideOnboard = false;
  try { hideOnboard = localStorage.getItem("gg-onboard-hidden") === "1"; } catch (e) { /* ignore */ }
  $("#onboard").hidden = !!j.last_test || hideOnboard;
  const t = j.tor || {};
  dl("#torinfo", t.version ? [["Version", t.version], ["Bootstrap", `${t.progress}% ${t.summary || ""}`],
    ["Circuits", `${t.circuits} built`], ["Network", t.network], ["Tor uptime", dur(t.uptime)],
    ["Data", `${bytes(t.read)} in / ${bytes(t.written)} out`]] : [["State", "not reachable"]]);
  dl("#proxyinfo", [["Address", `socks5://${j.proxy.ip}:${j.proxy.port}`],
    ["Clients", (j.settings?.allowed_cidrs || []).join(", ") || "—"],
    ["Exits", ((j.settings?.exit_countries || []).map((x) => x.toUpperCase()).join(", ") || "any country") +
      ((j.settings?.exclude_exits || []).length ? ` (excluding ${j.settings.exclude_exits.length} block${j.settings.exclude_exits.length > 1 ? "s" : ""})` : "")],
    ["Dashboard up", dur(j.service_uptime)]]);
  const lt = j.last_test;
  if (lt) dl("#lasttest", [["When", when(lt.t)], ["Through Tor", lt.is_tor ? "Yes ✓" : "NO ✕"], ["Exit IP", lt.ip],
    ["Country", lt.country_name], ["Took", lt.seconds + " s"]]);
  $("#updated").textContent = `Updated ${clock()}.`;
}
// The optional whole-device gateway: its own checks, apart from the proxy's. Hidden when it is not installed.
function checkBox(c) {
  return el("div", { class: "check " + c.state }, el("div", { class: "dot", "aria-hidden": "true" }, MARK[c.state] || "i"),
    el("div", {}, el("b", {}, el("span", { class: "sr marktxt" }, MARKTXT[c.state] ? MARKTXT[c.state] + ": " : ""), c.title), el("span", {}, c.text)));
}
function drawDevice(d) {
  $("#devicecard").hidden = !d || !d.checks.length;
  $("#devicetool").hidden = !d;
  if (!d) return;
  $("#devchecks").replaceChildren(...d.checks.map(checkBox));
  $("#devaddr").textContent = d.address ? `Gateway and DNS address for your computers: ${d.address}` : "";
}
// The optional leak watch. Only drawn again when something changed, so a screen reader doesn't repeat it every few seconds.
let watchShown = "", watchId = 0;
function drawWatch(w) {
  $("#watchcard").hidden = !w;
  if (!w) return;
  watchId = w.unseen;
  $("#watchseen").hidden = !w.unseen;
  const now = JSON.stringify(w.checks);
  if (now === watchShown) return;
  watchShown = now;
  $("#watchchecks").replaceChildren(...w.checks.map(checkBox));
}
$("#watchseen").addEventListener("click", () => busy($("#watchseen"), async () => {
  try {
    drawWatch((await api("/api/watch-seen", { id: watchId })).watch);
    msg("#watchmsg", "", true);
    if ($("#watchseen").hidden) $("#watchhead").focus();      // the button is gone: keep the keyboard's place
  } catch (e) { if (!(e instanceof AuthError)) msg("#watchmsg", e.message, false); }
}));
// Shortly before the sign-in ends for lack of activity: a line with a button. The time comes from the server.
function drawStay(s) {
  const show = !!s && s.left < 600;
  if (show) {
    const min = Math.max(1, Math.round(s.left / 60));
    $("#staytext").textContent = s.extend ? `You will be signed out in ${min} min because nothing was done here.`
      : `You will be signed out in ${min} min (12 hours after signing in). Finish what you are changing.`;
    $("#stayok").hidden = !s.extend;
  }
  $("#stay").hidden = !show;
}
$("#stayok").addEventListener("click", () => busy($("#stayok"), async () => {
  try { drawStay((await api("/api/stay", {})).session); } catch (e) { /* signed out: the sign-in page is shown */ }
}));
$("#onboardok").addEventListener("click", () => {
  $("#onboard").hidden = true;
  try { localStorage.setItem("gg-onboard-hidden", "1"); } catch (e) { /* ignore */ }
});
// Reads the status again every 10 seconds, but not while the page is hidden.
function poll(delay) {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(async () => {
    if (!document.hidden) await loadStatus();
    if (pollTimer !== null) poll(10000);
  }, delay);
}
function stopPolling() { clearTimeout(pollTimer); pollTimer = null; }
document.addEventListener("visibilitychange", () => { if (!document.hidden && pollTimer !== null) poll(0); });
loaders.status = loadStatus;

// ---- recovery mode
async function showRecovery() {
  stopPolling();
  let j;
  try { j = await api("/api/recovery"); } catch (e) {
    if (!(e instanceof AuthError)) { setPill("unknown", "Status unavailable"); poll(10000); }
    return;
  }
  show("recovery");
  setPill("degraded", "Recovery mode · Tor still running");
  $("#recreason").textContent = "Reason: " + j.recovery.reason + ".";
  const kept = j.recovery.kept_as;
  $("#reckept").textContent = kept ? `It was kept on the server as ${kept} in the config folder.` : "No damaged file was found to keep.";
  $("#recdl").hidden = !(kept && kept.startsWith("settings.json.damaged-"));
  const box = $("#recopts"); box.replaceChildren();
  const valid = j.backups.filter((b) => b.valid);
  if (!valid.length) box.append(el("p", {}, "No valid backups were found."));
  for (const b of j.backups) {
    const btn = el("button", { class: "recbtn" }, `Backup from ${when(b.time)}`,
      el("span", { class: "sub" }, b.name), el("span", { class: "badge " + (b.valid ? "ok" : "bad") }, b.valid ? "Valid ✓" : "Unusable ✕"));
    if (!b.valid) { btn.disabled = true; btn.setAttribute("aria-describedby", "why-" + b.name); }
    btn.addEventListener("click", () => recover({ source: "backup", name: b.name }, `the backup from ${when(b.time)}`, null));
    box.append(el("div", { class: "recopt" }, btn, b.valid ? "" : el("span", { class: "fine", id: "why-" + b.name }, b.problem)));
  }
  box.append(el("p", { class: "recsep" }, "Or start from the server's .env values:"));
  const envb = el("button", { class: "recbtn" }, "The server's .env values");
  if (!j.env_settings) { envb.disabled = true; envb.setAttribute("aria-describedby", "why-env"); }
  envb.addEventListener("click", () => recover({ source: "env" }, "the .env values", j.env_settings));
  box.append(el("div", { class: "recopt" }, envb, el("span", { class: "fine", id: "why-env" }, j.env_settings
    ? `Proxy: ${j.env_settings.allowed_cidrs.join(", ")} · Dashboard: ${j.env_settings.mgmt_cidrs.join(", ")} · Exits: ${j.env_settings.exit_countries.join(", ") || "any"}`
    : `Not usable: ${j.env_error}`)));
  $("#rectitle").focus();
}
// Restores the chosen settings after a question. The server checks the result before recovery mode ends.
async function recover(body, label, preview) {
  const extra = preview ? ` Proxy clients: ${preview.allowed_cidrs.join(", ")}. Dashboard access: ${preview.mgmt_cidrs.join(", ")}.` : "";
  if (!await ask("Restore settings?", `Apply ${label} to GhostGate and Tor now?${extra} The result is checked before recovery mode ends.`, "Restore")) return;
  $("#recmsg").textContent = "Restoring and verifying…"; $("#recmsg").className = "msg";
  try {
    const r = await api("/api/recovery/restore", body);
    msg("#recmsg", "Restored and verified - leaving recovery mode" + (r.warning ? ". " + r.warning : ""), !r.warning);
    setTimeout(startApp, 1200);
  } catch (e) { if (!(e instanceof AuthError)) msg("#recmsg", e.message, false); }
}

// ---- settings
// Fills the form with what is saved now.
async function loadSettings() {
  const j = await api("/api/settings");
  const s = j.settings;
  $("#yourip").textContent = j.your_ip;
  $("#allowed").value = s.allowed_cidrs.join("\n");
  $("#mgmt").value = s.mgmt_cidrs.join("\n");
  $("#exclude").value = (s.exclude_exits || []).join("\n");
  $("#setwarn").hidden = !j.warnings.length; $("#setwarn").textContent = j.warnings.join(" ");
  const box = $("#countries"); box.querySelectorAll("label").forEach((x) => x.remove());
  for (const [code, name] of Object.entries(j.countries).sort((a, b) => a[1].localeCompare(b[1]))) {
    const cb = el("input", { type: "checkbox", value: code });
    cb.checked = s.exit_countries.includes(code);
    box.append(el("label", {}, cb, `${name} (${code.toUpperCase()})`));
  }
  const pick = s.exit_countries.length > 0;
  document.querySelector(`input[name=exitmode][value=${pick ? "pick" : "any"}]`).checked = true;
  setCountriesEnabled(pick);
}
function countCountries() {
  const n = document.querySelectorAll("#countries input:checked").length;
  $("#ccount").textContent = n ? `(${n} selected)` : "";
}
function setCountriesEnabled(on) { $("#countries").disabled = !on; $("#countries").hidden = !on; countCountries(); }
document.querySelectorAll("input[name=exitmode]").forEach((r) => r.addEventListener("change", () => setCountriesEnabled(r.value === "pick")));
$("#countries").addEventListener("change", countCountries);
$("#save").addEventListener("click", () => busy($("#save"), async () => {
  const pick = document.querySelector("input[name=exitmode]:checked").value === "pick";
  const ex = pick ? [...document.querySelectorAll("#countries input:checked")].map((c) => c.value) : [];
  if (pick && !ex.length) return msg("#savemsg", "Pick at least one country, or choose Any country", false);
  const lines = (v) => v.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
  try {
    const r = await api("/api/settings", { allowed_cidrs: lines($("#allowed").value), mgmt_cidrs: lines($("#mgmt").value), exit_countries: ex,
      exclude_exits: lines($("#exclude").value) });
    msg("#savemsg", r.warning || "Saved, applied to Tor and confirmed", !r.warning);
    guard("settings", loadSettings);
  } catch (e) { if (!(e instanceof AuthError)) msg("#savemsg", e.message, false); }
}));
loaders.settings = loadSettings;
// 0.3.5: largest exit operators (by /24 block) for the SAVED exit choice; "Exclude" only adds to the box above
$("#analyse").addEventListener("click", () => busy($("#analyse"), async () => {
  msg("#anmsg", "Reading Tor's relay list…", true);
  try {
    const r = await api("/api/exit-analysis?fresh=1", undefined, 90000);
    const tb = $("#antable tbody"); tb.replaceChildren();
    const inBox = () => $("#exclude").value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
    for (const b of r.top) {
      const btn = el("button", {}, "Exclude");
      if (b.excluded || inBox().includes(b.block)) { btn.disabled = true; btn.textContent = b.excluded ? "Excluded" : "Added"; }
      btn.addEventListener("click", () => {
        const cur = inBox(); if (!cur.includes(b.block)) $("#exclude").value = [...cur, b.block].join("\n");
        btn.disabled = true; btn.textContent = "Added";
        msg("#savemsg", "Not saved yet - press Save & apply", false);
      });
      tb.append(el("tr", {}, el("td", {}, b.block), el("td", {}, String(b.relays)), el("td", {}, b.share + "%"), el("td", {}, btn)));
    }
    $("#antable").hidden = false;
    const scope = r.countries.length ? r.countries.map((c) => c.toUpperCase()).join(", ") : "any country";
    msg("#anmsg", `${r.relays} usable exits (${scope}); your exclusions remove ${r.excluded_share}%, ${r.relays_left} exits left` +
      (r.relays_left ? `; largest remaining block ${r.biggest_left_share}%` : " - NO exits left, browsing would stop"), r.relays_left > 0);
  } catch (e) { if (!(e instanceof AuthError)) msg("#anmsg", "Failed: " + e.message, false); }
}));

// ---- tools
$("#testexit").addEventListener("click", () => busy($("#testexit"), async () => {
  $("#testres").textContent = "Testing through Tor… (up to 45 s)";
  try {
    const r = await api("/api/test-exit", {});
    $("#testres").replaceChildren(el("b", { class: r.is_tor ? "okt" : "badt" }, r.is_tor ? "Through Tor ✓ " : "NOT through Tor ✕ "),
      `Exit ${r.ip} · ${r.country_name} · ${r.seconds} s`);
  } catch (e) { if (!(e instanceof AuthError)) $("#testres").replaceChildren(el("span", { class: "badt" }, "Failed: " + e.message)); }
}));
$("#newnym").addEventListener("click", () => busy($("#newnym"), async () => {
  try { await api("/api/newnym", {}); $("#newnymres").textContent = "New circuits requested - new connections will use them."; }
  catch (e) { if (!(e instanceof AuthError)) $("#newnymres").textContent = "Failed: " + e.message; }
}));
$("#restart").addEventListener("click", async () => {
  if (!await ask("Restart Tor?", "Browsing through GhostGate stops for about 20 seconds while Tor restarts. Nothing switches to your normal connection.", "Restart Tor")) return;
  await busy($("#restart"), async () => {
    try {
      await api("/api/restart-tor", { confirm: true });
      $("#restartres").textContent = "Restarting… watch the status at the top.";
      for (let i = 0; i < 15; i++) setTimeout(loadStatus, 2000 * (i + 1));
    } catch (e) { if (!(e instanceof AuthError)) $("#restartres").textContent = "Failed: " + e.message; }
  });
});
async function loadTools() {
  const j = await api("/api/chrome");
  $("#chrome").textContent = j.shortcut;
  $("#gwaddr").textContent = `${j.gateway}:${j.port}`;
  $("#lsha").textContent = j.launcher_sha256;
}
// Copies a text, or selects it when the browser doesn't allow copying.
async function copyText(srcSel, msgSel) {
  try { await navigator.clipboard.writeText($(srcSel).textContent); msg(msgSel, "Copied", true); }
  catch (e) {
    const r = document.createRange(); r.selectNodeContents($(srcSel));
    const s = getSelection(); s.removeAllRanges(); s.addRange(r); msg(msgSel, "Selected - press Ctrl+C", true);
  }
}
$("#copychrome").addEventListener("click", () => copyText("#chrome", "#copymsg"));
$("#copyinstall").addEventListener("click", () => copyText("#installcmd", "#copyimsg"));
loaders.tools = loadTools;

// ---- backups
async function loadBackups() {
  const j = await api("/api/backups");
  $("#bdir").textContent = j.dir;
  $("#blast").textContent = j.last_scheduled ? `Last scheduled backup that succeeded: ${j.last_scheduled}.` : "";
  $("#bsched").value = j.schedule.schedule; $("#btime").value = j.schedule.time;
  $("#bday").value = j.schedule.weekday; $("#bkeep").value = j.schedule.keep;
  $("#bdaylbl").style.display = j.schedule.schedule === "weekly" ? "" : "none";
  const tb = $("#blist"); tb.replaceChildren();
  if (!j.backups.length) tb.append(el("tr", {}, el("td", { colspan: 4 }, "No backups yet")));
  for (const b of j.backups) {
    const dlb = el("a", { href: "/api/backups/file?name=" + encodeURIComponent(b.name) }, "Download");
    const rb = el("button", {}, "Restore");
    rb.disabled = !b.valid;
    rb.addEventListener("click", async () => {
      if (!await ask("Restore settings?", `Restore settings from ${b.name}? Current settings are backed up first.`, "Restore")) return;
      await busy(rb, async () => {
        try { const r = await api("/api/backups/restore", { name: b.name }); msg("#bmsg", r.warning || "Restored, applied and confirmed", !r.warning); guard("backups", loadBackups); }
        catch (e) { if (!(e instanceof AuthError)) msg("#bmsg", e.message, false); }
      });
    });
    tb.append(el("tr", {}, el("td", {}, when(b.time), el("br"), el("code", {}, b.name)), el("td", {}, bytes(b.size)),
      el("td", {}, b.valid ? "Valid ✓" : "Unusable ✕", b.valid ? "" : el("span", { class: "fine block" }, b.problem)),
      el("td", {}, dlb, " ", rb)));
  }
}
$("#bsched").addEventListener("change", () => { $("#bdaylbl").style.display = $("#bsched").value === "weekly" ? "" : "none"; });
$("#bsave").addEventListener("click", () => busy($("#bsave"), async () => {
  try {
    await api("/api/settings", { backup: { schedule: $("#bsched").value, time: $("#btime").value,
      weekday: Number($("#bday").value), keep: Number($("#bkeep").value) } });
    msg("#bmsg", "Schedule saved", true); guard("backups", loadBackups);
  } catch (e) { if (!(e instanceof AuthError)) msg("#bmsg", e.message, false); }
}));
$("#bnow").addEventListener("click", () => busy($("#bnow"), async () => {
  try { const r = await api("/api/backups", {}); msg("#bmsg", "Backup saved: " + r.name, true); guard("backups", loadBackups); }
  catch (e) { if (!(e instanceof AuthError)) msg("#bmsg", e.message, false); }
}));
$("#export").addEventListener("click", () => { location.href = "/api/export"; });
$("#import").addEventListener("change", async (ev) => {
  const f = ev.target.files[0]; if (!f) return;
  try {
    const obj = JSON.parse(await f.text());
    if (await ask("Import settings?", `Import settings from ${f.name}? Current settings are backed up first.`, "Import")) {
      const r = await api("/api/import", { backup: obj }); msg("#bmsg", r.warning || "Imported, applied and confirmed", !r.warning); guard("backups", loadBackups);
    }
  } catch (e) { if (!(e instanceof AuthError)) msg("#bmsg", "Import failed: " + e.message, false); }
  ev.target.value = "";
});
loaders.backups = loadBackups;

// ---- events
let evAll = false;
async function loadEvents() {
  const j = await api("/api/events" + (evAll ? "?n=all" : ""));
  const tb = $("#elist"); tb.replaceChildren();
  const LV = { error: "Error", warn: "Warning", info: "" };
  if (!j.length) tb.append(el("tr", {}, el("td", { colspan: 2 }, "No events yet")));
  for (const e of j) {
    tb.append(el("tr", {}, el("td", { class: "t" }, when(e.t)),
      el("td", {}, LV[e.level] ? el("b", { class: "lv-" + e.level }, LV[e.level] + " ") : "", e.msg)));
  }
  $("#evmore").hidden = evAll || j.length < 100;
}
$("#evmore").addEventListener("click", async () => { evAll = true; await guard("events", loadEvents); $("#tab-events h3").focus(); });
loaders.events = loadEvents;

// ---- start
function startTab(focus) {
  let start = "status";
  try { start = location.hash.slice(1) || localStorage.getItem("gg-tab") || "status"; } catch (e) { /* ignore */ }
  selectTab(tabBtns.find((b) => b.dataset.tab === start) || tabBtns[0], focus);
  return start;
}
// After signing in, and when the page opens with a session that still works.
async function startApp(fromLogin) {
  let st;
  try { st = await api("/api/status", undefined, 8000); } catch (e) {
    if (e instanceof AuthError) return;
    show("app"); setPill("unknown", "Status unavailable"); startTab(!!fromLogin); poll(10000); return;
  }
  signedIn = true;
  if (st.recovery) return showRecovery();
  show("app");
  const start = startTab(!!fromLogin);
  if (start !== "status") loadStatus();
  poll(10000);
}
(async () => {
  try {
    const a = await api("/api/auth", undefined, 8000);
    $("#ver").textContent = "GhostGate " + a.version;
    if (a.state === "ok") { signedIn = true; await startApp(); } else signedOut(a.state);
  } catch (e) {
    show("auth"); $("#setup").hidden = true; $("#loginform").hidden = false;
    $("#loginerr").textContent = "Cannot reach GhostGate: " + e.message;
  }
})();
