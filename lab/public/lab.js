const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const post = (url, body) => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) }).then((r) => r.json());
const SESS = { 1: "Buổi 1 · Nền tảng và tư duy bảo mật", 2: "Buổi 2 · Quyền, API và nghiệp vụ", 3: "Buổi 3 · Dữ liệu biến thành lệnh", 4: "Buổi 4 · Agent, MCP và harness" };
let lessons = [];
let selected = location.hash.slice(1) || "01";

async function load() {
  lessons = await fetch("/lab/api/stations").then((r) => r.json());
  renderList(); renderDetail();
}
function dot(l) { return l.mode ? `<span class="dot ${l.mode === "fixed" ? "f" : "v"}" title="${l.mode}"></span>` : `<span class="dot n" title="worksheet"></span>`; }
function renderList() {
  const groups = {};
  for (const l of lessons) (groups[l.station?.session || 0] ||= []).push(l);
  $("#list").innerHTML = Object.keys(groups).sort((a, b) => (a === "0") - (b === "0") || a - b).map((s) => `<div class="sess">${esc(SESS[s] || "Chưa có station")}</div>` +
    groups[s].map((l) => `<div class="item ${l.id === selected ? "active" : ""}" data-id="${l.id}"><b>${l.id}</b><span class="t">${esc(l.title)}</span>${l.station ? `<span class="muted" style="font-size:11px">${esc(l.station.slot || "")}</span>` : ""}${dot(l)}</div>`).join("")).join("");
  document.querySelectorAll(".item").forEach((el) => el.onclick = () => { selected = el.dataset.id; history.replaceState(null, "", "#" + selected); renderList(); renderDetail(); });
}
function renderDetail() {
  const l = lessons.find((x) => x.id === selected) || lessons[0];
  const s = l.station;
  const toggle = l.mode ? `<div class="row"><span>Chế độ:</span>
    <button class="btn${l.mode === "vulnerable" ? "" : "-alt"}" data-mode="vulnerable">vulnerable</button>
    <button class="btn${l.mode === "fixed" ? "" : "-alt"}" data-mode="fixed">fixed</button>
    <span class="pill ${l.mode === "fixed" ? "ok" : "bad"}">đang: ${l.mode}</span></div>` : `<span class="pill">Worksheet / khái niệm — không có công tắc</span>`;
  $("#detail").innerHTML = `<div class="card"><div class="muted">Bài ${l.id} · ${esc(l.domain)} · ${esc(l.level)}${s ? ` · ${esc(SESS[s.session] || "")} · ${esc(s.slot || "")}${s.presenter ? " · " + esc(s.presenter) : ""}` : ""}</div>
    <h1>${esc(l.title)}</h1><p>${esc(l.knowledge)}</p>${toggle}</div>
    ${s ? `<div class="card"><h3>Lỗi trong lab</h3><p>${esc(s.summary)}</p>
      ${(s.links || []).length ? `<div class="row">${s.links.map((k) => `<a class="btn-alt" href="${esc(k.href)}" target="_blank">${esc(k.label)}</a>`).join("")}</div>` : ""}</div>
    <div class="card"><h3>Các bước</h3><ol class="steps">${(s.steps || []).map((x) => `<li>${fmt(x)}</li>`).join("")}</ol></div>
    <div class="grid2"><div class="card"><h3 class="ok">Expected an toàn (fixed)</h3><p>${fmt(s.safe)}</p></div><div class="card"><h3 class="bad">Khi có lỗi (vulnerable)</h3><p>${fmt(s.vuln)}</p></div></div>`
    : `<div class="card muted">Chưa có kịch bản lab cho bài này.</div>`}
    <div class="card"><h3>Tiêu chí đạt (từ trang học)</h3><p>${esc(l.criteria)}.</p><p class="muted">Thực hành gốc: ${esc(l.practice)}</p></div>`;
  document.querySelectorAll("[data-mode]").forEach((b) => b.onclick = async () => { await post("/lab/api/mode", { id: l.id, mode: b.dataset.mode }); load(); });
}
// `code` trong text kịch bản → <code>
function fmt(t) { return esc(t).replace(/`([^`]+)`/g, "<code>$1</code>"); }

document.querySelectorAll("[data-tab]").forEach((b) => b.onclick = () => {
  document.querySelectorAll("[data-tab]").forEach((x) => x.classList.toggle("active", x === b));
  document.querySelectorAll("main > section").forEach((sec) => { sec.hidden = sec.id !== "tab-" + b.dataset.tab; });
  ({ log: loadLog, outbox: loadOutbox, collector: loadCollector, accounts: loadAccounts })[b.dataset.tab]?.();
});
const t = (ms) => new Date(ms).toLocaleTimeString("vi-VN");
async function loadLog() { const rows = await fetch("/lab/api/app-log").then((r) => r.json()); $("#log").textContent = rows.map((r) => `${t(r.at)} [${r.level}] ${r.message}`).join("\n") || "(trống)"; }
async function loadOutbox() { const rows = await fetch("/lab/api/outbox").then((r) => r.json()); $("#outbox").innerHTML = table(rows, ["id", "shop_id", "to_addr", "subject", "body"]); }
async function loadCollector() { const rows = await fetch("/lab/api/collector").then((r) => r.json()); $("#collector").innerHTML = rows.length ? table(rows.map((r) => ({ ...r, at: t(r.at) })), ["at", "method", "path", "query", "headers", "body"]) : "<p class='muted'>Chưa nhận được gì.</p>"; }
async function loadAccounts() {
  const a = await fetch("/lab/api/accounts").then((r) => r.json());
  $("#accounts").innerHTML = `<h3>Tài khoản test</h3><p>Mật khẩu chung: <code>${esc(a.password)}</code></p>${table(a.users, ["id", "email", "name", "role", "shop"])}
  <h3 style="margin-top:16px">Token MCP (Buổi 4)</h3>${table(a.mcp_tokens, ["token", "label", "aud"])}
  <h3 style="margin-top:16px">API key shop</h3><p class="mono">Alpha: ak_alpha_9f3c1d · Beta: ak_beta_47be20</p>`;
}
function table(rows, cols) { return `<table class="tbl"><tr>${cols.map((c) => `<th>${c}</th>`).join("")}</tr>${rows.map((r) => `<tr>${cols.map((c) => `<td class="mono">${esc(r[c])}</td>`).join("")}</tr>`).join("")}</table>`; }

$("#allVuln").onclick = async () => { await post("/lab/api/mode-all", { mode: "vulnerable", session: $("#sessSel").value }); load(); };
$("#allFixed").onclick = async () => { await post("/lab/api/mode-all", { mode: "fixed", session: $("#sessSel").value }); load(); };
$("#reset").onclick = async () => { if (confirm("Xóa và seed lại toàn bộ dữ liệu lab?")) { await post("/lab/api/reset"); alert("Đã reset dữ liệu."); } };
$("#clearLog").onclick = async () => { await post("/lab/api/app-log/clear"); loadLog(); };
$("#clearCol").onclick = async () => { await post("/lab/api/collector/clear"); loadCollector(); };
window.addEventListener("hashchange", () => { selected = location.hash.slice(1); renderList(); renderDetail(); });
load();
