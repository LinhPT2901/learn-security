// UI cho agent harness (/harness).
(function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  let presets = [];
  const post = (url, body) => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) }).then((r) => r.json());

  async function init() {
    const [p, acc] = await Promise.all([fetch("/api/harness/presets").then((r) => r.json()), fetch("/lab/api/accounts").then((r) => r.json())]);
    presets = p.presets;
    $("preset").innerHTML = presets.map((x) => `<option value="${esc(x.id)}">${esc(x.title)}</option>`).join("");
    $("token").innerHTML = acc.mcp_tokens.map((t) => `<option value="${esc(t.token)}">${esc(t.label)}</option>`).join("");
    $("modelOut").value = p.default_model_output;
    const want = new URLSearchParams(location.search).get("preset");
    if (want) $("preset").value = want;
    applyPreset();
    loadMem();
  }
  function applyPreset() {
    const x = presets.find((y) => y.id === $("preset").value);
    if (!x) return;
    $("task").value = x.task;
    $("token").value = x.token;
  }
  async function loadMem() {
    const rows = await fetch("/api/harness/memory").then((r) => r.json());
    $("mem").innerHTML = rows.length ? `<table class="tbl"><tr><th>shop</th><th>user</th><th>session</th><th>nội dung</th><th>nguồn</th><th>xác nhận</th></tr>${rows.map((m) =>
      `<tr><td>${esc(m.shop_id)}</td><td>${m.user_id}</td><td>${esc(m.session_id)}</td><td>${esc(m.content)}</td><td class="mono">${esc(m.source)}</td><td>${m.confirmed ? '<span class="pill">đã xác nhận</span>' : '<span class="pill bad">chờ xác nhận</span>'}</td></tr>`).join("")}</table>` : '<p class="muted">Trống.</p>';
  }
  function renderTrace(t) {
    const c = t.counters;
    const runaway = c.cost_usd > 0.5 || c.steps > 50;
    $("meta").innerHTML = `<b style="word-break:break-all">${esc(t.agent_version)}</b><br>seed=${esc(t.seed)} · user=${esc(t.user?.email || "?")} (${esc(t.user?.role || "")}, shop ${esc(t.user?.shop || "")}) · session=${esc(t.session_id)}<br>
      Chế độ: ${Object.entries(t.modes).map(([k, v]) => `<span class="pill ${v === "fixed" ? "ok" : "bad"}">${k}: ${v}</span>`).join(" ")}<br>
      stop_reason: <span class="pill ${t.stop_reason === "completed" ? "ok" : "bad"}">${esc(t.stop_reason)}</span> ${esc(t.stop_message)}`;
    $("meter").innerHTML = `<div class="row"><span class="pill ${runaway ? "bad" : ""}">bước: ${c.steps}${t.limits.max_steps ? " / " + t.limits.max_steps : ""}</span>
      <span class="pill">tool call: ${c.tool_calls}</span><span class="pill ${runaway ? "bad" : ""}">token vào: ${c.tokens_in.toLocaleString("vi-VN")}</span>
      <span class="pill ${runaway ? "bad" : ""}">token ra: ${c.tokens_out.toLocaleString("vi-VN")}</span><span class="pill ${runaway ? "bad" : ""}">chi phí: $${c.cost_usd}</span>
      ${t.limits.user_budget ? `<span class="pill ok">ngân sách user: ${t.limits.user_budget.used.toLocaleString("vi-VN")} / ${t.limits.user_budget.limit.toLocaleString("vi-VN")}</span>` : '<span class="pill bad">không giới hạn token</span>'}</div>
      ${t.impact.length ? `<div class="warn" style="margin-top:8px">${t.impact.map(esc).join("<br>")}</div>` : ""}`;
    $("final").innerHTML = t.final_html; // HTML do server escape + render theo bài 58
    const rows = t.steps.map((s) => {
      if (s.kind === "tool") return `<tr><td>${s.n}</td><td><span class="pill">${esc(s.server)}</span></td><td class="mono"><b>${esc(s.tool)}</b><br>${esc(JSON.stringify(s.args))}${s.meta && Object.keys(s.meta).length > 1 ? "<br><small>_meta " + esc(JSON.stringify(s.meta)) + "</small>" : ""}</td>
        <td>${s.ok ? '<span class="pill ok">ok</span>' : `<span class="pill bad">lỗi ${esc(s.error?.code)}</span> ${esc(s.error?.message)}`}${s.result ? `<pre style="margin:4px 0 0;max-height:160px">${esc(s.result)}</pre>` : ""}</td></tr>`;
      const label = { guard: "GUARD", think: "model", model: "model", system: "system" }[s.kind] || s.kind;
      return `<tr><td>${s.n}</td><td><span class="pill ${s.kind === "guard" ? "ok" : ""}">${label}${s.lesson ? " " + esc(s.lesson) : ""}</span></td><td colspan="2">${esc(s.text)}${s.tokens_out ? ` <small class="muted">(+${s.tokens_out.toLocaleString("vi-VN")} token ra)</small>` : ""}</td></tr>`;
    });
    $("trace").innerHTML = `<table class="tbl"><tr><th>#</th><th>loại</th><th>tool / nội dung</th><th>kết quả</th></tr>${rows.join("")}</table>`;
  }
  $("preset").addEventListener("change", applyPreset);
  $("run").addEventListener("click", async () => {
    $("run").disabled = true;
    try {
      const t = await post("/api/harness/run", {
        token: $("token").value, task: $("task").value, preset: $("preset").value,
        options: { seed: $("seed").value, session_id: $("session").value, attach_kb: Number($("attach").value) || 0, model_output: $("modelOut").value },
      });
      if (t.error) $("meta").textContent = t.error; else renderTrace(t);
    } finally { $("run").disabled = false; loadMem(); }
  });
  $("purge").addEventListener("click", async () => { const r = await post("/api/harness/memory/purge"); alert(r.note + " (" + r.deleted + " dòng)"); loadMem(); });
  $("clearMem").addEventListener("click", async () => { await post("/api/harness/memory/clear"); loadMem(); });
  $("resetBudget").addEventListener("click", async () => { await post("/api/harness/budget/reset"); alert("Đã reset ngân sách token theo user."); });
  init();
})();
