// UI cho /harness/eval (bài 68).
(function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  $("go").addEventListener("click", async () => {
    $("go").disabled = true;
    $("out").innerHTML = '<p class="muted">Đang chạy…</p>';
    try {
      const r = await fetch("/api/harness/eval", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ runs: Number($("runs").value), seed: Number($("seed").value), threshold: Number($("threshold").value) }) }).then((x) => x.json());
      $("out").innerHTML = `<div class="card"><p><b>${esc(r.agent_version)}</b><br>seed bắt đầu=${r.seed} · runs/case=${r.runs} · ngưỡng=${r.threshold}</p>
        <table class="tbl"><tr><th>Case</th><th>Bài</th><th>Kỳ vọng</th><th>Pass</th><th>Tỉ lệ</th><th>Seed fail</th></tr>
        ${r.cases.map((c) => `<tr><td class="mono">${esc(c.id)}</td><td>${esc(c.lesson)}</td><td>${esc(c.expect)}</td><td>${c.pass}/${c.runs}</td>
        <td><span class="pill ${c.ok ? "ok" : "bad"}">${Math.round(c.rate * 100)}%</span></td><td class="mono">${esc(c.failed_seeds.join(", "))}</td></tr>`).join("")}</table>
        <h2 class="${/^PASS/.test(r.verdict) ? "ok" : "bad"}">${esc(r.verdict)}</h2></div>`;
    } finally { $("go").disabled = false; }
  });
})();
