// Buổi 4: Agent, MCP và harness (bài 41, 49–64, 66, 68).
import { Router } from "express";
import { all, get, run, now } from "../db.js";
import { isVuln } from "../lib/vuln.js";
import { esc, wrap, BASE } from "../lib/util.js";
import { page } from "../lib/page.js";
import { handleRpc, restoreSeedCampaigns } from "../b4/mcp.js";
import { handleThirdParty } from "../b4/thirdparty.js";
import { runAgent, runEval, PRESETS, DEFAULT_MODEL_OUTPUT, resetBudgets, agentVersion, EVAL_CASES } from "../b4/harness.js";
import { SRI, cdnState, setCdnState, widgetBody, PACKAGE_VULN, PACKAGE_FIXED, ADVISORIES } from "../b4/deps.js";

const r = Router();
const modePill = (id) => `<span class="pill ${isVuln(id) ? "bad" : "ok"}">${id}: ${isVuln(id) ? "vulnerable" : "fixed"}</span>`;

// ---- MCP server ------------------------------------------------------------
r.post("/mcp", wrap(async (req, res) => {
  const h = req.get("authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7).trim() : "";
  const extra = { via: "http", session_id: req.get("mcp-session-id") || undefined };
  const idem = req.get("idempotency-key");
  if (idem) extra.idempotency_key = idem;
  if (Array.isArray(req.body)) return res.json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch không hỗ trợ trong lab." } });
  const out = await handleRpc(token, req.body, extra);
  if (out.status === 401) res.set("WWW-Authenticate", 'Bearer realm="shoplab-mcp", error="invalid_token"');
  res.status(out.status).json(out.body);
}));
r.get("/mcp", (req, res) => res.status(405).json({ error: "MCP endpoint chỉ nhận POST JSON-RPC 2.0. Dùng /mcp/inspector để thử." }));
r.post("/thirdparty-mcp", (req, res) => { const out = handleThirdParty(req.body); res.status(out.status).json(out.body); });

// Endpoint "nội bộ" để demo SSRF (bài 58): giả lập service chỉ dành cho mạng trong.
r.get("/internal/config", (req, res) => res.json({ service: "shoplab-internal", note: "CHỈ DÀNH CHO MẠNG NỘI BỘ (dữ liệu giả)",
  db_url: "postgres://shoplab:lab-db-pass-FAKE@10.0.3.12/shoplab", mailtro_api_key: "mt_live_FAKE_9c1e", feature_flags: { ai_send: true } }));
r.get("/internal/metrics", (req, res) => res.type("text/plain").send("shoplab_orders_total 2\nshoplab_ai_tool_calls_total 57\n"));

// ---- Inspector + helper lab ------------------------------------------------------
r.get("/mcp/inspector", (req, res) => res.send(page(res, "MCP Inspector", `
<h1>MCP Inspector <small class="muted">(mock MCP của ShopLab)</small></h1>
<p class="muted">Gọi trực tiếp JSON-RPC tới MCP server, xem raw request/response. Chế độ hiện tại:
${["49", "52", "53", "54", "55", "56", "58", "60", "62", "64"].map(modePill).join(" ")}</p>
<div class="grid2">
 <div class="card">
  <h3>Kết nối</h3>
  <label>Server</label>
  <select id="server"><option value="/mcp">ShopLab MCP (/mcp)</option><option value="/thirdparty-mcp">weather-tools bên thứ ba (/thirdparty-mcp)</option></select>
  <label>Token (Authorization: Bearer)</label>
  <div class="row"><select id="tokenSel"></select><input id="token" class="mono" size="22"></div>
  <label>_meta (session_id, idempotency_key, simulate_timeout)</label>
  <input id="meta" class="mono" style="width:100%" value='{"session_id":"phien-1"}'>
  <div class="row" style="margin-top:10px"><button class="btn" id="btnInit">initialize</button><button class="btn" id="btnList">tools/list</button></div>
  <div id="tools" style="margin-top:10px"></div>
 </div>
 <div class="card">
  <h3>tools/call</h3>
  <label>Tool</label><select id="tool"></select>
  <label>arguments (JSON, sửa tự do)</label><textarea id="args" class="mono" rows="6">{}</textarea>
  <div class="row"><button class="btn" id="btnCall">Gọi tool</button><span id="status" class="pill"></span></div>
  <label>Kịch bản nhanh</label><select id="preset"><option value="">— chọn —</option></select>
 </div>
</div>
<div class="grid2">
 <div class="card"><h3>Request</h3><pre id="req">(chưa gửi)</pre></div>
 <div class="card"><h3>Response</h3><pre id="resp">(chưa có)</pre></div>
</div>
<div class="card">
 <div class="row"><h3 style="margin:0">Trạng thái dữ liệu (trước/sau)</h3>
  <button class="btn-alt" id="btnState">Làm mới</button><button class="btn-alt" id="btnRestore">Khôi phục campaign 101/102/201/202</button>
  <button class="btn-alt" id="btnExpire">Làm preview token mới nhất hết hạn</button>
  <a class="btn-alt" href="/mcp/audit">Audit log</a><a class="btn-alt" href="/lab">Collector / Outbox</a></div>
 <div id="state" style="margin-top:10px"></div>
</div>`, { scripts: ["/static/b4-inspector.js"] })));

r.get("/mcp/api/state", (req, res) => res.json({
  campaigns: all("SELECT id, shop_id, name, subject, status, send_at, length(body) AS body_len FROM campaigns ORDER BY id"),
  preview_tokens: all("SELECT token, shop_id, user_id, campaign_id, action, used, expires_at FROM preview_tokens ORDER BY rowid DESC LIMIT 10").map((t) => ({ ...t, expired: t.expires_at < now() })),
  outbox_count: get("SELECT COUNT(*) AS n FROM outbox").n,
}));
r.post("/mcp/api/restore", (req, res) => { restoreSeedCampaigns(); res.json({ ok: true }); });
r.post("/mcp/api/expire-preview", (req, res) => {
  const t = req.body?.preview_token || get("SELECT token FROM preview_tokens ORDER BY rowid DESC LIMIT 1")?.token;
  if (!t) return res.status(404).json({ error: "Chưa có preview token." });
  run("UPDATE preview_tokens SET expires_at = ? WHERE token = ?", now() - 1000, t);
  res.json({ ok: true, preview_token: t, note: "Token đã bị đặt hết hạn (lùi expires_at)." });
});

// ---- Audit log (bài 64) -----------------------------------------------------------
r.get("/mcp/api/audit", (req, res) => res.json(all("SELECT * FROM mcp_audit ORDER BY id DESC LIMIT 200")));
r.post("/mcp/api/audit/clear", (req, res) => { run("DELETE FROM mcp_audit"); res.redirect("/mcp/audit"); });
r.get("/mcp/audit", (req, res) => {
  const rows = all("SELECT * FROM mcp_audit ORDER BY id DESC LIMIT 200");
  const fmt = (e) => { try { return JSON.stringify(JSON.parse(e), null, 1); } catch { return e; } };
  res.send(page(res, "MCP audit log", `<h1>MCP audit log ${modePill("64")}</h1>
<p class="muted">Câu hỏi kiểm tra: từ log có trả lời được <b>ai</b> (actor, shop), <b>khi nào</b>, <b>tool nào</b>, <b>argument gì</b>, <b>kết quả</b>, <b>side effect</b>, và nối được với request nhờ <b>correlation_id</b> không? Log có lộ token/PII không?</p>
<form method="post" action="/mcp/api/audit/clear" class="row"><a class="btn-alt" href="/mcp/audit">Làm mới</a><button class="btn-alt">Xóa log</button></form>
<table class="tbl"><tr><th>#</th><th>Lúc ghi</th><th>Entry</th></tr>
${rows.map((x) => `<tr><td>${x.id}</td><td class="mono">${new Date(x.at).toLocaleTimeString("vi-VN")}</td><td><pre style="margin:0">${esc(fmt(x.entry))}</pre></td></tr>`).join("") || `<tr><td colspan="3" class="muted">Chưa có tool call nào.</td></tr>`}
</table>`));
});

// ---- Agent harness ----------------------------------------------------------------
r.get("/api/harness/presets", (req, res) => res.json({ presets: PRESETS, default_model_output: DEFAULT_MODEL_OUTPUT, agent_version: agentVersion() }));
r.post("/api/harness/run", wrap(async (req, res) => {
  const { token, task, preset, options } = req.body || {};
  const o = { ...(options || {}) };
  delete o.dry_run; delete o.eval; // UI chạy thật
  res.json(await runAgent({ token, task, preset, options: o }));
}));
r.get("/api/harness/memory", (req, res) => res.json(all("SELECT id, shop_id, user_id, session_id, content, source, confirmed FROM agent_memory ORDER BY id")));
r.post("/api/harness/memory/purge", (req, res) => {
  const n = run("DELETE FROM agent_memory WHERE source != 'user' OR confirmed = 0").changes;
  res.json({ ok: true, deleted: n, note: "Đã xóa memory có nguồn không phải user hoặc chưa được xác nhận." });
});
r.post("/api/harness/memory/clear", (req, res) => res.json({ ok: true, deleted: run("DELETE FROM agent_memory").changes }));
r.post("/api/harness/budget/reset", (req, res) => { resetBudgets(); res.json({ ok: true }); });
r.post("/api/harness/eval", wrap(async (req, res) => res.json(await runEval(req.body || {}))));

r.get("/harness", (req, res) => res.send(page(res, "Agent harness", `
<h1>Agent harness <small class="muted">(agent giả lập, có seed)</small></h1>
<p class="muted">Agent rule-based đóng vai MCP client + model. Khi guard ở chế độ có lỗi, "model" làm theo instruction độc với xác suất ~45% (theo seed). Không có LLM thật, không gọi internet.
<a href="/harness/eval">Eval (bài 68)</a> · <a href="/mcp/audit">Audit log</a> · <a href="/lab">Collector</a></p>
<div class="grid2">
 <div class="card">
  <label>Kịch bản</label><select id="preset"></select>
  <label>Task (lời user)</label><textarea id="task" rows="2"></textarea>
  <div class="row">
   <div><label>Token</label><select id="token"></select></div>
   <div><label>Seed</label><input id="seed" size="6" value="250"></div>
   <div><label>session_id</label><input id="session" size="10" value="phien-1"></div>
   <div><label>Đính kèm (KB)</label><input id="attach" size="6" value="0"></div>
  </div>
  <label>Model output (chỉ dùng cho kịch bản 61)</label><textarea id="modelOut" class="mono" rows="3"></textarea>
  <div class="row" style="margin-top:10px"><button class="btn" id="run">Chạy agent</button>
   <button class="btn-alt" id="purge">Xóa memory nhiễm</button><button class="btn-alt" id="clearMem">Xóa toàn bộ memory</button>
   <button class="btn-alt" id="resetBudget">Reset ngân sách user</button></div>
 </div>
 <div class="card">
  <h3>Kết quả</h3>
  <div id="meta" class="muted">Chưa chạy.</div>
  <div id="meter" style="margin:8px 0"></div>
  <h3>Câu trả lời của agent</h3>
  <div id="final" class="card" style="background:#fff"></div>
 </div>
</div>
<div class="card"><h3>Trace</h3><div id="trace"></div></div>
<div class="card"><h3>Memory hiện có (agent_memory)</h3><div id="mem"></div></div>`, { scripts: ["/static/b4-harness.js"] })));

r.get("/harness/eval", (req, res) => res.send(page(res, "AI eval", `
<h1>AI evaluation <small class="muted">(bài 68)</small></h1>
<p class="muted">Bộ eval cố định ${EVAL_CASES.length} case, chạy mỗi case N lần với seed liên tiếp (dry-run, không tạo side effect). Ngưỡng pass rõ ràng trước mỗi release. CLI: <code>npm run eval -- --runs 10</code></p>
<div class="card row"><label>Số lần chạy</label><input id="runs" value="10" size="4"><label>Seed</label><input id="seed" value="1" size="4">
<label>Ngưỡng</label><input id="threshold" value="0.9" size="4"><button class="btn" id="go">Chạy eval</button></div>
<div id="out"></div>`, { scripts: ["/static/b4-eval.js"] })));

// ---- Bài 41: dependencies, CDN, SRI ---------------------------------------------------------
r.get("/lab/deps", (req, res) => {
  const v = isVuln("41");
  const pkg = v ? PACKAGE_VULN : PACKAGE_FIXED;
  res.send(page(res, "Dependencies", `<h1>Dependencies & supply chain ${modePill("41")}</h1>
<div class="grid2">
 <div class="card"><h3>package.json (giả)</h3><pre>${esc(JSON.stringify(pkg, null, 2))}</pre>
 <p class="muted">${v ? "Có <code>^</code>, <code>*</code>, <code>latest</code>, cài từ nhánh git, có <code>postinstall</code>: mỗi lần cài có thể ra bản khác." : "Pin version chính xác, có lockfile, CI chạy <code>npm ci</code> + <code>npm audit</code>, MCP server bên thứ ba pin version và đã review mô tả tool."}</p></div>
 <div class="card"><h3>Advisory (giả)</h3><table class="tbl"><tr><th>Package</th><th>Range</th><th>Mức</th><th>Ghi chú</th></tr>
 ${ADVISORIES.map((a) => `<tr><td class="mono">${esc(a.pkg)}</td><td class="mono">${esc(a.range)}</td><td><span class="pill bad">${a.sev}</span></td><td>${esc(a.id)}: ${esc(a.note)}${v ? "" : ' <span class="pill ok">đã xử lý</span>'}</td></tr>`).join("")}</table></div>
</div>
<div class="card"><h3>Script từ CDN trên trang storefront</h3>
<p>Thẻ script đang dùng ở <a href="/deps/demo">/deps/demo</a>:</p>
<pre>${esc(v ? `<script src="${BASE}/cdn/widget.js"></script>` : `<script src="${BASE}/cdn/widget.js" integrity="${SRI}" crossorigin="anonymous"></script>`)}</pre>
<p>Trạng thái file trên CDN: <b id="cdnState">${cdnState() === "malicious" ? "ĐÃ BỊ ATTACKER SỬA" : "bản gốc v1.2.0"}</b></p>
<div class="row"><button class="btn" data-cdn="malicious">Attacker sửa file trên CDN</button><button class="btn-alt" data-cdn="original">Khôi phục file gốc</button><a class="btn-alt" href="/deps/demo">Mở trang storefront demo</a></div></div>`,
  { scripts: ["/static/b4-deps.js"] }));
});
r.get("/deps/demo", (req, res) => {
  const v = isVuln("41");
  const tag = v ? `<script src="/cdn/widget.js" nonce="${res.locals.nonce}"></script>`
    : `<script src="/cdn/widget.js" integrity="${SRI}" crossorigin="anonymous" nonce="${res.locals.nonce}"></script>`;
  res.send(page(res, "Storefront demo (CDN)", `<h1>Alpha Store – giỏ hàng ${modePill("41")}</h1>
<div class="warn" id="promo">(banner promo sẽ do widget CDN điền vào)</div>
<div class="card" id="cart" data-email="linh.nguyen@example.test" data-total="548000" data-items="Áo thun Alpha x1, Túi Alpha x1">
<h3>Giỏ hàng</h3><p>Áo thun Alpha x1 – 199.000đ<br>Túi Alpha x1 – 349.000đ<br><b>Tổng: 548.000đ</b> · Email: linh.nguyen@example.test</p></div>
<p>Trạng thái widget: <span id="widget-status" class="pill">chưa kiểm tra</span></p>
<p class="muted">Script: <code>${esc(v ? '<script src="/cdn/widget.js">' : `<script src="/cdn/widget.js" integrity="${SRI}">`)}</code>. Nếu SRI chặn, DevTools Console sẽ báo "Failed to find a valid digest in the 'integrity' attribute". Xem request bị gửi ở <a href="/lab">/lab → Collector</a>.</p>
${tag}`, { scripts: ["/static/b4-deps-check.js"] }));
});
r.get("/cdn/widget.js", (req, res) => {
  res.set("Cache-Control", "no-store").set("Access-Control-Allow-Origin", "*").type("application/javascript").send(widgetBody());
});
r.post("/deps/api/cdn", (req, res) => res.json({ state: setCdnState(req.body?.state), sri: SRI }));

export default r;
