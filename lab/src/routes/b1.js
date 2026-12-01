// Buổi 1: nền tảng, authentication, session, cookie, OAuth, cấu hình, secret.
// Bài: 01–12, 39, 40, 65, 69, 70.
import { Router } from "express";
import { createHash, randomBytes } from "node:crypto";
import { join } from "node:path";
import { labDir, get, run, all, now, checkPassword } from "../db.js";
import { isVuln } from "../lib/vuln.js";
import { issueSession, logout, refresh, requireUser, currentUser } from "../lib/auth.js";
import { HttpError, esc, BASE } from "../lib/util.js";
import { page } from "../lib/page.js";

const r = Router();

// ---- Admin SPA -------------------------------------------------------------
r.get("/admin", (req, res) => res.sendFile(join(labDir, "public", "admin.html")));

// Bài 40: file cấu hình frontend. Bản lỗi nhúng secret vào JS mà ai cũng tải được.
r.get("/static-config.js", (req, res) => {
  const cfg = { apiBase: "/api", env: "staging" };
  if (isVuln(40)) {
    Object.assign(cfg, {
      adminApiToken: "shpat_FAKE_7d1e0c9a5b",
      webhookSecret: "whsec_alpha_lab_123",
      sentryDsn: "https://FAKEKEY@o0.ingest.example.test/1",
      note: "dùng chung secret với production cho tiện",
    });
  }
  res.type("application/javascript").send(`window.SHOPLAB_CONFIG = ${JSON.stringify(cfg, null, 2)};`);
});

// ---- Bài 09: login ---------------------------------------------------------
const LOCK_AFTER = 5;
const WINDOW = 10 * 60 * 1000;

r.post("/api/auth/login", (req, res, next) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const user = get("SELECT * FROM users WHERE email = ?", email);

  if (!isVuln(9)) {
    const fails = get("SELECT COUNT(*) AS n FROM login_attempts WHERE email = ? AND ok = 0 AND at > ?", email, now() - WINDOW).n;
    if (fails >= LOCK_AFTER) {
      res.set("Retry-After", "600");
      return next(new HttpError(429, "Đăng nhập tạm khóa do sai nhiều lần. Thử lại sau 10 phút."));
    }
  }
  // Luôn băm mật khẩu kể cả khi user không tồn tại để thời gian phản hồi tương đương.
  const ok = checkPassword(password, user?.password_hash || "scrypt$00$00");
  run("INSERT INTO login_attempts (email, at, ok) VALUES (?, ?, ?)", email, now(), ok && user ? 1 : 0);

  if (!user || !ok) {
    if (isVuln(9)) {
      // Lỗi: thông báo khác nhau → lộ email nào đã đăng ký.
      return next(user ? new HttpError(401, "Sai mật khẩu.") : new HttpError(404, "Email không tồn tại trong hệ thống."));
    }
    return next(new HttpError(401, "Email hoặc mật khẩu không đúng."));
  }
  const tokens = issueSession(user, req, res);
  res.json({
    ...tokens,
    user: { id: user.id, email: user.email, name: user.name, role: user.role, shop_id: user.shop_id },
    // Bài 03: bản lỗi bảo frontend lưu access token vào localStorage (đọc được bằng JS/XSS).
    client_storage: isVuln(3) ? "localStorage" : "httpOnly-cookie",
  });
});

r.post("/api/auth/logout", (req, res) => { logout(req, res); res.json({ ok: true }); });
r.post("/api/auth/logout-all", (req, res) => { logout(req, res, { allDevices: true }); res.json({ ok: true }); });
r.post("/api/auth/refresh", (req, res) => res.json(refresh(String(req.body?.refresh_token || ""))));

r.post("/api/auth/change-password", requireUser, (req, res) => {
  // Không đổi thật mật khẩu test để lab dùng lại được; chỉ mô phỏng phần thu hồi phiên.
  if (!isVuln(10)) {
    run("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id <> ?", req.user.id, req.user.sid);
    run("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND session_id <> ?", req.user.id, req.user.sid);
  }
  res.json({ ok: true, note: "Mô phỏng đổi mật khẩu (mật khẩu test giữ nguyên)." });
});

r.get("/api/me", requireUser, (req, res) => {
  const u = req.user;
  const shop = get("SELECT id, name, plan, campaign_quota FROM shops WHERE id = ?", u.shop_id);
  res.json({ id: u.id, email: u.email, name: u.name, role: u.role, shop });
});

r.get("/api/auth/sessions", requireUser, (req, res) => {
  res.json(all("SELECT id, created_at, revoked, ua FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 20", req.user.id)
    .map((s) => ({ ...s, current: s.id === req.user.sid })));
});

// ---- Bài 07: least privilege ----------------------------------------------
export function permissionsFor(user) {
  if (user.role === "owner") return ["campaigns:*", "notes:own", "customers:read", "customers:export", "billing:write", "users:manage"];
  // Lỗi cấu hình: role staff được cấp thừa quyền export khách hàng và billing.
  return isVuln(7)
    ? ["campaigns:*", "notes:own", "customers:read", "customers:export", "billing:write"]
    : ["campaigns:read", "campaigns:write_draft", "notes:own", "customers:read"];
}
r.get("/api/me/permissions", requireUser, (req, res) => res.json({ role: req.user.role, permissions: permissionsFor(req.user) }));

// ---- Bài 12: OAuth giả lập -------------------------------------------------
// Ứng dụng đối tác "Partner Analytics" xin quyền đọc campaign của shop.
const CLIENT = { id: "partner-analytics", redirect_uri: `${BASE}/oauth/partner/callback`, scopes: ["read_campaigns"] };
const codes = new Map();
const s256 = (v) => createHash("sha256").update(v).digest("base64url");

r.get("/oauth/partner/start", (req, res) => {
  // App đối tác tạo state + PKCE, lưu vào cookie rồi chuyển user sang trang authorize.
  const state = randomBytes(8).toString("hex");
  const verifier = randomBytes(24).toString("base64url");
  res.cookie("partner_oauth", JSON.stringify({ state, verifier }), { httpOnly: true, sameSite: "lax", path: "/oauth" });
  const q = new URLSearchParams({ client_id: CLIENT.id, redirect_uri: CLIENT.redirect_uri, response_type: "code", scope: "read_campaigns", state, code_challenge: s256(verifier), code_challenge_method: "S256" });
  res.redirect(`/oauth/authorize?${q}`);
});

r.get("/oauth/authorize", (req, res, next) => {
  const q = req.query;
  const user = currentUser(req);
  if (!user) return res.send(page(res, "Đăng nhập", `<div class="card"><h1>Cần đăng nhập</h1><p>Hãy <a href="/admin">đăng nhập admin</a> rồi mở lại link này.</p><p class="mono muted">${esc(req.originalUrl)}</p></div>`));
  if (q.client_id !== CLIENT.id) return next(new HttpError(400, "client_id không hợp lệ."));
  const scopes = String(q.scope || "").split(/[ ,]+/).filter(Boolean);
  if (!isVuln(12)) {
    if (q.redirect_uri !== CLIENT.redirect_uri) return next(new HttpError(400, "redirect_uri không khớp với URI đã đăng ký."));
    if (!q.state) return next(new HttpError(400, "Thiếu tham số state."));
    if (!q.code_challenge || q.code_challenge_method !== "S256") return next(new HttpError(400, "Thiếu PKCE (code_challenge S256)."));
    const extra = scopes.filter((s) => !CLIENT.scopes.includes(s));
    if (extra.length) return next(new HttpError(400, `Scope không được phép: ${extra.join(", ")}`));
  }
  const body = `<div class="card"><h1>Cấp quyền cho Partner Analytics</h1>
<p>Shop: <b>${esc(user.shop_id)}</b> · User: ${esc(user.email)}</p>
<p>Ứng dụng xin các quyền:</p><ul>${scopes.map((s) => `<li class="mono">${esc(s)}</li>`).join("") || "<li>(không có)</li>"}</ul>
<p class="muted">Sau khi đồng ý, trình duyệt chuyển tới: <span class="mono">${esc(q.redirect_uri)}</span></p>
<form method="post" action="/oauth/authorize">${["client_id", "redirect_uri", "state", "scope", "code_challenge"].map((k) => `<input type="hidden" name="${k}" value="${esc(q[k] || "")}">`).join("")}
<button class="btn">Đồng ý</button></form></div>`;
  res.send(page(res, "OAuth consent", body));
});

r.post("/oauth/authorize", requireUser, (req, res, next) => {
  const b = req.body;
  if (!isVuln(12) && b.redirect_uri !== CLIENT.redirect_uri) return next(new HttpError(400, "redirect_uri không khớp."));
  const code = "code_" + randomBytes(10).toString("hex");
  codes.set(code, { user_id: req.user.id, shop: req.user.shop_id, scope: b.scope, challenge: b.code_challenge, redirect_uri: b.redirect_uri, exp: now() + 60_000 });
  const url = new URL(b.redirect_uri, BASE);
  url.searchParams.set("code", code);
  if (b.state) url.searchParams.set("state", b.state);
  res.redirect(url.toString());
});

r.post("/oauth/token", (req, res, next) => {
  const { code, code_verifier, redirect_uri } = req.body || {};
  const c = codes.get(code);
  if (!c || c.exp < now()) return next(new HttpError(400, "invalid_grant"));
  if (!isVuln(12)) {
    if (redirect_uri !== c.redirect_uri) return next(new HttpError(400, "redirect_uri không khớp lúc đổi code."));
    if (!code_verifier || s256(code_verifier) !== c.challenge) return next(new HttpError(400, "PKCE code_verifier sai."));
  }
  codes.delete(code);
  res.json({ access_token: "pat_" + randomBytes(12).toString("hex"), scope: c.scope, shop: c.shop, token_type: "bearer" });
});

r.get("/oauth/partner/callback", (req, res) => {
  let saved = {};
  try { saved = JSON.parse(req.cookies.partner_oauth || "{}"); } catch { /* ignore */ }
  const { code, state } = req.query;
  let verdict;
  if (!isVuln(12) && (!state || state !== saved.state)) verdict = `<p class="bad">Từ chối: state không khớp (có thể là CSRF login / code injection).</p>`;
  else verdict = `<p class="ok">Partner đã nhận code và đổi lấy token.</p>`;
  res.send(page(res, "Partner callback", `<div class="card"><h1>Partner Analytics – callback</h1>
<table class="tbl"><tr><th>code</th><td class="mono">${esc(code)}</td></tr><tr><th>state nhận</th><td class="mono">${esc(state || "(không có)")}</td></tr><tr><th>state đã lưu</th><td class="mono">${esc(saved.state || "(không có)")}</td></tr></table>${verdict}</div>`));
});

// ---- Bài 39: cấu hình server ---------------------------------------------
r.get("/debug/info", (req, res, next) => {
  if (!isVuln(39)) return next(new HttpError(404, "Không tìm thấy."));
  res.json({ app: "ShopLab", version: "1.4.2", node: process.version, env: "production", debug: true, db: "sqlite:data/lab.db", admin_email: "anna@alpha.test", uptime_s: Math.round(process.uptime()) });
});
r.get("/api/crash", () => { throw new TypeError("Cannot read properties of undefined (reading 'shop_id') at CampaignService.load"); });

// ---- Trang kiến trúc (bài 01, 06, 65) -------------------------------------
r.get("/lab/architecture", (req, res) => res.sendFile(join(labDir, "public", "architecture.html")));
r.get("/lab/worksheets", (req, res) => res.sendFile(join(labDir, "public", "worksheets.html")));

export default r;
