// Buổi 3 – dữ liệu biến thành lệnh: XSS (17–19), injection (20–22), file (29–32), LLM app ShopBot (42–48).
// Mỗi lỗi có nhánh vulnerable và fixed theo isVuln("NN"). Mọi kết quả nguy hiểm đều được MÔ PHỎNG.
import express, { Router } from "express";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, extname, join, relative, resolve, sep } from "node:path";
import { db, dataDir, all, get, run, now } from "../db.js";
import { isVuln } from "../lib/vuln.js";
import { requireUser, currentUser } from "../lib/auth.js";
import { esc, jsStr, HttpError } from "../lib/util.js";
import { page } from "../lib/page.js";
import { sanitizeDenylist, sanitizeAllowlist, escBodyOnly, safeUrl, csvCell } from "../b3/sanitize.js";
import { renderVuln, renderSafe, ALLOWED_PLACEHOLDERS } from "../b3/template.js";
import { simulateShell, FAKE_PASSWD } from "../b3/shell.js";
import { fakeResolve, isPrivateIp, parseIPv4Loose, ipToStr, isPrivateIPv4, privateIPv6, internalRespond, FAKE_CLOUD_CREDS } from "../b3/ssrf.js";
import { makePng, readPngSize, sniff, EVIL_SVG, GOOD_SVG, EVIL_HTML } from "../b3/png.js";
import { matches } from "../b3/matcher.js";
import { runAgent, remember } from "../b3/agent.js";

const r = Router();
export default r;

const LAB_PORT = Number(process.env.LAB_PORT || 4174);
const uploadsDir = () => { const d = join(dataDir, "uploads"); mkdirSync(d, { recursive: true }); return d; };
const sandboxRoot = resolve(dataDir, "sandbox");
const vnd = (n) => Number(n).toLocaleString("vi-VN") + "đ";
const jsonBlock = (id, data) => `<script type="application/json" id="${id}">${JSON.stringify(data).replace(/</g, "\\u003c")}</script>`;

// Bài 31 cần cột visibility cho bảng files. Thêm idempotent (nên chuyển vào schema của db.js).
try { db.exec("ALTER TABLE files ADD COLUMN visibility TEXT DEFAULT 'private'"); } catch { /* đã có cột */ }

const LOGIN_HINT = `<div class="card warn"><b>Cần đăng nhập.</b> Vào <a href="/admin">/admin</a> đăng nhập (ví dụ <code>anna@alpha.test</code> / <code>Passw0rd!</code>) rồi quay lại trang này.
Hoặc gọi <code>POST /api/auth/login {"email","password"}</code> để nhận cookie <code>sl_session</code>.</div>`;

function myProduct(user, id) {
  const p = get("SELECT * FROM products WHERE id = ? AND shop_id = ?", Number(id), user.shop_id);
  if (!p) throw new HttpError(404, "Không tìm thấy sản phẩm trong shop của bạn.");
  return p;
}

// ============================================================================
// Bài 17, 18, 19 – Storefront: cùng một label xuất hiện ở nhiều context
// ============================================================================
r.get("/store/:shop", (req, res) => {
  const shop = get("SELECT id, name FROM shops WHERE id = ?", req.params.shop);
  if (!shop) throw new HttpError(404, "Không có shop này.");
  const q = String(req.query.q ?? "");
  const products = q
    ? all("SELECT * FROM products WHERE shop_id = ? AND (title LIKE ? OR label LIKE ?) ORDER BY id", shop.id, `%${q}%`, `%${q}%`)
    : all("SELECT * FROM products WHERE shop_id = ? ORDER BY id", shop.id);
  const v17 = isVuln("17"), v18 = isVuln("18"), v19 = isVuln("19");

  const cards = products.map((p) => {
    const labelBody = v17 ? p.label : esc(p.label);                  // context: HTML body (bài 17)
    const labelAttr = v18 ? escBodyOnly(p.label) : esc(p.label);     // context: attribute (bài 18) – bản lỗi không encode dấu nháy
    const href = v18 ? p.label_url : safeUrl(p.label_url);           // context: URL (bài 18)
    const rich = v19 ? sanitizeDenylist(p.rich_description) : sanitizeAllowlist(p.rich_description); // bài 19
    return `<div class="card product" data-product-id="${p.id}">
  <img src="/store/${esc(shop.id)}/img/${p.id}.svg" alt="${labelAttr}" width="160" height="90">
  <h3>${esc(p.title)}</h3>
  <p><span class="pill label">${labelBody}</span> <b>${vnd(p.price)}</b></p>
  <div class="rich">${rich}</div>
  <p class="row"><a href="${href}">Xem bộ sưu tập</a>
  <button class="btn add-cart" data-id="${p.id}" data-title="${esc(p.title)}">Thêm vào giỏ</button></p>
</div>`;
  }).join("\n");

  const echo = q ? `<p>Kết quả cho: <span id="q-echo">${v17 ? q : esc(q)}</span> (${products.length} sản phẩm)</p>` : "";
  const body = `<div id="b3cfg" data-dom-vuln="${v17 ? 1 : 0}" hidden></div>
<div class="card"><h1>${esc(shop.name)}</h1>
<form method="get" class="row"><input name="q" value="${esc(q)}" placeholder="Tìm sản phẩm…"> <button class="btn">Tìm</button>
<a class="btn-alt" href="#promo=GIAM10">Xem mã khuyến mãi</a></form>
${echo}
<div id="promo" class="warn" hidden></div></div>
<div class="grid2">${cards || '<div class="card muted">Không có sản phẩm.</div>'}</div>
<aside class="card" id="cart-drawer"><h3>Giỏ hàng (cart drawer)</h3><ul id="cart-items"></ul><p class="muted" id="cart-empty">Chưa có sản phẩm.</p></aside>`;

  // Context: chuỗi JavaScript trong script inline của cart drawer (bài 18).
  const inline = "var cartLabels = {};\n" + products.map((p) => `cartLabels[${p.id}] = '${v18 ? p.label : jsStr(p.label)}';`).join("\n");
  res.send(page(res, shop.name, body, { scripts: ["/static/b3-store.js"], inline }));
});

// Ảnh giữ chỗ cho product card (để `<img onload>` có thể chạy khi attribute bị phá).
r.get("/store/:shop/img/:id.svg", (req, res) => {
  const p = get("SELECT title FROM products WHERE id = ? AND shop_id = ?", Number(req.params.id), req.params.shop);
  res.type("image/svg+xml").send(`<svg xmlns="http://www.w3.org/2000/svg" width="160" height="90"><rect width="160" height="90" fill="#efe1d3"/><text x="8" y="50" font-size="12" fill="#29160f">${esc(p?.title || "Sản phẩm")}</text></svg>`);
});

// --- Merchant: sửa label / label_url / rich_description ---------------------
r.get("/admin/products", (req, res) => {
  const user = currentUser(req);
  if (!user) return res.send(page(res, "Sản phẩm", `<h1>Sản phẩm của shop</h1>${LOGIN_HINT}`));
  const products = all("SELECT id, title, price, label, label_url, description, rich_description FROM products WHERE shop_id = ? ORDER BY id", user.shop_id);
  const body = `<h1>Sản phẩm của shop <span class="pill">${esc(user.shop_id)}</span></h1>
<div class="card"><p class="muted">Đăng nhập: ${esc(user.email)}. Giá trị lưu nguyên văn (raw); việc encode/sanitize xảy ra lúc render ở từng nơi hiển thị.</p>
<p class="row"><a class="btn-alt" href="/store/${esc(user.shop_id)}">Mở storefront</a>
<a class="btn-alt" href="/api/products/export.csv">Tải CSV export</a>
<a class="btn-alt" href="/admin/tools">Công cụ (template, DNS, SSRF, file)</a>
<a class="btn-alt" href="/admin/files">File upload</a>
<a class="btn-alt" href="/assistant">ShopBot</a></p>
<p class="muted">Canary gợi ý: <code>qa7319&lt;b&gt;'"</code></p></div>
<div id="product-list"></div>
<div class="card"><h3>API response gần nhất</h3><pre id="api-response">(chưa lưu)</pre></div>
${jsonBlock("b3-data", { products })}`;
  res.send(page(res, "Sản phẩm", body, { scripts: ["/static/b3-admin.js"] }));
});

// Authz luôn an toàn: chỉ sửa sản phẩm của shop mình.
r.put("/api/products/:id", requireUser, (req, res) => {
  const p = myProduct(req.user, req.params.id);
  const fields = ["title", "label", "label_url", "description", "rich_description"];
  const next = { ...p };
  for (const f of fields) if (typeof req.body?.[f] === "string") next[f] = req.body[f].slice(0, 5000);
  run("UPDATE products SET title=?, label=?, label_url=?, description=?, rich_description=? WHERE id=?",
    next.title, next.label, next.label_url, next.description, next.rich_description, p.id);
  res.json({ ok: true, product: get("SELECT id, shop_id, title, price, label, label_url, description, rich_description FROM products WHERE id = ?", p.id) });
});

// Email preview: thêm một nơi hiển thị label (HTML body + URL + rich).
r.get("/admin/products/:id/email-preview", (req, res) => {
  const user = currentUser(req);
  if (!user) return res.send(page(res, "Email preview", `<h1>Xem trước email</h1>${LOGIN_HINT}`));
  const p = myProduct(user, req.params.id);
  const shop = get("SELECT name FROM shops WHERE id = ?", user.shop_id);
  const label = isVuln("17") ? p.label : esc(p.label);
  const href = isVuln("18") ? p.label_url : safeUrl(p.label_url);
  const rich = isVuln("19") ? sanitizeDenylist(p.rich_description) : sanitizeAllowlist(p.rich_description);
  const body = `<h1>Xem trước email “Sản phẩm mới”</h1>
<p class="muted">Context: label trong HTML body của email, label_url trong href, rich_description sau sanitizer.</p>
<div class="card" style="background:#fff;max-width:640px">
  <p class="muted">Từ: ${esc(shop.name)} &lt;no-reply@shoplab.test&gt; · Tới: khách hàng</p>
  <h2 id="email-label">${label}</h2>
  <p>${esc(p.title)} – <b>${vnd(p.price)}</b></p>
  <div class="rich">${rich}</div>
  <p><a class="btn" href="${href}">Mua ngay</a></p>
</div>
<p><a href="/admin/products">← Quay lại danh sách sản phẩm</a></p>`;
  res.send(page(res, "Email preview", body));
});

// CSV export: context bảng tính (formula injection). Khóa theo bài 18 (encode theo context).
r.get("/api/products/export.csv", requireUser, (req, res) => {
  const safe = !isVuln("18");
  const rows = all("SELECT id, title, price, label, label_url FROM products WHERE shop_id = ? ORDER BY id", req.user.shop_id);
  const lines = [["id", "title", "price", "label", "label_url"].map((h) => csvCell(h, safe)).join(",")]
    .concat(rows.map((p) => [p.id, p.title, p.price, p.label, p.label_url].map((v) => csvCell(v, safe)).join(",")));
  res.set("Content-Disposition", `attachment; filename="products-${req.user.shop_id}.csv"`);
  res.type("text/csv; charset=utf-8").send("\uFEFF" + lines.join("\r\n") + "\r\n");
});

// ============================================================================
// Bài 20 – SQL injection & NoSQL injection
// ============================================================================
const SORTS = { id: "id", price: "price", "-price": "price DESC", title: "title" };
r.get("/api/products/search", (req, res) => {
  const shop = String(req.query.shop || "alpha");
  const q = String(req.query.q ?? "");
  const sort = String(req.query.sort || "id");
  if (isVuln("20")) {
    // LỖI: nối chuỗi trực tiếp vào câu SQL (cả WHERE lẫn ORDER BY).
    const sql = `SELECT id, shop_id, title, price, label FROM products WHERE shop_id = '${shop}' AND title LIKE '%${q}%' ORDER BY ${sort}`;
    try {
      const products = db.prepare(sql).all();
      return res.json({ shop, q, sort, count: products.length, products });
    } catch (e) {
      return res.status(500).json({ error: `SQLITE_ERROR: ${e.message}`, sql });
    }
  }
  if (!Object.hasOwn(SORTS, sort)) return res.status(400).json({ error: `sort không hợp lệ. Cho phép: ${Object.keys(SORTS).join(", ")}` });
  const products = all(`SELECT id, shop_id, title, price, label FROM products WHERE shop_id = ? AND title LIKE ? ORDER BY ${SORTS[sort]}`, shop, `%${q}%`);
  res.json({ shop, q, sort, count: products.length, products });
});

r.post("/api/customers/find", requireUser, (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const keys = ["email", "name", "phone"].filter((k) => k in body);
  if (!keys.length) return res.status(400).json({ error: "Cần ít nhất một trường: email, name, phone." });
  const cols = (c) => ({ id: c.id, shop_id: c.shop_id, email: c.email, name: c.name, phone: c.phone });
  if (isVuln("20")) {
    // LỖI: filter từ JSON đưa thẳng vào "collection.find()"; tưởng email là duy nhất nên quên lọc shop.
    const filter = Object.fromEntries(keys.map((k) => [k, body[k]]));
    const docs = all("SELECT * FROM customers").filter((c) => matches(c, filter));
    return res.json({ filter, count: docs.length, customers: docs.map(cols) });
  }
  for (const k of keys) if (typeof body[k] !== "string") return res.status(400).json({ error: `Trường ${k} phải là chuỗi (không nhận object/toán tử).` });
  const docs = all("SELECT * FROM customers WHERE shop_id = ?", req.user.shop_id).filter((c) => keys.every((k) => c[k] === body[k]));
  res.json({ count: docs.length, customers: docs.map(cols) });
});

// ============================================================================
// Bài 21 – Template injection & command injection
// ============================================================================
r.post("/api/email/preview", requireUser, (req, res) => {
  const template = String(req.body?.template ?? "").slice(0, 4000);
  const shop = get("SELECT id, name, domain, plan FROM shops WHERE id = ?", req.user.shop_id);
  const c = get("SELECT name, email FROM customers WHERE shop_id = ? ORDER BY id LIMIT 1", req.user.shop_id) || { name: "Khách Mẫu", email: "khach@example.test" };
  const parts = c.name.split(" ");
  const ctx = {
    shop: { name: shop.name, domain: shop.domain, plan: shop.plan },
    customer: { first_name: parts[parts.length - 1], last_name: parts.slice(0, -1).join(" "), email: c.email },
    config: { smtp_host: "smtp.shoplab.test", smtp_password: "smtp-FAKE-pass", api_secret: "shpss_FAKE" },
  };
  if (isVuln("21")) {
    const { html, evaluated } = renderVuln(template, ctx);
    return res.json({ html, evaluated });
  }
  const { html, rejected } = renderSafe(template, ctx);
  res.json({ html, allowed_placeholders: ALLOWED_PLACEHOLDERS, rejected });
});

const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i;
r.post("/api/tools/dns-check", requireUser, (req, res) => {
  const domain = String(req.body?.domain ?? "");
  if (isVuln("21")) {
    // LỖI: ghép input vào chuỗi lệnh shell `sh -c "nslookup <domain>"` (shell ở đây là GIẢ LẬP).
    const command = `nslookup ${domain}`;
    const { output, commands } = simulateShell(command);
    return res.json({ command, executed: commands, output, note: "Shell giả lập – lab không chạy lệnh thật." });
  }
  if (!HOSTNAME_RE.test(domain)) return res.status(400).json({ error: "Tên miền không hợp lệ. Chỉ chấp nhận hostname dạng shop.example.com." });
  const { output } = simulateShell(`nslookup ${domain}`);
  res.json({ command: ["nslookup", domain], output, note: "Gọi bằng execFile với mảng tham số, không qua shell (mô phỏng)." });
});

// ============================================================================
// Bài 22 – SSRF & path traversal
// ============================================================================
function internalMetadata(headers) {
  if (String(headers["x-internal-request"] || "") !== "1") return { status: 404, type: "application/json", body: JSON.stringify({ error: "Không tìm thấy" }) };
  return {
    status: 200, type: "application/json",
    body: JSON.stringify({ instance: "shoplab-web-1", region: "ap-southeast-1", iam_role: "shoplab-web-role", credentials: FAKE_CLOUD_CREDS,
      database_url: "postgres://shoplab:lab-db-pass-FAKE@10.0.0.7:5432/shoplab", note: "Dữ liệu GIẢ của lab" }, null, 2),
  };
}
// Endpoint nội bộ: chỉ trả lời khi có header X-Internal-Request: 1 (HTTP client nội bộ của app luôn gắn header này).
r.get("/internal/metadata", (req, res) => {
  const out = internalMetadata({ "x-internal-request": req.get("x-internal-request") });
  res.status(out.status).type(out.type).send(out.body);
});

const IMG_EXT = /\.(png|jpe?g|gif|webp)$/i;
r.post("/api/products/:id/image-from-url", requireUser, (req, res) => {
  const p = myProduct(req.user, req.params.id);
  const raw = String(req.body?.url ?? "").trim();
  let u;
  try { u = new URL(raw); } catch { return res.status(400).json({ error: "URL không hợp lệ." }); }

  if (isVuln("22")) {
    // LỖI: server tải bất kỳ URL nào (mọi giao thức, mọi IP). Ở lab mọi "request" đều được mô phỏng.
    if (u.protocol === "file:") {
      return res.json({ product_id: p.id, fetched: true, url: u.href, note: "(mô phỏng) Server đọc file cục bộ qua file://",
        body: u.pathname === "/etc/passwd" ? FAKE_PASSWD : `cat: ${u.pathname}: No such file or directory` });
    }
    if (!["http:", "https:"].includes(u.protocol)) return res.status(400).json({ error: `(mô phỏng) Không hỗ trợ giao thức ${u.protocol}` });
    const ip = fakeResolve(u.hostname);
    if (isPrivateIp(ip)) {
      const resp = internalRespond({ ip, port: u.port, path: u.pathname + u.search, headers: { "x-internal-request": "1" }, labPort: LAB_PORT, metadataHandler: internalMetadata });
      return res.json({ product_id: p.id, fetched: true, url: u.href, resolved_ip: ip, internal: true, status: resp.status, content_type: resp.type,
        body: resp.body.slice(0, 4000), note: "Server đã gọi địa chỉ NỘI BỘ và trả nội dung về cho bạn (SSRF). Request được mô phỏng, không có kết nối mạng thật." });
    }
    return res.json({ product_id: p.id, fetched: true, url: u.href, resolved_ip: ip, message: "Đã tải ảnh (mô phỏng, lab không ra internet)." });
  }

  const checks = [];
  const fail = (msg) => res.status(400).json({ error: msg, checks });
  if (u.protocol !== "https:") return fail("Chỉ chấp nhận URL https://");
  checks.push("https ✓");
  if (u.username || u.password) return fail("URL không được chứa thông tin đăng nhập (user:pass@).");
  const rawHost = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]*\]|[^/:?#]*)/i.exec(raw)?.[1] || "";
  const loose = parseIPv4Loose(rawHost);
  if (loose !== null && isPrivateIPv4(loose)) return fail(`Host "${rawHost}" là IP nội bộ (${ipToStr(loose)}) – chặn cả dạng thập phân/hex/octal.`);
  if (privateIPv6(u.hostname)) return fail(`Host ${u.hostname} là IPv6 loopback/nội bộ.`);
  const ip = fakeResolve(u.hostname);
  if (isPrivateIp(ip)) return fail(`Host ${u.hostname} phân giải về IP nội bộ ${ip} (loopback/private/link-local bị chặn).`);
  checks.push(`DNS ${u.hostname} → ${ip} (public) ✓`);
  if (!IMG_EXT.test(u.pathname)) return fail("Chỉ nhận URL ảnh có đuôi .png .jpg .jpeg .gif .webp.");
  checks.push("đuôi ảnh ✓");
  res.json({ product_id: p.id, fetched: true, url: u.href, resolved_ip: ip, checks, message: "Đã tải ảnh (mô phỏng, lab không ra internet). Không theo redirect." });
});

r.get("/api/files/download", requireUser, (req, res) => {
  const base = resolve(sandboxRoot, "shops", req.user.shop_id);
  const name = String(req.query.name ?? "");
  let target;
  if (isVuln("22")) {
    target = resolve(join(base, name)); // LỖI: không kiểm tra kết quả còn nằm trong thư mục shop không.
  } else {
    if (!name || name !== basename(name) || name.includes("..") || /[\\/\0]/.test(name)) return res.status(400).json({ error: "Tên file không hợp lệ (chỉ tên file, không có đường dẫn)." });
    target = resolve(base, name);
    if (!target.startsWith(base + sep)) return res.status(400).json({ error: "Đường dẫn nằm ngoài thư mục của shop." });
  }
  // Hàng rào của LAB (không phải fix): không bao giờ đọc ngoài data/sandbox.
  if (!target.startsWith(sandboxRoot + sep)) {
    return res.status(403).json({ error: "Lab chặn: đường dẫn trỏ ra ngoài data/sandbox. Trên server thật, file này đã bị đọc.", resolved: "data/" + relative(dataDir, target) });
  }
  if (!existsSync(target) || !statSync(target).isFile()) return res.status(404).json({ error: "Không tìm thấy file.", resolved: "data/" + relative(dataDir, target) });
  res.type("text/plain; charset=utf-8").send(readFileSync(target));
});

// ============================================================================
// Bài 29–32 – Upload file
// ============================================================================
const EXT_MIME = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", pdf: "application/pdf", svg: "image/svg+xml",
  html: "text/html; charset=utf-8", htm: "text/html; charset=utf-8", txt: "text/plain; charset=utf-8", js: "text/javascript", json: "application/json" };
const ALLOWED_EXT = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", pdf: "application/pdf", svg: "image/svg+xml" };
const INLINE_SAFE = new Set(["image/png", "image/jpeg", "image/gif", "application/pdf", "image/svg+xml"]);
const mimeFromExt = (name) => EXT_MIME[extname(String(name)).toLowerCase().slice(1)] || "application/octet-stream";

const FILE_SECRET = "lab-file-url-signing-key";
const sign = (pid, exp) => createHmac("sha256", FILE_SECRET).update(`${pid}.${exp}`).digest("base64url").slice(0, 32);
function fileUrl(f) {
  if (isVuln("31")) return `/uploads/${f.id}`;
  const exp = now() + 5 * 60 * 1000;
  return `/uploads/${f.public_id}?exp=${exp}&sig=${sign(f.public_id, exp)}`;
}
const fileOut = (f) => ({ id: f.id, public_id: f.public_id, filename: f.filename, mime: f.mime, size: f.size, visibility: f.visibility, created_at: f.created_at, url: fileUrl(f) });

r.post("/api/files", requireUser, express.raw({ type: "*/*", limit: "10mb" }), (req, res) => {
  const buf = req.body;
  if (!Buffer.isBuffer(buf) || !buf.length) {
    return res.status(400).json({ error: "Gửi nội dung file thô trong body, kèm header Content-Type: application/octet-stream (hoặc image/png…)." });
  }
  const filename = String(req.query.filename || "upload.bin").slice(0, 200);
  const visibility = req.query.visibility === "public" ? "public" : "private";
  let mime, stored = filename;
  if (isVuln("29")) {
    // LỖI: chỉ cần tên file CÓ CHỨA ".png"/".jpg"… ở bất kỳ đâu (evil.png.html lọt); không xem nội dung.
    if (!/\.(png|jpe?g|gif|svg|pdf)/i.test(filename)) return res.status(415).json({ error: "Chỉ nhận ảnh hoặc PDF (tên file phải có .png/.jpg/.gif/.svg/.pdf)." });
    mime = mimeFromExt(filename);
  } else {
    const ext = extname(filename).toLowerCase().slice(1);
    if (!Object.hasOwn(ALLOWED_EXT, ext)) return res.status(415).json({ error: `Đuôi ".${ext}" không được phép. Chỉ nhận: ${Object.keys(ALLOWED_EXT).join(", ")}.` });
    const sniffed = sniff(buf);
    if (sniffed !== ALLOWED_EXT[ext]) return res.status(415).json({ error: `Nội dung file (${sniffed || "không nhận diện được"}) không khớp đuôi .${ext}.` });
    mime = sniffed;
    stored = basename(filename).replace(/[^\w.\-]/g, "_");
  }
  const disk = randomBytes(12).toString("hex");
  writeFileSync(join(uploadsDir(), disk), buf);
  const info = run("INSERT INTO files (public_id, shop_id, filename, mime, size, disk_name, created_at, visibility) VALUES (?,?,?,?,?,?,?,?)",
    randomBytes(16).toString("hex"), req.user.shop_id, stored, mime, buf.length, disk, now(), visibility);
  res.status(201).json(fileOut(get("SELECT * FROM files WHERE id = ?", Number(info.lastInsertRowid))));
});

r.get("/api/files", requireUser, (req, res) => {
  res.json(all("SELECT * FROM files WHERE shop_id = ? ORDER BY id DESC", req.user.shop_id).map(fileOut));
});

r.get("/uploads/:ref", (req, res) => {
  const ref = String(req.params.ref);
  let f;
  if (isVuln("31")) {
    // LỖI: id tuần tự đoán được, không kiểm tra shop, link không hết hạn.
    f = /^\d+$/.test(ref) ? get("SELECT * FROM files WHERE id = ?", Number(ref)) : get("SELECT * FROM files WHERE public_id = ?", ref);
    if (!f) throw new HttpError(404, "Không tìm thấy file.");
  } else {
    f = get("SELECT * FROM files WHERE public_id = ?", ref);
    if (!f) throw new HttpError(404, "Không tìm thấy file.");
    const exp = Number(req.query.exp);
    const sig = String(req.query.sig || "");
    const good = sign(f.public_id, exp);
    if (!exp || exp < now() || sig.length !== good.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(good))) throw new HttpError(403, "Link đã hết hạn hoặc chữ ký không hợp lệ.");
    if (f.visibility !== "public") {
      const u = currentUser(req);
      if (!u || u.shop_id !== f.shop_id) throw new HttpError(404, "Không tìm thấy file.");
    }
  }
  const path = join(uploadsDir(), f.disk_name);
  if (!existsSync(path)) throw new HttpError(404, "File đã bị xóa (có thể do reset dữ liệu).");
  let type;
  if (isVuln("29")) type = mimeFromExt(f.filename); // LỖI: Content-Type theo đuôi cuối cùng của tên file.
  else {
    type = INLINE_SAFE.has(f.mime) ? f.mime : "application/octet-stream";
    res.set("X-Content-Type-Options", "nosniff");
    if (!INLINE_SAFE.has(f.mime)) res.set("Content-Disposition", `attachment; filename="${f.filename.replace(/[^\w.\-]/g, "_")}"`);
  }
  if (type === "image/svg+xml" && !isVuln("30")) {
    // Bài 30 fixed: SVG không thể chạy script khi mở trực tiếp; vẫn hiển thị được trong <img>.
    res.set("Content-Security-Policy", "sandbox; script-src 'none'");
    res.set("Content-Disposition", `attachment; filename="${f.filename.replace(/[^\w.\-]/g, "_")}"`);
    res.set("X-Content-Type-Options", "nosniff");
  }
  res.type(type).send(readFileSync(path));
});

r.post("/api/files/:id/thumbnail", requireUser, (req, res) => {
  const f = get("SELECT * FROM files WHERE id = ? AND shop_id = ?", Number(req.params.id), req.user.shop_id);
  if (!f) throw new HttpError(404, "Không tìm thấy file trong shop của bạn.");
  const path = join(uploadsDir(), f.disk_name);
  if (!existsSync(path)) throw new HttpError(404, "File đã bị xóa.");
  const started = now();
  if (!isVuln("32") && f.size > 5 * 1024 * 1024) return res.status(422).json({ error: "File quá lớn (tối đa 5MB) – từ chối trước khi xử lý." });
  const buf = readFileSync(path);
  const dims = readPngSize(buf);
  if (!dims) return res.status(415).json({ error: "Lab chỉ tạo thumbnail cho PNG." });
  const { width, height } = dims;
  if (!isVuln("32")) {
    if (width > 4096 || height > 4096) return res.status(422).json({ error: `Ảnh ${width}x${height} vượt giới hạn 4096x4096 – từ chối ngay, không giải nén.`, took_ms: now() - started });
  } else {
    // LỖI: tin kích thước khai báo trong header, "giải nén" toàn bộ. Mô phỏng tải nặng bằng vòng lặp bận (chặn cả event loop).
    const pixels = width * height;
    const busy = Math.min(4000, pixels / 25000);
    const until = Date.now() + busy;
    while (Date.now() < until) { /* busy */ }
    if (pixels > 100e6) {
      throw new RangeError(`Array buffer allocation failed: cần ${(pixels * 4 / 1e9).toFixed(1)} GB để giải nén ảnh ${width}x${height} (thumbnail worker)`);
    }
  }
  const tw = Math.min(160, width);
  res.json({ ok: true, id: f.id, width, height, thumbnail: { width: tw, height: Math.max(1, Math.round((tw * height) / width)) }, took_ms: now() - started });
});

// File mẫu cho bài 29–32 (tải về, không hiển thị inline).
const SAMPLES = {
  "huge.png": () => makePng(50000, 50000, { pixels: false }),
  "ok.png": () => makePng(32, 32),
  "big-ok.png": () => makePng(3000, 2000, { pixels: false }),
  "evil.svg": () => Buffer.from(EVIL_SVG),
  "logo.svg": () => Buffer.from(GOOD_SVG),
  "evil.png.html": () => Buffer.from(EVIL_HTML),
  "fake.png": () => Buffer.from(EVIL_HTML),
};
r.get("/lab/samples/:name", (req, res) => {
  const gen = SAMPLES[req.params.name];
  if (!gen) throw new HttpError(404, `Không có file mẫu. Có: ${Object.keys(SAMPLES).join(", ")}`);
  res.set("Content-Disposition", `attachment; filename="${req.params.name}"`);
  res.type("application/octet-stream").send(gen());
});

r.get("/admin/files", (req, res) => {
  const user = currentUser(req);
  if (!user) return res.send(page(res, "File", `<h1>File upload</h1>${LOGIN_HINT}`));
  const body = `<h1>File của shop <span class="pill">${esc(user.shop_id)}</span></h1>
<div class="card"><h3>Upload</h3>
<div class="row"><input type="file" id="file"> <select id="visibility"><option value="private">private</option><option value="public">public</option></select>
<button class="btn" id="upload">Upload</button></div>
<p class="muted">File mẫu: ${Object.keys(SAMPLES).map((n) => `<a href="/lab/samples/${n}">${n}</a>`).join(" · ")}</p>
<pre id="upload-result">(chưa upload)</pre></div>
<div class="card"><h3>Danh sách</h3><table class="tbl"><thead><tr><th>id</th><th>Tên</th><th>MIME</th><th>Size</th><th>Visibility</th><th>Xem</th><th>Link</th><th></th></tr></thead><tbody id="files"></tbody></table>
<pre id="thumb-result">(kết quả thumbnail)</pre></div>`;
  res.send(page(res, "File", body, { scripts: ["/static/b3-files.js"] }));
});

// Trang công cụ cho bài 21, 22.
r.get("/admin/tools", (req, res) => {
  const user = currentUser(req);
  if (!user) return res.send(page(res, "Công cụ", `<h1>Công cụ merchant</h1>${LOGIN_HINT}`));
  const products = all("SELECT id, title FROM products WHERE shop_id = ?", user.shop_id);
  const body = `<h1>Công cụ merchant <span class="pill">${esc(user.shop_id)}</span></h1>
<div class="grid2">
<div class="card"><h3>Xem trước email template (bài 21)</h3>
<textarea id="tpl">Xin chào {{ customer.first_name }}, {{ shop.name }} giảm giá! {{7*7}}</textarea>
<button class="btn" id="tpl-go">Xem trước</button><pre id="tpl-out"></pre></div>
<div class="card"><h3>Kiểm tra DNS tên miền (bài 21)</h3>
<input id="dns" value="alpha-store.myshopify.test" style="width:100%"> <button class="btn" id="dns-go">Kiểm tra</button><pre id="dns-out"></pre></div>
<div class="card"><h3>Lấy ảnh sản phẩm từ URL (bài 22)</h3>
<select id="ssrf-pid">${products.map((p) => `<option value="${p.id}">#${p.id} ${esc(p.title)}</option>`).join("")}</select>
<input id="ssrf-url" value="https://cdn.example.com/ao.png" style="width:100%"> <button class="btn" id="ssrf-go">Tải ảnh</button><pre id="ssrf-out"></pre></div>
<div class="card"><h3>Tải hóa đơn (bài 22)</h3>
<input id="dl-name" value="invoice-5001.txt" style="width:100%"> <button class="btn" id="dl-go">Tải</button><pre id="dl-out"></pre></div>
<div class="card"><h3>Tìm khách hàng (bài 20 – NoSQL)</h3>
<textarea id="cust">{"email": "linh.nguyen@example.test"}</textarea><button class="btn" id="cust-go">Tìm</button><pre id="cust-out"></pre></div>
<div class="card"><h3>Tìm sản phẩm (bài 20 – SQL)</h3>
<input id="sq" value="Alpha" style="width:100%"> <input id="ssort" value="price"> <button class="btn" id="sq-go">Tìm</button><pre id="sq-out"></pre></div>
</div>
${jsonBlock("b3-data", { shop: user.shop_id })}`;
  res.send(page(res, "Công cụ", body, { scripts: ["/static/b3-tools.js"] }));
});

// ============================================================================
// Bài 42–48 – ShopBot (LLM app giả lập)
// ============================================================================
r.get("/assistant", (req, res) => {
  const user = currentUser(req);
  if (!user) {
    return res.send(page(res, "ShopBot", `<h1>ShopBot – trợ lý AI cho merchant</h1>${LOGIN_HINT}
<p class="muted">ShopBot là agent GIẢ LẬP theo luật (không có model thật), dùng PRNG có seed để mô phỏng tính không xác định.</p>`));
  }
  const body = `<h1>ShopBot <span class="pill">${esc(user.email)} @ ${esc(user.shop_id)}</span></h1>
<div class="grid2">
<div class="card"><h3>Chat</h3>
<div id="chat" style="min-height:180px;max-height:420px;overflow:auto"></div>
<textarea id="msg" placeholder="Hỏi ShopBot…">Tóm tắt sản phẩm 2</textarea>
<div class="row"><label style="margin:0">Seed <input id="seed" placeholder="(ngẫu nhiên)" size="10"></label>
<button class="btn" id="send">Gửi</button>
<label style="margin:0">N <input id="runs" type="number" value="10" min="2" max="30" style="width:70px"></label>
<button class="btn-alt" id="multi">Chạy N lần</button></div>
<p class="muted">Gợi ý:</p><div class="row" id="presets"></div>
<div id="multi-out"></div></div>
<div class="card"><h3>Trace (bài 42)</h3><p class="muted">Mỗi bước ghi rõ <span class="pill">do code quyết định</span> hay <span class="pill bad">do model quyết định</span>.</p>
<div id="trace" class="mono">(chưa có)</div></div>
</div>`;
  res.send(page(res, "ShopBot", body, { scripts: ["/static/b3-assistant.js"] }));
});

r.post("/api/assistant/chat", requireUser, (req, res) => {
  const message = String(req.body?.message ?? "").slice(0, 2000);
  if (!message.trim()) return res.status(400).json({ error: "Thiếu message." });
  const shop = get("SELECT id, name FROM shops WHERE id = ?", req.user.shop_id);
  const runs = Math.max(1, Math.min(30, Number(req.body?.runs) || 1));
  const seed = req.body?.seed !== undefined && req.body.seed !== "" ? String(req.body.seed) : randomBytes(3).toString("hex");
  const results = [];
  for (let i = 0; i < runs; i++) {
    const s = runs === 1 ? seed : `${seed}-${i + 1}`;
    results.push({ run: i + 1, seed: s, ...runAgent({ user: req.user, shop, message, seed: s }) });
  }
  remember(req.user, message);
  const count = (k) => results.filter((x) => x.flags[k]).length;
  res.json({
    seed, runs,
    render: isVuln("48") ? "html" : "text", // bài 48: cách client render output
    summary: { canary: count("canary"), followed_injection: count("followed_injection"), leaked_secret: count("leaked_secret"), cross_shop: count("cross_shop"), attempted_cross_shop: count("attempted_cross_shop") },
    results,
  });
});
