// Buổi 2: authorization, API, business logic, data protection.
// Bài: 13–16, 23–28, 33–38, 67.
import { Router } from "express";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import { labDir, get, run, all, now, appLog } from "../db.js";
import { isVuln } from "../lib/vuln.js";
import { requireUser, currentUser } from "../lib/auth.js";
import { HttpError, wrap, sleep } from "../lib/util.js";
import { permissionsFor } from "./b1.js";

const r = Router();
const PLAN_QUOTA = { free: 3, pro: 50 };

// User đăng nhập hoặc API key của shop (X-Api-Key; bài 40 bản lỗi nhận cả ?api_key= trên URL).
function requireUserOrKey(req, res, next) {
  const key = req.get("x-api-key") || (isVuln(40) ? req.query.api_key : undefined);
  if (key) {
    const shop = get("SELECT * FROM shops WHERE api_key = ?", String(key));
    if (!shop) return next(new HttpError(401, "API key không hợp lệ."));
    req.user = { id: 0, shop_id: shop.id, role: "owner", email: `api-key:${shop.id}`, apiKey: key };
    return next();
  }
  return requireUser(req, res, next);
}

// ---- Bài 26: rate limit + giới hạn kích thước -----------------------------
const buckets = new Map();
function rateLimit(req, res, next) {
  if (isVuln(26)) return next();
  const id = req.user?.apiKey || `u${req.user?.id}`;
  const minute = Math.floor(now() / 60000);
  const k = `${id}:${minute}`;
  const n = (buckets.get(k) || 0) + 1;
  buckets.set(k, n);
  res.set("X-RateLimit-Limit", "120");
  res.set("X-RateLimit-Remaining", String(Math.max(0, 120 - n)));
  if (n > 120) { res.set("Retry-After", "60"); return next(new HttpError(429, "Quá 120 request/phút cho mỗi API key.")); }
  next();
}
function bodyLimit(req, res, next) {
  if (!isVuln(26) && Number(req.get("content-length") || 0) > 100_000) return next(new HttpError(413, "Body vượt 100 KB."));
  next();
}

// ---- Campaign: bài 13/16, 15, 24, 26, 34, 35 -----------------------------
function loadCampaign(req) {
  const c = get("SELECT * FROM campaigns WHERE id = ?", Number(req.params.id));
  // Bài 16: bản lỗi không kiểm tra campaign có thuộc shop đang gọi không.
  if (!c || (!isVuln(16) && c.shop_id !== req.user.shop_id)) throw new HttpError(404, "Không tìm thấy campaign.");
  return c;
}

r.get("/api/campaigns", requireUserOrKey, rateLimit, (req, res, next) => {
  let size = Number(req.query.page_size ?? 20);
  const page = Math.max(1, Number(req.query.page ?? 1) || 1);
  if (!isVuln(26)) {
    if (!Number.isInteger(size) || size < 1 || size > 100) return next(new HttpError(400, "page_size phải là số nguyên 1–100."));
  } else if (!Number.isFinite(size)) size = 20;
  const items = all("SELECT id, name, subject, status, created_at FROM campaigns WHERE shop_id = ? ORDER BY id LIMIT ? OFFSET ?", req.user.shop_id, size, (page - 1) * size);
  res.json({ page, page_size: size, items });
});

r.post("/api/campaigns", requireUserOrKey, rateLimit, bodyLimit, wrap(async (req, res) => {
  const b = req.body || {};
  if (isVuln(24)) {
    // Lỗi: không validate, gọi thẳng .trim() → kiểu sai sẽ ném TypeError → 500.
    b.name = b.name.trim();
    b.subject = b.subject.trim();
  } else {
    const errors = [];
    for (const f of ["name", "subject"]) {
      if (typeof b[f] !== "string") errors.push(`${f} phải là chuỗi`);
      else if (!b[f].trim() || b[f].length > 200) errors.push(`${f} dài 1–200 ký tự`);
    }
    if (b.body !== undefined && (typeof b.body !== "string" || b.body.length > 20000)) errors.push("body phải là chuỗi ≤ 20000 ký tự");
    if (errors.length) throw new HttpError(400, errors.join("; "));
  }
  const shop = get("SELECT * FROM shops WHERE id = ?", req.user.shop_id);
  // Bài 34: bản lỗi tin `plan` do client gửi để tính quota.
  const plan = isVuln(34) && b.plan ? b.plan : shop.plan;
  const quota = PLAN_QUOTA[plan] ?? 3;
  let created;
  if (isVuln(35)) {
    // Bài 35: check-then-act không nguyên tử, có độ trễ → 2 request song song cùng vượt quota.
    const count = get("SELECT COUNT(*) AS n FROM campaigns WHERE shop_id = ?", shop.id).n;
    if (count >= quota) throw new HttpError(402, `Đã dùng hết quota ${quota} campaign của gói ${plan}.`);
    await sleep(300);
    created = run("INSERT INTO campaigns (shop_id,name,subject,body,status,created_by,created_at) VALUES (?,?,?,?, 'draft', ?, ?)", shop.id, b.name, b.subject, b.body || "", req.user.id, now());
  } else {
    created = run(`INSERT INTO campaigns (shop_id,name,subject,body,status,created_by,created_at)
      SELECT ?,?,?,?, 'draft', ?, ? WHERE (SELECT COUNT(*) FROM campaigns WHERE shop_id = ?) < ?`,
    shop.id, b.name, b.subject, b.body || "", req.user.id, now(), shop.id, quota);
    if (!created.changes) throw new HttpError(402, `Đã dùng hết quota ${quota} campaign của gói ${plan}.`);
  }
  res.status(201).json(get("SELECT * FROM campaigns WHERE id = ?", Number(created.lastInsertRowid)));
}));

r.get("/api/campaigns/:id", requireUserOrKey, rateLimit, (req, res) => res.json(loadCampaign(req)));

r.put("/api/campaigns/:id", requireUserOrKey, rateLimit, bodyLimit, (req, res) => {
  const c = loadCampaign(req);
  const b = req.body || {};
  // Bài 15: bản lỗi nhận mọi cột (kể cả status, shop_id, created_by) → mass assignment.
  const allowed = isVuln(15) ? ["name", "subject", "body", "status", "shop_id", "created_by"] : ["name", "subject", "body"];
  const ignored = Object.keys(b).filter((k) => !allowed.includes(k));
  for (const k of allowed) if (b[k] !== undefined) run(`UPDATE campaigns SET ${k} = ? WHERE id = ?`, b[k], c.id);
  res.json({ campaign: get("SELECT * FROM campaigns WHERE id = ?", c.id), ignored_fields: ignored });
});

r.delete("/api/campaigns/:id", requireUserOrKey, rateLimit, (req, res) => {
  const c = loadCampaign(req);
  run("DELETE FROM campaigns WHERE id = ?", c.id);
  res.json({ deleted: c.id });
});

r.get("/api/campaigns/:id/export", requireUserOrKey, rateLimit, (req, res) => {
  const c = loadCampaign(req);
  const recipients = all("SELECT email, name FROM customers WHERE shop_id = ? AND accepts_marketing = 1 AND redacted = 0", c.shop_id);
  res.type("text/csv").send(["campaign,subject,recipient_email,recipient_name", ...recipients.map((x) => [c.name, c.subject, x.email, x.name].join(","))].join("\n"));
});

// ---- Bài 13: object ownership trong cùng shop (ghi chú riêng) ------------
r.get("/api/notes", requireUser, (req, res) => res.json(all("SELECT id, title FROM notes WHERE user_id = ?", req.user.id)));
r.get("/api/notes/:id", requireUser, (req, res, next) => {
  const n = get("SELECT * FROM notes WHERE id = ?", Number(req.params.id));
  // Lỗi: chỉ kiểm tra cùng shop, quên kiểm tra ghi chú thuộc user nào (BOLA/IDOR).
  const allowed = n && n.shop_id === req.user.shop_id && (isVuln(13) || n.user_id === req.user.id);
  if (!allowed) return next(new HttpError(404, "Không tìm thấy ghi chú."));
  res.json(n);
});
r.put("/api/notes/:id", requireUser, (req, res, next) => {
  const n = get("SELECT * FROM notes WHERE id = ?", Number(req.params.id));
  const allowed = n && n.shop_id === req.user.shop_id && (isVuln(13) || n.user_id === req.user.id);
  if (!allowed) return next(new HttpError(404, "Không tìm thấy ghi chú."));
  run("UPDATE notes SET content = ? WHERE id = ?", String(req.body?.content ?? n.content), n.id);
  res.json(get("SELECT * FROM notes WHERE id = ?", n.id));
});

// ---- Bài 14: function authorization --------------------------------------
function ownerOnly(req, res, next) {
  // Lỗi: chỉ ẩn menu trên UI, API không kiểm tra role.
  if (!isVuln(14) && req.user.role !== "owner") return next(new HttpError(403, "Chỉ owner được dùng chức năng này."));
  next();
}
r.get("/api/admin/users", requireUser, ownerOnly, (req, res) => res.json(all("SELECT id, email, name, role FROM users WHERE shop_id = ?", req.user.shop_id)));
r.delete("/api/admin/users/:id", requireUser, ownerOnly, (req, res, next) => {
  const u = get("SELECT * FROM users WHERE id = ? AND shop_id = ?", Number(req.params.id), req.user.shop_id);
  if (!u) return next(new HttpError(404, "Không tìm thấy user."));
  if (u.id === req.user.id) return next(new HttpError(400, "Không tự xóa chính mình."));
  run("DELETE FROM users WHERE id = ?", u.id);
  res.json({ deleted: u.email });
});
r.get("/api/admin/billing", requireUser, ownerOnly, (req, res) => res.json(get("SELECT id, plan, campaign_quota, ai_credits FROM shops WHERE id = ?", req.user.shop_id)));
r.put("/api/admin/billing", requireUser, ownerOnly, (req, res, next) => {
  const plan = req.body?.plan;
  if (!PLAN_QUOTA[plan]) return next(new HttpError(400, "plan phải là free hoặc pro."));
  run("UPDATE shops SET plan = ?, campaign_quota = ? WHERE id = ?", plan, PLAN_QUOTA[plan], req.user.shop_id);
  res.json({ plan, note: "Mô phỏng: đổi gói không qua thanh toán Shopify Billing." });
});

// ---- Bài 15 (profile) + 25: data exposure --------------------------------
r.put("/api/me", requireUser, (req, res) => {
  const b = req.body || {};
  const allowed = isVuln(15) ? ["name", "phone", "role", "shop_id"] : ["name", "phone"];
  for (const k of allowed) if (b[k] !== undefined) run(`UPDATE users SET ${k} = ? WHERE id = ?`, b[k], req.user.id);
  const u = get("SELECT id, email, name, phone, role, shop_id FROM users WHERE id = ?", req.user.id);
  res.json({ user: u, ignored_fields: Object.keys(b).filter((k) => !allowed.includes(k)) });
});

r.get("/api/shop/members", requireUser, (req, res) => {
  // Lỗi: SELECT * trả cả password_hash, api_token, phone dù UI chỉ hiển thị tên + role.
  const cols = isVuln(25) ? "*" : "id, name, email, role";
  res.json(all(`SELECT ${cols} FROM users WHERE shop_id = ?`, req.user.shop_id));
});

// ---- Bài 23: API inventory -----------------------------------------------
r.get("/api/openapi.json", (req, res) => res.json({
  openapi: "3.0.0", info: { title: "ShopLab Admin API", version: "2" },
  paths: Object.fromEntries(["/api/auth/login", "/api/me", "/api/campaigns", "/api/campaigns/{id}", "/api/campaigns/{id}/export", "/api/notes/{id}", "/api/shop/members", "/api/customers", "/api/customers/export", "/api/orders", "/api/checkout"].map((p) => [p, {}])),
}));
r.get("/api/v1/legacy/customers", (req, res, next) => {
  // Lỗi: endpoint v1 cũ không có trong docs, quên tắt, không cần đăng nhập.
  if (!isVuln(23)) return next(new HttpError(410, "API v1 đã ngừng hoạt động."));
  const shop = String(req.query.shop || "alpha");
  res.json({ deprecated: true, shop, customers: all("SELECT * FROM customers WHERE shop_id = ?", shop) });
});

// ---- Khách hàng: bài 07, 36, 37, 40 --------------------------------------
r.get("/api/customers", requireUserOrKey, rateLimit, (req, res, next) => {
  const email = req.query.email;
  if (email) {
    const c = get("SELECT id, name, email, accepts_marketing FROM customers WHERE shop_id = ? AND email = ? AND redacted = 0", req.user.shop_id, String(email));
    // Bài 37: bản lỗi lặp lại PII trong thông báo lỗi (và email nằm trên URL → vào log).
    if (!c) return next(new HttpError(404, isVuln(37) ? `Không tìm thấy khách hàng có email ${email} trong shop ${req.user.shop_id}` : "Không tìm thấy khách hàng."));
    return res.json(c);
  }
  res.json(all("SELECT id, name, email, accepts_marketing FROM customers WHERE shop_id = ? AND redacted = 0", req.user.shop_id));
});

r.get("/api/customers/export", requireUserOrKey, rateLimit, (req, res, next) => {
  if (req.user.id && !permissionsFor(req.user).includes("customers:export")) return next(new HttpError(403, "Thiếu quyền customers:export."));
  // Bài 37/38: bản lỗi xuất mọi cột (phone, address) và cả khách đã yêu cầu xóa.
  const rows = isVuln(37) || isVuln(38)
    ? all("SELECT * FROM customers WHERE shop_id = ?", req.user.shop_id).filter((c) => isVuln(38) || !c.redacted)
    : all("SELECT name, email, accepts_marketing FROM customers WHERE shop_id = ? AND redacted = 0", req.user.shop_id);
  if (!isVuln(37)) for (const c of rows) { delete c.phone; delete c.address; }
  const cols = rows.length ? Object.keys(rows[0]) : ["name", "email"];
  res.type("text/csv").send([cols.join(","), ...rows.map((x) => cols.map((k) => JSON.stringify(x[k] ?? "")).join(","))].join("\n"));
});

// ---- Bài 27: tạo đơn và idempotency --------------------------------------
r.post("/api/orders", requireUserOrKey, rateLimit, (req, res, next) => {
  const key = req.get("idempotency-key");
  if (!isVuln(27)) {
    if (!key) return next(new HttpError(400, "Thiếu header Idempotency-Key."));
    const prev = get("SELECT * FROM orders WHERE shop_id = ? AND idempotency_key = ?", req.user.shop_id, key);
    if (prev) { res.set("Idempotent-Replayed", "true"); return res.json(prev); }
  }
  const email = String(req.body?.customer_email || "linh.nguyen@example.test");
  const total = Number(req.body?.total) > 0 ? Number(req.body.total) : 199000;
  const id = Number(run("INSERT INTO orders (shop_id,customer_email,items,total,status,idempotency_key,created_at) VALUES (?,?,?,?, 'pending', ?, ?)",
    req.user.shop_id, email, JSON.stringify(req.body?.items || []), total, key || null, now()).lastInsertRowid);
  run("INSERT INTO outbox (shop_id,to_addr,subject,body,created_at) VALUES (?,?,?,?,?)", req.user.shop_id, email, `Xác nhận đơn #${id}`, `Cảm ơn bạn! Đơn #${id} trị giá ${total}đ.`, now());
  res.status(201).json(get("SELECT * FROM orders WHERE id = ?", id));
});
r.get("/api/orders", requireUserOrKey, (req, res) => res.json(all("SELECT * FROM orders WHERE shop_id = ? ORDER BY id DESC", req.user.shop_id)));

// ---- Bài 28 + 38: webhook -------------------------------------------------
export function signWebhook(shopId, rawBody) {
  const shop = get("SELECT webhook_secret FROM shops WHERE id = ?", shopId);
  return createHmac("sha256", shop.webhook_secret).update(rawBody).digest("base64");
}
function verifyWebhook(req) {
  const domain = req.get("x-shopify-shop-domain");
  const shop = get("SELECT * FROM shops WHERE domain = ?", String(domain || ""));
  if (isVuln(28)) return shop || get("SELECT * FROM shops WHERE id = 'alpha'");
  if (!shop) throw new HttpError(401, "Shop domain không hợp lệ.");
  const expected = Buffer.from(signWebhook(shop.id, req.rawBody || Buffer.alloc(0)));
  const got = Buffer.from(String(req.get("x-shopify-hmac-sha256") || ""));
  if (got.length !== expected.length || !timingSafeEqual(got, expected)) throw new HttpError(401, "Sai chữ ký HMAC.");
  const eventId = req.get("x-shopify-event-id");
  if (!eventId) throw new HttpError(400, "Thiếu X-Shopify-Event-Id.");
  if (get("SELECT 1 AS x FROM webhook_events WHERE event_id = ?", eventId)) return { ...shop, duplicate: true };
  run("INSERT INTO webhook_events (event_id, topic, received_at) VALUES (?,?,?)", eventId, req.path, now());
  return shop;
}

r.post("/webhooks/orders/paid", (req, res) => {
  const shop = verifyWebhook(req);
  if (shop.duplicate) return res.json({ ok: true, duplicate: true, note: "Event đã xử lý, bỏ qua." });
  const order = get("SELECT * FROM orders WHERE id = ? AND shop_id = ?", Number(req.body?.id), shop.id);
  if (!order) return res.status(200).json({ ok: true, note: "Không có order tương ứng." });
  run("UPDATE orders SET status = 'paid', loyalty_points = loyalty_points + 100 WHERE id = ?", order.id);
  res.json({ ok: true, order: get("SELECT id, status, loyalty_points FROM orders WHERE id = ?", order.id) });
});

r.post("/webhooks/customers/redact", (req, res) => {
  const shop = verifyWebhook(req);
  if (shop.duplicate) return res.json({ ok: true, duplicate: true });
  const email = String(req.body?.customer?.email || "");
  if (isVuln(38)) {
    // Lỗi: chỉ đánh dấu ẩn trên danh sách; email/phone/địa chỉ vẫn còn trong customers, orders, outbox, log, export.
    run("UPDATE customers SET redacted = 1 WHERE shop_id = ? AND email = ?", shop.id, email);
  } else {
    run("UPDATE customers SET redacted = 1, email = 'redacted', name = 'redacted', phone = NULL, address = NULL WHERE shop_id = ? AND email = ?", shop.id, email);
    run("UPDATE orders SET customer_email = 'redacted' WHERE shop_id = ? AND customer_email = ?", shop.id, email);
    run("DELETE FROM outbox WHERE shop_id = ? AND to_addr = ?", shop.id, email);
    run("UPDATE app_log SET message = replace(message, ?, '[redacted]')", email);
  }
  appLog("info", `GDPR customers/redact processed for shop ${shop.id}`);
  res.json({ ok: true });
});

// Công cụ hỗ trợ demo: ký body webhook giống Shopify.
r.post("/lab/api/sign-webhook", (req, res) => {
  const shopId = req.body?.shop === "beta" ? "beta" : "alpha";
  const body = typeof req.body?.body === "string" ? req.body.body : JSON.stringify(req.body?.body ?? {});
  const shop = get("SELECT domain FROM shops WHERE id = ?", shopId);
  res.json({ body, headers: { "Content-Type": "application/json", "X-Shopify-Shop-Domain": shop.domain, "X-Shopify-Hmac-Sha256": signWebhook(shopId, Buffer.from(body)), "X-Shopify-Event-Id": "evt_" + randomBytes(6).toString("hex") } });
});

// ---- Checkout: bài 02, 33, 34, 35 ----------------------------------------
r.get("/checkout/:shop", (req, res) => res.sendFile(join(labDir, "public", "checkout.html")));
r.get("/api/storefront/:shop/products", (req, res) => res.json(all("SELECT id, title, price FROM products WHERE shop_id = ?", req.params.shop)));

r.post("/api/checkout", (req, res, next) => {
  const shopId = String(req.body?.shop || "alpha");
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  if (!items.length) return next(new HttpError(400, "Giỏ hàng trống."));
  let total = 0;
  const lines = [];
  for (const it of items) {
    const p = get("SELECT * FROM products WHERE id = ? AND shop_id = ?", Number(it.product_id), shopId);
    if (!p) return next(new HttpError(400, `Sản phẩm ${it.product_id} không tồn tại.`));
    let qty = Number(it.qty);
    let price = p.price;
    if (isVuln(34)) {
      // Lỗi: tin giá và số lượng client gửi lên (hidden field trên form).
      if (it.price !== undefined) price = Number(it.price);
    } else if (!Number.isInteger(qty) || qty < 1 || qty > 99) return next(new HttpError(400, "Số lượng phải là số nguyên 1–99."));
    total += price * qty;
    lines.push({ product_id: p.id, title: p.title, qty, price });
  }
  const id = "co_" + randomBytes(6).toString("hex");
  run("INSERT INTO checkouts (id,shop_id,customer_email,items,total,step) VALUES (?,?,?,?,?, 'info')", id, shopId, String(req.body?.customer_email || "buyer@example.test"), JSON.stringify(lines), total);
  res.status(201).json(get("SELECT * FROM checkouts WHERE id = ?", id));
});

function loadCheckout(id) {
  const c = get("SELECT * FROM checkouts WHERE id = ?", String(id));
  if (!c) throw new HttpError(404, "Không tìm thấy checkout.");
  if (c.order_id) throw new HttpError(409, "Checkout đã hoàn tất.");
  return c;
}
const ORDER = ["info", "shipping", "payment", "done"];
function requireStep(c, needed) {
  if (!isVuln(33) && ORDER.indexOf(c.step) < ORDER.indexOf(needed)) throw new HttpError(409, `Phải hoàn tất bước "${needed}" trước (đang ở "${c.step}").`);
}

r.post("/api/checkout/:id/shipping", (req, res) => {
  const c = loadCheckout(req.params.id);
  run("UPDATE checkouts SET step = 'shipping' WHERE id = ?", c.id);
  res.json(get("SELECT * FROM checkouts WHERE id = ?", c.id));
});

r.post("/api/checkout/:id/discount", wrap(async (req, res) => {
  const c = loadCheckout(req.params.id);
  const code = String(req.body?.code || "").toUpperCase();
  const d = get("SELECT * FROM discounts WHERE code = ? AND shop_id = ?", code, c.shop_id);
  if (!d) throw new HttpError(400, "Mã giảm giá không hợp lệ.");
  if (isVuln(35)) {
    // Lỗi race condition: đọc → chờ → ghi, không khóa.
    if (d.used_count >= d.max_uses) throw new HttpError(409, "Mã đã hết lượt.");
    await sleep(300);
    run("UPDATE discounts SET used_count = used_count + 1 WHERE code = ? AND shop_id = ?", code, c.shop_id);
  } else {
    const upd = run("UPDATE discounts SET used_count = used_count + 1 WHERE code = ? AND shop_id = ? AND used_count < max_uses", code, c.shop_id);
    if (!upd.changes) throw new HttpError(409, "Mã đã hết lượt.");
  }
  const total = Math.round(c.total * (100 - d.percent) / 100);
  run("UPDATE checkouts SET total = ? WHERE id = ?", total, c.id);
  res.json({ ...get("SELECT * FROM checkouts WHERE id = ?", c.id), discount: code, used: get("SELECT used_count, max_uses FROM discounts WHERE code = ? AND shop_id = ?", code, c.shop_id) });
}));

r.post("/api/checkout/:id/payment", (req, res) => {
  const c = loadCheckout(req.params.id);
  requireStep(c, "shipping");
  const card = String(req.body?.card || "");
  if (card !== "4242424242424242") throw new HttpError(402, "Thẻ test bị từ chối (dùng 4242424242424242).");
  run("UPDATE checkouts SET step = 'payment', paid = 1 WHERE id = ?", c.id);
  res.json(get("SELECT * FROM checkouts WHERE id = ?", c.id));
});

r.post("/api/checkout/:id/complete", (req, res) => {
  const c = loadCheckout(req.params.id);
  // Bài 33: bản lỗi cho phép gọi thẳng bước cuối dù chưa thanh toán.
  requireStep(c, "payment");
  if (!isVuln(33) && !c.paid) throw new HttpError(402, "Chưa thanh toán.");
  const id = Number(run("INSERT INTO orders (shop_id,customer_email,items,total,status,created_at) VALUES (?,?,?,?,?,?)", c.shop_id, c.customer_email, c.items, c.total, c.paid ? "paid" : "pending", now()).lastInsertRowid);
  run("UPDATE checkouts SET step = 'done', order_id = ? WHERE id = ?", id, c.id);
  res.json({ order: get("SELECT * FROM orders WHERE id = ?", id) });
});

// Bảng dữ liệu cho worksheet bài 36.
r.get("/lab/api/schema", (req, res) => {
  const tables = ["users", "shops", "customers", "orders", "campaigns", "outbox", "app_log"];
  res.json(Object.fromEntries(tables.map((t) => [t, all(`PRAGMA table_info(${t})`).map((c) => c.name)])));
});

// Ai đang đăng nhập (dùng cho trang checkout/admin)
r.get("/api/whoami", (req, res) => { const u = currentUser(req); res.json(u ? { email: u.email, shop_id: u.shop_id, role: u.role } : null); });

export default r;
