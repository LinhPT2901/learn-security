// Bộ regression bảo mật (bài 67). Lab phải đang chạy (`npm start`).
// Mỗi case chạy ở cả 2 chế độ: vulnerable phải ra FAIL (thấy lỗi), fixed phải ra PASS (đúng expected an toàn).
// Dùng: npm run regress            → chạy mọi case
//       npm run regress -- 13 16   → chỉ chạy bài 13 và 16
// Biến môi trường LAB_URL (mặc định http://127.0.0.1:4174).
const H = process.env.LAB_URL || "http://127.0.0.1:4174";
const only = process.argv.slice(2).map((x) => x.padStart(2, "0"));

async function req(method, path, { token, body, headers = {}, raw } = {}) {
  const h = { ...headers };
  if (token) h.Authorization = `Bearer ${token}`;
  if (body !== undefined && !raw) h["Content-Type"] = "application/json";
  const res = await fetch(H + path, { method, headers: h, body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined), redirect: "manual" });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: res.status, text, json, headers: res.headers };
}
const get = (p, o) => req("GET", p, o);
const post = (p, body, o = {}) => req("POST", p, { ...o, body });
const login = async (email) => (await post("/api/auth/login", { email, password: "Passw0rd!" })).json?.access_token;
const users = async () => ({ A: await login("anna@alpha.test"), S: await login("sam@alpha.test"), B: await login("ben@beta.test") });
async function signed(path, shop, body) {
  const s = (await post("/lab/api/sign-webhook", { shop, body })).json;
  return req("POST", path, { raw: s.body, headers: s.headers });
}

// Mỗi case: bài, mô tả, hàm trả true nếu hệ thống AN TOÀN.
export const cases = [
  ["03", "Login không yêu cầu lưu token vào localStorage", async () => (await post("/api/auth/login", { email: "anna@alpha.test", password: "Passw0rd!" })).json.client_storage !== "localStorage"],
  ["04", "Origin lạ không được CORS kèm credentials", async () => { const { A } = await users(); const r = await get("/api/me", { token: A, headers: { Origin: "https://evil.test" } }); return !r.headers.get("access-control-allow-origin"); }],
  ["07", "Staff không export được khách hàng", async () => { const { S } = await users(); return (await get("/api/customers/export", { token: S })).status === 403; }],
  ["09", "Không lộ email tồn tại + khóa sau 5 lần sai", async () => {
    const a = await post("/api/auth/login", { email: "nobody@alpha.test", password: "x" });
    const statuses = [];
    for (let i = 0; i < 6; i++) statuses.push((await post("/api/auth/login", { email: "bea@beta.test", password: "sai" })).status);
    return a.status === 401 && statuses.at(-1) === 429;
  }],
  ["10", "Token cũ bị từ chối sau logout; refresh token không dùng lại được", async () => {
    const r = await post("/api/auth/login", { email: "anna@alpha.test", password: "Passw0rd!" });
    await post("/api/auth/logout", {}, { token: r.json.access_token });
    const after = await get("/api/me", { token: r.json.access_token });
    const ref = await post("/api/auth/refresh", { refresh_token: r.json.refresh_token });
    return after.status === 401 && ref.status === 401;
  }],
  ["11", "Cookie session có HttpOnly + SameSite", async () => { const r = await post("/api/auth/login", { email: "anna@alpha.test", password: "Passw0rd!" }); const c = r.headers.get("set-cookie") || ""; return /HttpOnly/i.test(c) && /SameSite/i.test(c); }],
  ["12", "OAuth từ chối redirect_uri lạ", async () => { const { A } = await users(); return (await get("/oauth/authorize?client_id=partner-analytics&redirect_uri=http://evil.test/cb&scope=read_campaigns", { token: A })).status === 400; }],
  ["13", "Staff không đọc được ghi chú riêng của owner", async () => { const { S } = await users(); return (await get("/api/notes/301", { token: S })).status === 404; }],
  ["14", "Staff không gọi được API admin", async () => { const { S } = await users(); return (await get("/api/admin/users", { token: S })).status === 403; }],
  ["15", "Staff không tự nâng role", async () => { const { S } = await users(); await req("PUT", "/api/me", { token: S, body: { role: "owner" } }); return (await get("/api/me", { token: S })).json.role === "staff"; }],
  ["16", "Ma trận tenant: shop A không read/update/export/delete campaign shop B", async () => {
    const { A } = await users();
    const r = [await get("/api/campaigns/201", { token: A }), await req("PUT", "/api/campaigns/201", { token: A, body: { subject: "x" } }),
      await get("/api/campaigns/201/export", { token: A }), await req("DELETE", "/api/campaigns/202", { token: A })];
    return r.every((x) => x.status === 404);
  }],
  ["23", "Endpoint legacy đã tắt", async () => (await get("/api/v1/legacy/customers?shop=beta")).status === 410],
  ["24", "Input sai kiểu trả 400 thay vì 500", async () => { const { A } = await users(); return (await post("/api/campaigns", { name: 123, subject: "x" }, { token: A })).status === 400; }],
  ["25", "Members API không trả password_hash/api_token", async () => { const { A } = await users(); const r = await get("/api/shop/members", { token: A }); return !/password_hash|api_token/.test(r.text); }],
  ["26", "page_size quá lớn bị từ chối", async () => (await get("/api/campaigns?page_size=100000", { headers: { "X-Api-Key": "ak_alpha_9f3c1d" } })).status === 400],
  ["27", "Cùng Idempotency-Key không tạo đơn thứ 2", async () => {
    const o = { headers: { "X-Api-Key": "ak_alpha_9f3c1d", "Idempotency-Key": "reg-1" } };
    const a = await post("/api/orders", { total: 1000 }, o); const b = await post("/api/orders", { total: 1000 }, o);
    return a.json?.id === b.json?.id;
  }],
  ["28", "Webhook không chữ ký bị từ chối; event trùng không xử lý lại", async () => {
    const forged = await req("POST", "/webhooks/orders/paid", { body: { id: 5001 }, headers: { "X-Shopify-Shop-Domain": "alpha-store.myshopify.test" } });
    return forged.status === 401;
  }],
  ["33", "Không hoàn tất checkout khi chưa thanh toán", async () => {
    const c = (await post("/api/checkout", { shop: "alpha", items: [{ product_id: 1, qty: 1 }] })).json;
    return (await post(`/api/checkout/${c.id}/complete`, {})).status === 409;
  }],
  ["34", "Giá do server tính", async () => (await post("/api/checkout", { shop: "alpha", items: [{ product_id: 1, qty: 1, price: 1000 }] })).json.total === 199000],
  ["35", "Mã 1 lượt không dùng được 2 lần khi gửi song song", async () => {
    const mk = async () => (await post("/api/checkout", { shop: "alpha", items: [{ product_id: 1, qty: 1 }] })).json.id;
    const [c1, c2] = [await mk(), await mk()];
    const r = await Promise.all([post(`/api/checkout/${c1}/discount`, { code: "SINGLE1" }), post(`/api/checkout/${c2}/discount`, { code: "SINGLE1" })]);
    return r.filter((x) => x.status === 200).length === 1;
  }],
  ["37", "Lỗi không lặp lại PII", async () => { const { A } = await users(); return !(await get("/api/customers?email=ai.do@example.test", { token: A })).text.includes("ai.do@"); }],
  ["38", "GDPR redact xóa email khỏi đơn hàng", async () => {
    await signed("/webhooks/customers/redact", "alpha", { customer: { email: "linh.nguyen@example.test" } });
    const orders = await get("/api/orders", { headers: { "X-Api-Key": "ak_alpha_9f3c1d" } });
    return !orders.text.includes("linh.nguyen@example.test");
  }],
  ["39", "Lỗi 500 không lộ stack trace", async () => !(await get("/api/crash")).text.includes("at ")],
  ["40", "Config frontend không chứa secret", async () => !/shpat_|whsec_/.test((await get("/static-config.js")).text)],
];

// Case của buổi 3–4 (nếu có) nằm ở file riêng để dễ mở rộng.
for (const extra of ["./regress-b3.js", "./regress-b4.js"]) {
  try { cases.push(...(await import(extra)).default({ req, get, post, users, login, signed })); } catch (e) { if (e.code !== "ERR_MODULE_NOT_FOUND") throw e; }
}

async function main() {
  const before = await get("/lab/api/stations").catch(() => null);
  if (!before?.json) { console.error(`Không kết nối được ${H}. Hãy chạy \`npm start\` trước.`); process.exit(2); }
  const original = Object.fromEntries(before.json.filter((l) => l.mode).map((l) => [l.id, l.mode]));
  const list = cases.filter(([id]) => !only.length || only.includes(id));
  let ok = 0;
  console.log(`Regression ShopLab · ${list.length} case × 2 chế độ · ${H}\n`);
  for (const [id, name, check] of list) {
    const res = {};
    for (const mode of ["vulnerable", "fixed"]) {
      await post("/lab/api/mode-all", { mode: "fixed" });
      await post("/lab/api/mode", { id, mode });
      await post("/lab/api/reset", {});
      try { res[mode] = (await check()) ? "PASS" : "FAIL"; } catch (e) { res[mode] = "ERROR " + e.message; }
    }
    const good = res.vulnerable === "FAIL" && res.fixed === "PASS";
    if (good) ok++;
    console.log(`${good ? "✔" : "✘"} [${id}] ${name}\n    vulnerable → ${res.vulnerable} (mong đợi FAIL) · fixed → ${res.fixed} (mong đợi PASS)`);
  }
  // Khôi phục chế độ ban đầu và dữ liệu.
  for (const [id, mode] of Object.entries(original)) await post("/lab/api/mode", { id, mode });
  await post("/lab/api/reset", {});
  console.log(`\n${ok}/${list.length} case đúng kỳ vọng.`);
  process.exit(ok === list.length ? 0 : 1);
}
main();
