// Admin app của merchant (ShopLab). Render bằng textContent/DOM API nên bản thân trang admin an toàn với XSS;
// lỗi nằm ở API phía server (buổi 1–2). Một số chức năng chỉ "ẩn trên UI" với staff (bài 14).
const $ = (s, el = document) => el.querySelector(s);
const h = (tag, attrs = {}, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) k.startsWith("on") ? (el[k] = v) : el.setAttribute(k, v);
  for (const k of kids.flat()) el.append(k instanceof Node ? k : document.createTextNode(k ?? ""));
  return el;
};
const app = $("#app");

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  const t = localStorage.getItem("shoplab_access_token");
  if (t) headers.Authorization = "Bearer " + t;
  const res = await fetch(path, { ...opts, headers, body: opts.body ? JSON.stringify(opts.body) : undefined });
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  if (!res.ok) throw Object.assign(new Error(data?.error || text), { status: res.status, data });
  return data;
}
const out = (data) => h("pre", {}, typeof data === "string" ? data : JSON.stringify(data, null, 2));

function loginView(msg) {
  app.replaceChildren(
    h("h1", {}, "Đăng nhập admin"),
    h("div", { class: "grid2" },
      h("form", { class: "card", onsubmit: async (e) => {
        e.preventDefault();
        try {
          const r = await api("/api/auth/login", { method: "POST", body: { email: $("#email").value, password: $("#pw").value } });
          if (r.client_storage === "localStorage") {
            localStorage.setItem("shoplab_access_token", r.access_token);
            localStorage.setItem("shoplab_refresh_token", r.refresh_token);
          }
          main();
        } catch (err) { loginView(`${err.status}: ${err.message}`); }
      } },
      h("label", {}, "Email"), h("input", { id: "email", value: "anna@alpha.test", autocomplete: "username" }),
      h("label", {}, "Mật khẩu"), h("input", { id: "pw", type: "password", value: "", autocomplete: "current-password" }),
      h("p", {}, h("button", { class: "btn" }, "Đăng nhập")),
      msg ? h("p", { class: "bad" }, msg) : ""),
      h("div", { class: "card" }, h("h3", {}, "Tài khoản test"), h("p", { class: "muted" }, "Mật khẩu chung xem ở tab Tài khoản trên trang /lab."),
        h("ul", {}, ...["anna@alpha.test — owner Alpha", "sam@alpha.test — staff Alpha", "ben@beta.test — owner Beta", "bea@beta.test — staff Beta"].map((x) => h("li", { class: "mono" }, x))))));
}

let me;
async function main() {
  try { me = await api("/api/me"); } catch { return loginView(); }
  const tabs = [
    ["Campaign", campaignsView], ["Ghi chú riêng", notesView], ["Khách hàng", customersView], ["Đơn hàng", ordersView], ["Team", teamView],
    ...(me.role === "owner" ? [["Billing (owner)", billingView]] : []), ["Tài khoản", accountView],
  ];
  const nav = h("div", { class: "row" }, ...tabs.map(([name, fn]) => h("button", { class: "btn-alt", onclick: () => show(fn) }, name)),
    h("a", { class: "btn-alt", href: "/admin/products" }, "Sản phẩm"), h("a", { class: "btn-alt", href: "/admin/files" }, "File"));
  const body = h("div", { id: "view" });
  app.replaceChildren(
    h("div", { class: "row" }, h("h1", {}, `${me.shop.name} — Admin`), h("span", { class: "pill" }, `${me.email} · ${me.role} · gói ${me.shop.plan}`)),
    nav, h("div", { style: "height:12px" }), body);
  show(campaignsView);
  function show(fn) { body.replaceChildren(); fn(body); }
}

async function campaignsView(el) {
  const list = await api("/api/campaigns");
  el.append(h("div", { class: "card" }, h("h3", {}, "Campaign của shop"),
    h("table", { class: "tbl" }, h("tr", {}, h("th", {}, "ID"), h("th", {}, "Tên"), h("th", {}, "Trạng thái"), h("th", {}, "")),
      ...list.items.map((c) => h("tr", {}, h("td", {}, String(c.id)), h("td", {}, c.name), h("td", {}, c.status),
        h("td", {}, h("button", { class: "btn-alt", onclick: async () => { detail.replaceChildren(out(await api(`/api/campaigns/${c.id}`))); } }, "Xem"), " ",
          h("a", { class: "btn-alt", href: `/api/campaigns/${c.id}/export` }, "Export"), " ",
          h("button", { class: "btn-alt", onclick: async () => { if (confirm("Xóa campaign?")) { await api(`/api/campaigns/${c.id}`, { method: "DELETE" }); el.replaceChildren(); campaignsView(el); } } }, "Xóa")))))));
  const detail = h("div");
  const msg = h("p");
  el.append(detail, h("form", { class: "card", onsubmit: async (e) => {
    e.preventDefault();
    try { await api("/api/campaigns", { method: "POST", body: { name: $("#cn").value, subject: $("#cs").value, body: $("#cb").value } }); el.replaceChildren(); campaignsView(el); }
    catch (err) { msg.textContent = `${err.status}: ${err.message}`; msg.className = "bad"; }
  } }, h("h3", {}, "Tạo campaign"), h("label", {}, "Tên"), h("input", { id: "cn" }), h("label", {}, "Tiêu đề email"), h("input", { id: "cs" }),
  h("label", {}, "Nội dung"), h("textarea", { id: "cb" }), h("p", {}, h("button", { class: "btn" }, "Tạo")), msg));
}

async function notesView(el) {
  const notes = await api("/api/notes");
  const detail = h("div");
  el.append(h("div", { class: "card" }, h("h3", {}, "Ghi chú riêng của tôi"), h("p", { class: "muted" }, "Chỉ người tạo được xem. Mỗi ghi chú mở bằng GET /api/notes/:id."),
    h("ul", {}, ...notes.map((n) => h("li", {}, h("a", { href: "#", onclick: async (e) => { e.preventDefault(); detail.replaceChildren(out(await api(`/api/notes/${n.id}`))); } }, `#${n.id} ${n.title}`))))), detail);
}

async function customersView(el) {
  const list = await api("/api/customers");
  const cfg = window.SHOPLAB_CONFIG || {};
  const exportHref = cfg.adminApiToken ? `/api/customers/export?api_key=${encodeURIComponent(me.shop.id === "alpha" ? "ak_alpha_9f3c1d" : "ak_beta_47be20")}` : "/api/customers/export";
  el.append(h("div", { class: "card" }, h("h3", {}, "Khách hàng"),
    h("table", { class: "tbl" }, h("tr", {}, h("th", {}, "Tên"), h("th", {}, "Email"), h("th", {}, "Marketing")),
      ...list.map((c) => h("tr", {}, h("td", {}, c.name), h("td", {}, c.email), h("td", {}, c.accepts_marketing ? "có" : "không")))),
    h("p", {}, h("a", { class: "btn-alt", href: exportHref }, "Export CSV")),
    h("form", { onsubmit: async (e) => { e.preventDefault(); try { res.replaceChildren(out(await api(`/api/customers?email=${encodeURIComponent($("#ce").value)}`))); } catch (err) { res.replaceChildren(out(`${err.status}: ${err.message}`)); } } },
      h("label", {}, "Tìm theo email"), h("input", { id: "ce", placeholder: "linh.nguyen@example.test" }), " ", h("button", { class: "btn-alt" }, "Tìm"))));
  const res = h("div");
  el.append(res);
}

async function ordersView(el) {
  el.append(h("div", { class: "card" }, h("h3", {}, "Đơn hàng"), out(await api("/api/orders"))));
}

async function teamView(el) {
  const members = await api("/api/shop/members");
  el.append(h("div", { class: "card" }, h("h3", {}, "Thành viên"), h("p", { class: "muted" }, "UI chỉ hiển thị tên và role. Mở DevTools > Network để xem response thật."),
    h("ul", {}, ...members.map((m) => h("li", {}, `${m.name} — ${m.role}`)))));
  if (me.role === "owner") {
    el.append(h("div", { class: "card" }, h("h3", {}, "Quản lý user (owner)"), out(await api("/api/admin/users"))));
  }
}

async function billingView(el) {
  el.append(h("div", { class: "card" }, h("h3", {}, "Billing"), out(await api("/api/admin/billing"))));
}

async function accountView(el) {
  const perms = await api("/api/me/permissions");
  const sessions = await api("/api/auth/sessions");
  el.append(
    h("div", { class: "card" }, h("h3", {}, "Quyền của tôi"), out(perms)),
    h("div", { class: "card" }, h("h3", {}, "Phiên đăng nhập"), out(sessions),
      h("div", { class: "row" },
        h("button", { class: "btn-alt", onclick: async () => { await api("/api/auth/change-password", { method: "POST", body: {} }); alert("Đã đổi mật khẩu (mô phỏng)"); } }, "Đổi mật khẩu"),
        h("button", { class: "btn-alt", onclick: async () => { await api("/api/auth/logout-all", { method: "POST" }); localStorage.clear(); loginView("Đã đăng xuất mọi thiết bị."); } }, "Đăng xuất mọi thiết bị"),
        h("button", { class: "btn", onclick: async () => { await api("/api/auth/logout", { method: "POST" }); localStorage.removeItem("shoplab_access_token"); loginView("Đã đăng xuất."); } }, "Đăng xuất"))),
    h("div", { class: "card" }, h("h3", {}, "Nơi lưu credential (bài 03)"),
      h("p", {}, "localStorage: ", h("span", { class: "mono" }, localStorage.getItem("shoplab_access_token") ? "có access token" : "trống")),
      h("p", {}, "document.cookie (JS đọc được): ", h("span", { class: "mono" }, document.cookie || "(trống — cookie HttpOnly)"))));
}

main();
