// Bài 02/34: giá nằm trong hidden input → browser gửi lên → server có tin không?
const shop = location.pathname.split("/").pop();
const out = document.getElementById("out");
let checkout = null;
const show = (x) => { out.textContent = JSON.stringify(x, null, 2); };
async function call(path, body) {
  const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  const data = await res.json().catch(() => ({}));
  show({ status: res.status, ...data });
  return res.ok ? data : null;
}
fetch(`/api/storefront/${shop}/products`).then((r) => r.json()).then((products) => {
  const box = document.getElementById("items");
  for (const p of products) {
    const row = document.createElement("div");
    row.className = "row";
    row.innerHTML = `<label style="min-width:220px"></label><input type="number" name="qty" value="0" min="0" max="99" style="width:80px"><input type="hidden" name="price"><input type="hidden" name="product_id">`;
    row.querySelector("label").textContent = `${p.title} — ${p.price.toLocaleString("vi-VN")}đ`;
    row.querySelector("[name=price]").value = p.price;
    row.querySelector("[name=product_id]").value = p.id;
    box.append(row);
  }
  box.querySelector("[name=qty]").value = 1;
});
document.getElementById("cart").onsubmit = async (e) => {
  e.preventDefault();
  const items = [...document.querySelectorAll("#items .row")].map((r) => ({
    product_id: Number(r.querySelector("[name=product_id]").value),
    qty: Number(r.querySelector("[name=qty]").value),
    price: Number(r.querySelector("[name=price]").value),
  })).filter((i) => i.qty !== 0);
  checkout = await call("/api/checkout", { shop, items, customer_email: document.getElementById("email").value }) || checkout;
};
document.querySelectorAll("[data-step]").forEach((b) => b.onclick = async () => {
  if (!checkout) return show({ error: "Tạo checkout trước." });
  const step = b.dataset.step;
  const body = step === "discount" ? { code: document.getElementById("code").value } : step === "payment" ? { card: document.getElementById("card").value } : {};
  await call(`/api/checkout/${checkout.id}/${step}`, body);
});
