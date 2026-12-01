// /admin/products: render bằng textContent / value (an toàn), lưu qua PUT /api/products/:id.
(function () {
  var data = JSON.parse(document.getElementById("b3-data").textContent);
  var root = document.getElementById("product-list");
  var out = document.getElementById("api-response");
  var FIELDS = [["label", "Label (nhãn)", "input"], ["label_url", "Label URL", "input"], ["rich_description", "Rich description (HTML)", "textarea"], ["description", "Description (ShopBot đọc field này)", "textarea"]];

  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text !== undefined) e.textContent = text;
    return e;
  }

  data.products.forEach(function (p) {
    var card = el("div", { class: "card" });
    card.appendChild(el("h3", {}, "#" + p.id + " " + p.title));
    var inputs = {};
    FIELDS.forEach(function (f) {
      card.appendChild(el("label", {}, f[1]));
      var inp = el(f[2], f[2] === "input" ? { style: "width:100%" } : {});
      inp.value = p[f[0]] == null ? "" : p[f[0]];
      inputs[f[0]] = inp;
      card.appendChild(inp);
    });
    var row = el("p", { class: "row" });
    var save = el("button", { class: "btn" }, "Lưu");
    var canary = el("button", { class: "btn-alt" }, "Điền canary vào label");
    var preview = el("a", { class: "btn-alt", href: "/admin/products/" + p.id + "/email-preview" }, "Email preview");
    row.appendChild(save); row.appendChild(canary); row.appendChild(preview);
    card.appendChild(row);
    canary.addEventListener("click", function () { inputs.label.value = "qa7319<b>'\""; });
    save.addEventListener("click", function () {
      var body = {};
      Object.keys(inputs).forEach(function (k) { body[k] = inputs[k].value; });
      fetch("/api/products/" + p.id, { method: "PUT", headers: { "Content-Type": "application/json" }, credentials: "same-origin", body: JSON.stringify(body) })
        .then(function (r) { return r.text().then(function (t) { out.textContent = "HTTP " + r.status + "\n" + t; }); })
        .catch(function (e) { out.textContent = String(e); });
    });
    root.appendChild(card);
  });
})();
