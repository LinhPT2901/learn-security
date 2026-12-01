// /admin/tools: gọi API bài 20–22, hiển thị kết quả bằng textContent.
(function () {
  var shop = JSON.parse(document.getElementById("b3-data").textContent).shop;
  function $(id) { return document.getElementById(id); }
  function show(id, r) {
    return r.text().then(function (t) {
      var pretty = t;
      try { pretty = JSON.stringify(JSON.parse(t), null, 2); } catch (e) { /* text */ }
      $(id).textContent = "HTTP " + r.status + "\n" + pretty;
    });
  }
  function post(url, body, outId) {
    fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin", body: JSON.stringify(body) })
      .then(function (r) { return show(outId, r); });
  }
  $("tpl-go").onclick = function () { post("/api/email/preview", { template: $("tpl").value }, "tpl-out"); };
  $("dns-go").onclick = function () { post("/api/tools/dns-check", { domain: $("dns").value }, "dns-out"); };
  $("ssrf-go").onclick = function () { post("/api/products/" + $("ssrf-pid").value + "/image-from-url", { url: $("ssrf-url").value }, "ssrf-out"); };
  $("dl-go").onclick = function () {
    fetch("/api/files/download?name=" + encodeURIComponent($("dl-name").value), { credentials: "same-origin" }).then(function (r) { return show("dl-out", r); });
  };
  $("cust-go").onclick = function () {
    var body;
    try { body = JSON.parse($("cust").value); } catch (e) { $("cust-out").textContent = "JSON không hợp lệ: " + e.message; return; }
    post("/api/customers/find", body, "cust-out");
  };
  $("sq-go").onclick = function () {
    var url = "/api/products/search?shop=" + encodeURIComponent(shop) + "&q=" + encodeURIComponent($("sq").value) + "&sort=" + encodeURIComponent($("ssort").value);
    fetch(url).then(function (r) { return show("sq-out", r); });
  };
})();
