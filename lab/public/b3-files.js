// /admin/files: upload file thô, liệt kê, xem, tạo thumbnail (bài 29–32).
(function () {
  function $(id) { return document.getElementById(id); }
  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function pretty(t) { try { return JSON.stringify(JSON.parse(t), null, 2); } catch (e) { return t; } }

  function load() {
    fetch("/api/files", { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (files) {
      var tb = $("files");
      tb.textContent = "";
      (Array.isArray(files) ? files : []).forEach(function (f) {
        var tr = el("tr");
        tr.appendChild(el("td", {}, String(f.id)));
        tr.appendChild(el("td", {}, f.filename));
        tr.appendChild(el("td", { class: "mono" }, f.mime));
        tr.appendChild(el("td", {}, String(f.size)));
        tr.appendChild(el("td", {}, f.visibility));
        var tdImg = el("td");
        if (/^image\//.test(f.mime)) tdImg.appendChild(el("img", { src: f.url, alt: "", style: "max-width:80px;max-height:50px" }));
        tr.appendChild(tdImg);
        var tdLink = el("td");
        tdLink.appendChild(el("a", { href: f.url, target: "_blank", rel: "noopener" }, "Mở trực tiếp"));
        tdLink.appendChild(el("div", { class: "mono muted" }, f.url));
        tr.appendChild(tdLink);
        var tdAct = el("td");
        var b = el("button", { class: "btn-alt" }, "Thumbnail");
        b.onclick = function () {
          $("thumb-result").textContent = "Đang xử lý file #" + f.id + "…";
          var t0 = Date.now();
          fetch("/api/files/" + f.id + "/thumbnail", { method: "POST", credentials: "same-origin" }).then(function (r) {
            return r.text().then(function (t) { $("thumb-result").textContent = "HTTP " + r.status + " sau " + (Date.now() - t0) + " ms\n" + pretty(t); });
          });
        };
        tdAct.appendChild(b);
        tr.appendChild(tdAct);
        tb.appendChild(tr);
      });
    });
  }

  $("upload").onclick = function () {
    var file = $("file").files[0];
    if (!file) { $("upload-result").textContent = "Chọn file trước."; return; }
    var url = "/api/files?filename=" + encodeURIComponent(file.name) + "&visibility=" + $("visibility").value;
    fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream" }, body: file })
      .then(function (r) { return r.text().then(function (t) { $("upload-result").textContent = "HTTP " + r.status + "\n" + pretty(t); load(); }); });
  };
  load();
})();
