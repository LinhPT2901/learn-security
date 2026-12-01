// Storefront (bài 17): sink DOM-based đọc location.hash và cart drawer đọc cartLabels từ script inline (bài 18).
(function () {
  var cfg = document.getElementById("b3cfg");
  var domVuln = cfg && cfg.dataset.domVuln === "1";
  var promo = document.getElementById("promo");

  function showPromo() {
    var m = /[#&]promo=([^&]*)/.exec(location.hash);
    if (!m) { promo.hidden = true; return; }
    var code;
    try { code = decodeURIComponent(m[1]); } catch (e) { code = m[1]; }
    promo.hidden = false;
    if (domVuln) {
      // LỖI (DOM-based XSS): đưa dữ liệu từ URL fragment vào innerHTML.
      promo.innerHTML = "Mã khuyến mãi của bạn: <b>" + code + "</b>";
    } else {
      promo.textContent = "Mã khuyến mãi của bạn: " + code;
    }
  }
  showPromo();
  window.addEventListener("hashchange", showPromo);

  var list = document.getElementById("cart-items");
  var empty = document.getElementById("cart-empty");
  document.querySelectorAll(".add-cart").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var id = btn.dataset.id;
      var label = typeof window.cartLabels === "object" && window.cartLabels
        ? window.cartLabels[id]
        : "(không đọc được cartLabels – script inline của cart drawer đã bị phá cú pháp)";
      var li = document.createElement("li");
      li.textContent = btn.dataset.title + " — nhãn: " + label;
      list.appendChild(li);
      empty.hidden = true;
    });
  });
})();
