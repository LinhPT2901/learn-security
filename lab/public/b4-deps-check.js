// Chạy sau thẻ script CDN: cho biết widget có chạy không (bài 41).
(function () {
  const promo = document.getElementById("promo");
  const st = document.getElementById("widget-status");
  if (!st || st.className.includes("bad")) return; // script độc đã tự báo
  if (/promo-widget v1\.2\.0/.test(promo.textContent)) { st.textContent = "Widget bản gốc chạy (hash khớp hoặc không kiểm tra)"; st.className = "pill ok"; }
  else { st.textContent = "Widget KHÔNG chạy: trình duyệt chặn vì hash SRI không khớp (xem Console)"; st.className = "pill ok"; }
})();
