// Nút đổi file trên "CDN" giả (bài 41).
(function () {
  document.querySelectorAll("[data-cdn]").forEach((b) => b.addEventListener("click", async () => {
    const r = await fetch("/deps/api/cdn", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ state: b.dataset.cdn }) }).then((x) => x.json());
    document.getElementById("cdnState").textContent = r.state === "malicious" ? "ĐÃ BỊ ATTACKER SỬA" : "bản gốc v1.2.0";
  }));
})();
