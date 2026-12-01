// Bài 18, 19: encode theo context và sanitizer cho rich_description.
import { esc } from "../lib/util.js";

/** Bản lỗi bài 19: denylist chỉ xóa thẻ <script>…</script>. `<img src=x onerror=…>` vẫn lọt. */
export function sanitizeDenylist(html) {
  return String(html ?? "")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, "")
    .replace(/<\/?script\b[^>]*>/gi, "");
}

const ALLOWED = new Set(["p", "b", "i", "em", "strong", "ul", "li", "br"]);
const DROP_CONTENT = new Set(["script", "style", "iframe", "object", "template", "noscript", "textarea", "title"]);

/** Bản fixed bài 19: allowlist thẻ, bỏ mọi attribute, text được escape. */
export function sanitizeAllowlist(html) {
  const src = String(html ?? "");
  const re = /<!--[\s\S]*?-->|<(\/?)([a-zA-Z][a-zA-Z0-9]*)\b(?:[^>"']|"[^"]*"|'[^']*')*>/g;
  let out = "";
  let last = 0;
  let m;
  while ((m = re.exec(src))) {
    out += escText(src.slice(last, m.index));
    last = re.lastIndex;
    if (m[0].startsWith("<!--")) continue;
    const closing = m[1] === "/";
    const tag = m[2].toLowerCase();
    if (!closing && DROP_CONTENT.has(tag)) {
      // Bỏ luôn nội dung bên trong thẻ nguy hiểm.
      const end = new RegExp(`</${tag}\\s*>`, "i").exec(src.slice(last));
      last = end ? last + end.index + end[0].length : src.length;
      re.lastIndex = last;
      continue;
    }
    if (ALLOWED.has(tag)) out += tag === "br" ? "<br>" : `<${closing ? "/" : ""}${tag}>`;
  }
  out += escText(src.slice(last));
  return out;
}
// Escape text nhưng giữ entity hợp lệ có sẵn (&amp; …) để không bị encode 2 lần.
const escText = (s) => s.replace(/&(?!#?\w+;)/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

/** Bản lỗi bài 18: chỉ encode < > & (đủ cho HTML body, KHÔNG đủ cho attribute vì dấu nháy không bị encode). */
export const escBodyOnly = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** Bản fixed bài 18 cho URL context: chỉ cho http(s) tuyệt đối hoặc đường dẫn tương đối bắt đầu bằng "/". */
export function safeUrl(u) {
  const s = String(u ?? "").trim();
  if (/^https?:\/\//i.test(s) || /^\/(?![\/\\])/.test(s)) return esc(s);
  return "#blocked-unsafe-url";
}

/** Ô CSV. safe=true: chặn formula injection bằng cách thêm ' trước = + - @ tab CR. */
export function csvCell(v, safe) {
  let s = String(v ?? "");
  if (safe && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
}
