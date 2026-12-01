// Đọc 70 bài từ mảng `raw` trong ../index.html để tên bài luôn khớp với trang học, không chép lại.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import vm from "node:vm";
import { labDir } from "../db.js";

export function loadLessons() {
  const html = readFileSync(join(labDir, "..", "index.html"), "utf8");
  const start = html.indexOf("const raw = [") + "const raw = ".length;
  const end = html.indexOf("\n]", start) + 2;
  const raw = vm.runInNewContext(html.slice(start, end));
  return raw.map((x, i) => ({ id: String(i + 1).padStart(2, "0"), domain: x[0], title: x[1], knowledge: x[2], practice: x[3], criteria: x[4], level: x[5] }));
}
