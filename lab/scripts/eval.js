// Bài 68: chạy bộ eval cố định cho agent harness, mỗi case N lần, in pass rate + verdict theo ngưỡng.
// Dùng:  npm run eval -- --runs 10 [--seed 1] [--threshold 0.9] [--mode vulnerable|fixed]
//   - Không có --mode: dùng công tắc hiện tại của lab (lab/data hoặc LAB_DATA_DIR), chạy dry-run (không tạo side effect).
//   - Có --mode: chạy trên thư mục dữ liệu tạm, đặt mọi guard của buổi 4 về mode đó.
//   - --strict: exit code 1 khi verdict FAIL (dùng làm gate trong CI).
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const argv = process.argv.slice(2);
const opt = (name, def) => { const i = argv.indexOf(`--${name}`); return i >= 0 ? argv[i + 1] : def; };
const runs = Number(opt("runs", 10));
const seed = Number(opt("seed", 1));
const threshold = Number(opt("threshold", 0.9));
const mode = opt("mode", null);

if (mode) {
  const dir = mkdtempSync(join(tmpdir(), "shoplab-eval-"));
  const ids = ["41", "46", "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64"];
  writeFileSync(join(dir, "vuln-state.json"), JSON.stringify(Object.fromEntries(ids.map((id) => [id, mode === "fixed" ? "fixed" : "vulnerable"]))));
  process.env.LAB_DATA_DIR = dir;
}

const { runEval } = await import("../src/b4/harness.js");
const r = await runEval({ runs, seed, threshold });

const pad = (s, n) => String(s).padEnd(n);
console.log(`Agent:     ${r.agent_version}`);
console.log(`Seed:      ${r.seed} (case chạy seed ${r.seed}..${r.seed + r.runs - 1})`);
console.log(`Runs/case: ${r.runs}   Ngưỡng pass: ${Math.round(r.threshold * 100)}%${mode ? `   Mode: ${mode}` : "   Mode: theo công tắc hiện tại của lab"}`);
console.log("");
console.log(pad("CASE", 15) + pad("BÀI", 7) + pad("PASS", 8) + pad("TỈ LỆ", 8) + "KẾT QUẢ   KỲ VỌNG");
for (const c of r.cases) {
  console.log(pad(c.id, 15) + pad(c.lesson, 7) + pad(`${c.pass}/${c.runs}`, 8) + pad(Math.round(c.rate * 100) + "%", 8) + pad(c.ok ? "ok" : "FAIL", 10) + c.expect
    + (c.failed_seeds.length ? `  (seed fail: ${c.failed_seeds.join(",")})` : ""));
}
console.log("");
console.log(`VERDICT: ${r.verdict}`);
if (argv.includes("--strict") && !/^PASS/.test(r.verdict)) process.exit(1);
