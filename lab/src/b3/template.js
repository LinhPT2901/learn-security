// Bài 21 – template injection. Bộ đánh giá biểu thức tự viết (KHÔNG dùng eval/new Function/vm):
// hỗ trợ số, chuỗi, + - * / %, ngoặc, truy cập thuộc tính bằng dấu chấm. Đủ để `{{7*7}}` ra 49
// và `{{config.smtp_password}}` lộ secret giả trong bản lỗi.
import { esc } from "../lib/util.js";

const BLOCKED = new Set(["__proto__", "constructor", "prototype", "__defineGetter__", "__lookupGetter__"]);

function tokenize(src) {
  const toks = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (/[0-9]/.test(c)) {
      const m = /^[0-9]+(\.[0-9]+)?/.exec(src.slice(i));
      toks.push({ t: "num", v: Number(m[0]) }); i += m[0].length; continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1, s = "";
      while (j < src.length && src[j] !== c) { if (src[j] === "\\" && j + 1 < src.length) j++; s += src[j]; j++; }
      if (j >= src.length) throw new Error("Chuỗi chưa đóng nháy");
      toks.push({ t: "str", v: s }); i = j + 1; continue;
    }
    if (/[A-Za-z_$]/.test(c)) {
      const m = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(src.slice(i));
      toks.push({ t: "id", v: m[0] }); i += m[0].length; continue;
    }
    if ("+-*/%().[]".includes(c)) { toks.push({ t: "op", v: c }); i++; continue; }
    throw new Error(`Ký tự không hỗ trợ: ${c}`);
  }
  if (toks.length > 200) throw new Error("Biểu thức quá dài");
  return toks;
}

function getProp(obj, key) {
  key = String(key);
  if (BLOCKED.has(key)) throw new Error(`Không cho truy cập thuộc tính ${key}`);
  if (obj === null || obj === undefined) return undefined;
  if (typeof obj === "string") return key === "length" ? obj.length : undefined;
  if (typeof obj !== "object") return undefined;
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

/** Đánh giá 1 biểu thức trên context. */
export function evaluate(expr, ctx) {
  const toks = tokenize(expr);
  let p = 0;
  const peek = () => toks[p];
  const isOp = (v) => peek()?.t === "op" && peek().v === v;
  const expect = (v) => { if (!isOp(v)) throw new Error(`Thiếu '${v}'`); p++; };

  function primary() {
    const t = toks[p++];
    if (!t) throw new Error("Biểu thức kết thúc đột ngột");
    if (t.t === "num" || t.t === "str") return t.v;
    if (t.t === "id") {
      if (t.v === "true") return true;
      if (t.v === "false") return false;
      if (t.v === "null") return null;
      return getProp(ctx, t.v);
    }
    if (t.t === "op" && t.v === "(") { const v = add(); expect(")"); return v; }
    throw new Error(`Không hiểu '${t.v}'`);
  }
  function postfix() {
    let v = primary();
    for (;;) {
      if (isOp(".")) { p++; const id = toks[p++]; if (id?.t !== "id") throw new Error("Thiếu tên thuộc tính"); v = getProp(v, id.v); }
      else if (isOp("[")) { p++; const k = add(); expect("]"); v = getProp(v, k); }
      else return v;
    }
  }
  function unary() { if (isOp("-")) { p++; return -Number(unary()); } if (isOp("+")) { p++; return Number(unary()); } return postfix(); }
  function mul() {
    let v = unary();
    while (isOp("*") || isOp("/") || isOp("%")) {
      const op = toks[p++].v; const r = unary();
      v = op === "*" ? Number(v) * Number(r) : op === "/" ? Number(v) / Number(r) : Number(v) % Number(r);
    }
    return v;
  }
  function add() {
    let v = mul();
    while (isOp("+") || isOp("-")) {
      const op = toks[p++].v; const r = mul();
      if (op === "+") v = typeof v === "string" || typeof r === "string" ? String(v ?? "") + String(r ?? "") : Number(v) + Number(r);
      else v = Number(v) - Number(r);
    }
    return v;
  }
  const v = add();
  if (p < toks.length) throw new Error(`Thừa token '${toks[p].v}'`);
  return v;
}

const show = (v) => (v === undefined || v === null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v));

/** Bản lỗi: mọi {{ biểu thức }} đều được đánh giá, kết quả không escape. */
export function renderVuln(template, ctx) {
  const evaluated = [];
  const html = String(template ?? "").replace(/\{\{([\s\S]*?)\}\}/g, (all, expr) => {
    try {
      const out = show(evaluate(expr, ctx));
      evaluated.push({ expr: expr.trim(), result: out });
      return out;
    } catch (e) {
      evaluated.push({ expr: expr.trim(), error: e.message });
      return `Liquid error: ${e.message}`;
    }
  });
  return { html, evaluated };
}

export const ALLOWED_PLACEHOLDERS = ["customer.first_name", "customer.last_name", "customer.email", "shop.name"];

/** Bản fixed: chỉ thay placeholder trong allowlist; mọi thứ khác giữ nguyên dạng text; toàn bộ được HTML-escape. */
export function renderSafe(template, ctx) {
  const rejected = [];
  const parts = [];
  const src = String(template ?? "");
  const re = /\{\{([\s\S]*?)\}\}/g;
  let last = 0, m;
  while ((m = re.exec(src))) {
    parts.push(esc(src.slice(last, m.index)));
    last = re.lastIndex;
    const key = m[1].trim();
    if (ALLOWED_PLACEHOLDERS.includes(key)) {
      const [a, b] = key.split(".");
      parts.push(esc(ctx[a]?.[b] ?? ""));
    } else {
      rejected.push(key);
      parts.push(esc(m[0]));
    }
  }
  parts.push(esc(src.slice(last)));
  return { html: parts.join(""), rejected };
}
