export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
/** Encode để đặt an toàn trong chuỗi JavaScript '...'. */
export const jsStr = (s) => String(s ?? "").replace(/[^\w ,.\-:]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
/** Che bớt secret/token: giữ 4 ký tự đầu. */
export const mask = (s) => (s ? String(s).slice(0, 4) + "…[đã che]" : s);
export const maskEmail = (e) => String(e ?? "").replace(/^(.).*(@.*)$/, "$1***$2");
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
export class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
export const BASE = `http://127.0.0.1:${process.env.LAB_PORT || 4174}`;
