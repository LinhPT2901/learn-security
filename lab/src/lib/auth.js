// Xác thực của ShopLab: access token ký HMAC (giống JWT), refresh token, session phía server.
// Bài 03, 10, 11 bật/tắt hành vi ở đây.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { get, run, now } from "../db.js";
import { isVuln } from "./vuln.js";
import { HttpError } from "./util.js";

const SECRET = "lab-signing-key-not-for-production";
const ACCESS_TTL = 15 * 60 * 1000;
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");

export function signToken(payload) {
  const body = b64(payload);
  const sig = createHmac("sha256", SECRET).update(body).digest("base64url");
  return `slt.${body}.${sig}`;
}
export function verifyToken(token) {
  const [p, body, sig] = String(token || "").split(".");
  if (p !== "slt" || !body || !sig) return null;
  const expected = createHmac("sha256", SECRET).update(body).digest("base64url");
  if (sig.length !== expected.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  const payload = JSON.parse(Buffer.from(body, "base64url").toString());
  if (payload.exp < now()) return null;
  return payload;
}

export function cookieOptions() {
  // Bài 11: bản lỗi không có HttpOnly/SameSite/Secure.
  if (isVuln(11)) return { httpOnly: false, path: "/" };
  return { httpOnly: true, sameSite: "lax", secure: true, path: "/" };
}

export function issueSession(user, req, res) {
  const sid = randomBytes(12).toString("hex");
  run("INSERT INTO sessions (id,user_id,created_at,ua) VALUES (?,?,?,?)", sid, user.id, now(), req.get("user-agent") || "");
  const access = signToken({ uid: user.id, shop: user.shop_id, role: user.role, sid, exp: now() + ACCESS_TTL });
  const refresh = "rt_" + randomBytes(16).toString("hex");
  run("INSERT INTO refresh_tokens (token,user_id,session_id,created_at) VALUES (?,?,?,?)", refresh, user.id, sid, now());
  res.cookie("sl_session", access, cookieOptions());
  return { access_token: access, refresh_token: refresh, expires_in: ACCESS_TTL / 1000 };
}

function tokenFrom(req) {
  const h = req.get("authorization");
  if (h?.startsWith("Bearer ")) return h.slice(7);
  return req.cookies?.sl_session;
}

/** Trả user hiện tại hoặc null. Không ném lỗi. */
export function currentUser(req) {
  const payload = verifyToken(tokenFrom(req));
  if (!payload) return null;
  // Bài 10: bản lỗi không kiểm tra session phía server → token cũ vẫn dùng được sau logout.
  if (!isVuln(10)) {
    const s = get("SELECT revoked FROM sessions WHERE id = ?", payload.sid);
    if (!s || s.revoked) return null;
  }
  const user = get("SELECT * FROM users WHERE id = ?", payload.uid);
  return user ? { ...user, sid: payload.sid } : null;
}

export function requireUser(req, res, next) {
  const user = currentUser(req);
  if (!user) return next(new HttpError(401, "Chưa đăng nhập hoặc phiên đã hết hạn."));
  req.user = user;
  next();
}

export function logout(req, res, { allDevices = false } = {}) {
  res.clearCookie("sl_session", { path: "/" });
  const payload = verifyToken(tokenFrom(req));
  // Bài 10: bản lỗi chỉ xóa cookie phía client, không thu hồi gì phía server.
  if (isVuln(10) || !payload) return;
  if (allDevices) {
    run("UPDATE sessions SET revoked = 1 WHERE user_id = ?", payload.uid);
    run("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", payload.uid);
  } else {
    run("UPDATE sessions SET revoked = 1 WHERE id = ?", payload.sid);
    run("UPDATE refresh_tokens SET revoked = 1 WHERE session_id = ?", payload.sid);
  }
}

export function refresh(token) {
  const row = get("SELECT * FROM refresh_tokens WHERE token = ?", token);
  if (!row) throw new HttpError(401, "Refresh token không hợp lệ.");
  if (!isVuln(10)) {
    if (row.revoked) throw new HttpError(401, "Refresh token đã bị thu hồi.");
    if (row.used) {
      // Phát hiện dùng lại → thu hồi cả họ token của session.
      run("UPDATE sessions SET revoked = 1 WHERE id = ?", row.session_id);
      run("UPDATE refresh_tokens SET revoked = 1 WHERE session_id = ?", row.session_id);
      throw new HttpError(401, "Refresh token đã được dùng. Đã thu hồi phiên.");
    }
    run("UPDATE refresh_tokens SET used = 1 WHERE token = ?", token);
  }
  const user = get("SELECT * FROM users WHERE id = ?", row.user_id);
  const access = signToken({ uid: user.id, shop: user.shop_id, role: user.role, sid: row.session_id, exp: now() + ACCESS_TTL });
  const next = "rt_" + randomBytes(16).toString("hex");
  run("INSERT INTO refresh_tokens (token,user_id,session_id,created_at) VALUES (?,?,?,?)", next, user.id, row.session_id, now());
  return { access_token: access, refresh_token: next };
}
