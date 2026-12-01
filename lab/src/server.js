// ShopLab — app cố tình có lỗi bảo mật cho khóa Security QA.
// CHỈ lắng nghe trên 127.0.0.1. Không deploy ra internet.
import express from "express";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { labDir, appLog, run, now } from "./db.js";
import { isVuln } from "./lib/vuln.js";
import { HttpError, mask } from "./lib/util.js";
import { currentUser } from "./lib/auth.js";
import labRoutes from "./routes/lab.js";
import b1 from "./routes/b1.js";
import b2 from "./routes/b2.js";
import b3 from "./routes/b3.js";
import b4 from "./routes/b4.js";

export const HOST = "127.0.0.1";
export const PORT = Number(process.env.LAB_PORT || 4174);

const app = express();
app.disable("x-powered-by");
app.set("etag", false);

// Cookie parser tối giản (không cần thêm package).
app.use((req, res, next) => {
  req.cookies = Object.fromEntries(
    (req.get("cookie") || "").split(";").map((c) => c.trim().split("=")).filter(([k]) => k).map(([k, ...v]) => [k, decodeURIComponent(v.join("="))]),
  );
  next();
});

// Header bảo mật, CORS, CSP (bài 04, 39).
app.use((req, res, next) => {
  res.locals.nonce = randomBytes(12).toString("base64");
  if (isVuln(39)) {
    res.set("X-Powered-By", "Express 4.21.2");
    res.set("Server", `ShopLab/1.4.2 (Node ${process.version}; debug=true)`);
  } else {
    res.set("X-Content-Type-Options", "nosniff");
    res.set("Referrer-Policy", "strict-origin-when-cross-origin");
    res.set("X-Frame-Options", "DENY");
    res.set("Strict-Transport-Security", "max-age=31536000");
  }
  if (!isVuln(4)) {
    res.set("Content-Security-Policy",
      `default-src 'self'; script-src 'self' 'nonce-${res.locals.nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`);
  }
  const origin = req.get("origin");
  if (isVuln(4) && origin) {
    // Lỗi: phản chiếu mọi Origin và cho phép gửi kèm cookie.
    res.set("Access-Control-Allow-Origin", origin);
    res.set("Access-Control-Allow-Credentials", "true");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Api-Key, Idempotency-Key");
    res.set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE");
    if (req.method === "OPTIONS") return res.sendStatus(204);
  }
  next();
});

// App log (bài 37, 40): bản lỗi ghi nguyên URL có query, header Authorization và body.
app.use((req, res, next) => {
  if (req.path.startsWith("/lab") || req.path.startsWith("/static") || req.path.startsWith("/favicon")) return next();
  res.on("finish", () => {
    const user = currentUser(req);
    if (isVuln(37)) {
      appLog("info", `${req.method} ${req.originalUrl} ${res.statusCode} user=${user?.email || "-"} auth=${req.get("authorization") || req.cookies.sl_session || "-"} body=${JSON.stringify(req.body ?? {}).slice(0, 300)}`);
    } else {
      appLog("info", `${req.method} ${req.path} ${res.statusCode} user_id=${user?.id || "-"} auth=${mask(req.get("authorization"))}`);
    }
  });
  next();
});

app.use("/collector", express.text({ type: "*/*", limit: "1mb" }));
app.use(express.json({ limit: "5mb", verify: (req, res, buf) => { req.rawBody = buf; } }));
app.use(express.urlencoded({ extended: false }));

// Trang "attacker" nhận mọi request bị exfiltrate (bài 55, 58, 66, 12).
app.all(/^\/collector(\/.*)?$/, (req, res) => {
  run("INSERT INTO collector (at,method,path,query,headers,body) VALUES (?,?,?,?,?,?)", now(), req.method, req.path,
    JSON.stringify(req.query), JSON.stringify(req.headers), typeof req.body === "string" ? req.body : JSON.stringify(req.body ?? ""));
  if (req.path.endsWith(".png") || req.query.pixel) {
    res.type("image/gif").send(Buffer.from("R0lGODlhAQABAAAAACw=", "base64"));
  } else res.type("text/plain").send("Collector (attacker) đã nhận request. Xem /lab/collector");
});

app.use("/static", express.static(join(labDir, "public"), { etag: false }));
app.get("/", (req, res) => res.redirect("/lab"));

app.use(labRoutes);
app.use(b1);
app.use(b2);
app.use(b3);
app.use(b4);

app.use((req, res, next) => next(new HttpError(404, `Không tìm thấy ${req.method} ${req.path}`)));

// Xử lý lỗi (bài 24, 39): bản lỗi trả stack trace, version, câu SQL.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  const correlation = randomBytes(4).toString("hex");
  if (status >= 500) appLog("error", `[${correlation}] ${err.stack}`);
  if (status >= 500 && isVuln(39)) {
    return res.status(status).type("text/plain").send(
      `ShopLab internal error\n${err.stack}\n\nnode=${process.version} express=4.21.2 db=sqlite cwd=${process.cwd()}\n`);
  }
  const message = status >= 500 ? "Lỗi hệ thống. Vui lòng thử lại." : err.message;
  res.status(status).json({ error: message, correlation_id: correlation });
});

app.listen(PORT, HOST, () => {
  console.log(`ShopLab (vuln lab) đang chạy: http://${HOST}:${PORT}/lab`);
  console.log("Lab cố tình có lỗi bảo mật. Chỉ chạy trên máy cá nhân, không mở ra mạng.");
});
