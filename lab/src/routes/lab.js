// Bảng điều khiển lab: danh sách bài, công tắc vuln/fixed, reset, log, outbox, collector.
import { Router } from "express";
import { join } from "node:path";
import { labDir, all, run, seed, TEST_PASSWORD } from "../db.js";
import { getMode, setMode, setAll } from "../lib/vuln.js";
import { loadLessons } from "../lib/lessons.js";
import { stations, stationById } from "../stations/index.js";

const r = Router();
const lessons = loadLessons();

r.get("/lab", (req, res) => res.sendFile(join(labDir, "public", "lab.html")));
r.get("/lab/lesson/:id", (req, res) => res.redirect(`/lab#${String(req.params.id).padStart(2, "0")}`));

r.get("/lab/api/stations", (req, res) => {
  res.json(lessons.map((l) => {
    const s = stationById[l.id] || null;
    return { ...l, station: s, mode: s?.toggle ? getMode(l.id) : null };
  }));
});
r.post("/lab/api/mode", (req, res) => {
  const { id, mode } = req.body || {};
  if (!stationById[id]?.toggle) return res.status(400).json({ error: "Bài này không có công tắc." });
  setMode(id, mode);
  res.json({ id, mode: getMode(id) });
});
r.post("/lab/api/mode-all", (req, res) => {
  const mode = req.body?.mode === "fixed" ? "fixed" : "vulnerable";
  const session = Number(req.body?.session) || null;
  setAll(mode, stations.filter((s) => s.toggle && (!session || s.session === session)).map((s) => s.id));
  res.json({ ok: true, mode });
});
r.post("/lab/api/reset", (req, res) => { seed(); res.json({ ok: true }); });

r.get("/lab/api/app-log", (req, res) => res.json(all("SELECT * FROM app_log ORDER BY id DESC LIMIT 200")));
r.post("/lab/api/app-log/clear", (req, res) => { run("DELETE FROM app_log"); res.json({ ok: true }); });
r.get("/lab/api/outbox", (req, res) => res.json(all("SELECT * FROM outbox ORDER BY id DESC LIMIT 100")));
r.get("/lab/api/collector", (req, res) => res.json(all("SELECT * FROM collector ORDER BY id DESC LIMIT 100")));
r.post("/lab/api/collector/clear", (req, res) => { run("DELETE FROM collector"); res.json({ ok: true }); });
r.get("/lab/api/accounts", (req, res) => res.json({
  password: TEST_PASSWORD,
  users: all("SELECT u.id, u.email, u.name, u.role, u.shop_id, s.name AS shop FROM users u JOIN shops s ON s.id = u.shop_id"),
  mcp_tokens: all("SELECT token, label, aud FROM mcp_tokens"),
}));

export default r;
