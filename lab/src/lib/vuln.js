// Công tắc vulnerable / fixed cho từng bài. Mặc định mọi bài ở chế độ vulnerable.
// Trạng thái lưu ở lab/data/vuln-state.json để giữ nguyên khi restart.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { dataDir } from "../db.js";

const file = join(dataDir, "vuln-state.json");
let state = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : {};
const persist = () => writeFileSync(file, JSON.stringify(state, null, 2));

const key = (id) => String(id).padStart(2, "0");
/** true nếu bài `id` đang ở chế độ có lỗi. */
export const isVuln = (id) => state[key(id)] !== "fixed";
export const getMode = (id) => (isVuln(id) ? "vulnerable" : "fixed");
export function setMode(id, mode) { state[key(id)] = mode === "fixed" ? "fixed" : "vulnerable"; persist(); }
export function setAll(mode, ids) { for (const id of ids) state[key(id)] = mode; persist(); }
export const snapshot = () => ({ ...state });
