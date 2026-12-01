// Gộp "station" (kịch bản trên lab) của 4 buổi. Mỗi station gắn với 1 bài (id 01–70).
// Trường: id, session, slot, presenter, toggle (có công tắc vuln/fixed), summary, links[], steps[], safe, vuln.
import b1 from "./b1.js";
import b2 from "./b2.js";
import b3 from "./b3.js";
import b4 from "./b4.js";

export const stations = [...b1, ...b2, ...b3, ...b4];
export const stationById = Object.fromEntries(stations.map((s) => [s.id, s]));
