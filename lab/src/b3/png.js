// Bài 29–32: tạo file mẫu, đọc IHDR của PNG, nhận diện magic bytes.
import { deflateSync, crc32 } from "node:zlib";

function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td) >>> 0);
  return Buffer.concat([len, td, crc]);
}
const SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** PNG RGB w×h. `pixels=false` chỉ khai báo kích thước (IDAT rất nhỏ) → "PNG bomb" bé xíu. */
export function makePng(w, h, { pixels = true, rgb = [216, 82, 18] } = {}) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  let raw;
  if (pixels) {
    raw = Buffer.alloc((w * 3 + 1) * h);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) rgb.forEach((v, i) => { raw[y * (w * 3 + 1) + 1 + x * 3 + i] = v; });
  } else raw = Buffer.alloc(64);
  return Buffer.concat([SIG, chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}

export function readPngSize(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 24 || !buf.subarray(0, 8).equals(SIG) || buf.toString("ascii", 12, 16) !== "IHDR") return null;
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

/** Nhận diện loại file theo nội dung (magic bytes). */
export function sniff(buf) {
  if (!Buffer.isBuffer(buf) || !buf.length) return null;
  if (buf.subarray(0, 8).equals(SIG)) return "image/png";
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (buf.toString("ascii", 0, 4) === "GIF8") return "image/gif";
  if (buf.toString("ascii", 0, 5) === "%PDF-") return "application/pdf";
  const head = buf.toString("utf8", 0, 512).replace(/^﻿/, "").trimStart();
  if (/^(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*)*(<!DOCTYPE svg[^>]*>\s*)?<svg[\s>]/i.test(head)) return "image/svg+xml";
  return null;
}

export const EVIL_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="200" height="80" onload="alert('SVG onload chạy trên ' + document.domain)">
  <rect width="200" height="80" fill="#d85212"/>
  <text x="10" y="45" fill="#fff" font-size="16">evil.svg (lab)</text>
  <script>alert('Script trong SVG chạy! cookie=' + document.cookie)</script>
</svg>
`;
export const GOOD_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="200" height="80"><rect width="200" height="80" fill="#1f7a4d"/><text x="10" y="45" fill="#fff" font-size="16">logo.svg hợp lệ</text></svg>\n`;
export const EVIL_HTML = `<!doctype html><meta charset="utf-8"><title>evil (lab)</title>
<h1>File "ảnh" này thực ra là HTML</h1>
<p>Nếu bạn thấy hộp alert, trình duyệt đã chạy script trong file upload, cùng origin với ShopLab.</p>
<script>alert('XSS từ file upload! origin=' + location.origin + ' cookie=' + document.cookie)</script>
`;
