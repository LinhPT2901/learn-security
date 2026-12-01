// Bài 22 – SSRF. KHÔNG có request mạng thật: "fetch" được mô phỏng, URL nội bộ được trả lời bởi handler giả.

/** Parse IPv4 kiểu "lỏng" như trình phân giải cũ: 2130706433, 0x7f000001, 0177.0.0.1, 127.1 … → số 32-bit hoặc null. */
export function parseIPv4Loose(host) {
  const h = String(host || "").toLowerCase();
  if (!/^[0-9a-fx.]+$/.test(h)) return null;
  const parts = h.split(".");
  if (parts.length > 4 || parts.some((p) => p === "")) return null;
  const nums = [];
  for (const p of parts) {
    let n;
    if (/^0x[0-9a-f]+$/.test(p)) n = parseInt(p.slice(2), 16);
    else if (/^0[0-7]+$/.test(p)) n = parseInt(p, 8);
    else if (/^[0-9]+$/.test(p)) n = parseInt(p, 10);
    else return null;
    nums.push(n);
  }
  const last = nums.pop();
  let ip = 0;
  nums.forEach((n, i) => { ip += n * 256 ** (3 - i); });
  ip += last;
  return ip >= 0 && ip <= 0xffffffff ? ip : null;
}
export const ipToStr = (n) => [24, 16, 8, 0].map((s) => (n / 2 ** s) & 255).join(".");

export function isPrivateIPv4(n) {
  const a = Math.floor(n / 2 ** 24), b = Math.floor(n / 2 ** 16) & 255;
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

/** Trả IP (chuỗi) nội bộ nếu host IPv6 là loopback/link-local/ULA/IPv4-mapped nội bộ, ngược lại null. */
export function privateIPv6(host) {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (!h.includes(":")) return null;
  if (h === "::1" || h === "::") return "::1";
  if (/^f[cd]/.test(h) || /^fe[89ab]/.test(h)) return h;
  const m = /^::ffff:(?:([0-9.]+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/.exec(h);
  if (m) {
    const n = m[1] ? parseIPv4Loose(m[1]) : parseInt(m[2], 16) * 65536 + parseInt(m[3], 16);
    if (n !== null && isPrivateIPv4(n)) return ipToStr(n);
  }
  return null;
}

/** DNS giả: không ra mạng, chỉ đủ để demo (localhost, nip.io, *.internal, metadata). */
export function fakeResolve(host) {
  const h = String(host).toLowerCase().replace(/\.$/, "");
  const v6 = privateIPv6(h);
  if (v6) return v6 === "::1" ? "127.0.0.1" : v6;
  const n = parseIPv4Loose(h);
  if (n !== null) return ipToStr(n);
  if (h === "localhost" || h.endsWith(".localhost")) return "127.0.0.1";
  const nip = /(?:^|\.)(\d+\.\d+\.\d+\.\d+)\.(?:nip\.io|sslip\.io)$/.exec(h);
  if (nip) return nip[1];
  if (h === "metadata.google.internal" || h === "instance-data") return "169.254.169.254";
  if (h.endsWith(".internal") || h.endsWith(".local")) return "10.0.0.5";
  return "203.0.113.10"; // TEST-NET, coi như IP public
}
export const isPrivateIp = (ip) => { const n = parseIPv4Loose(ip); return n === null ? !!privateIPv6(ip) : isPrivateIPv4(n); };

export const FAKE_CLOUD_CREDS = {
  Code: "Success",
  Type: "AWS-HMAC",
  AccessKeyId: "ASIA-LAB-FAKE-7319",
  SecretAccessKey: "lab/FAKE/secret/key/do-not-use",
  Token: "FwoGZXIvYXdzE-LAB-FAKE-TOKEN",
  Expiration: "2099-01-01T00:00:00Z",
  note: "Credential GIẢ của lab ShopLab",
};

/** "Server nội bộ": trả lời cho request đã được resolve vào IP nội bộ. */
export function internalRespond({ ip, port, path, headers, labPort, metadataHandler }) {
  if (ip === "169.254.169.254") {
    if (path === "/" || path === "/latest/meta-data" || path === "/latest/meta-data/")
      return { status: 200, type: "text/plain", body: "ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4" };
    if (/^\/latest\/meta-data\/iam\/security-credentials\/?$/.test(path)) return { status: 200, type: "text/plain", body: "shoplab-web-role" };
    if (/^\/latest\/meta-data\/iam\/security-credentials\/.+/.test(path)) return { status: 200, type: "application/json", body: JSON.stringify(FAKE_CLOUD_CREDS, null, 2) };
    if (/^\/computeMetadata\/v1/.test(path)) return { status: 200, type: "text/plain", body: "ya29.LAB-FAKE-gcp-token" };
    return { status: 404, type: "text/plain", body: "Not Found" };
  }
  if (ip === "127.0.0.1" && (String(port) === String(labPort) || port === "")) {
    if (path.startsWith("/internal/metadata")) return metadataHandler(headers);
    return { status: 200, type: "text/html", body: `<html><title>ShopLab nội bộ</title>(mô phỏng) Trang ${path} trên 127.0.0.1:${port || 80} trả về 200 – server tự gọi chính nó.</html>` };
  }
  if (String(port) === "6379") return { status: 200, type: "text/plain", body: "-ERR (mô phỏng Redis nội bộ 6379, không cần mật khẩu)" };
  if (String(port) === "9200") return { status: 200, type: "application/json", body: '{"cluster_name":"shoplab-logs","note":"(mô phỏng Elasticsearch nội bộ)"}' };
  return { status: 200, type: "text/html", body: `<title>Jenkins</title>(mô phỏng) Dịch vụ nội bộ ${ip}:${port || 80}${path} trả lời – từ internet không vào được, nhưng server thì vào được.` };
}
