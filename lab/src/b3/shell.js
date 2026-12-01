// Bài 21 – command injection. Shell GIẢ LẬP: không chạy lệnh thật nào.
// Hiểu ; | && || xuống dòng, $( ) và `...` để lớp thấy payload "chạy được" ra sao.

export const FAKE_PASSWD = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
node:x:1000:1000::/home/node:/bin/bash
# (FILE GIẢ CỦA LAB – không phải máy thật)`;

function words(seg) {
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(seg))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

function runOne(seg, stdin) {
  const [cmd, ...args] = words(seg.trim());
  if (!cmd) return { out: "", ok: true };
  switch (cmd) {
    case "nslookup": case "dig": case "host": {
      const d = args.find((a) => !a.startsWith("-"));
      if (!d) return { out: `${cmd}: thiếu tên miền`, ok: false };
      return { out: `Server:\t\t10.0.0.2\nAddress:\t10.0.0.2#53\n\nNon-authoritative answer:\nName:\t${d}\nAddress: 203.0.113.10`, ok: true };
    }
    case "id": return { out: "uid=33(www-data) gid=33(www-data) groups=33(www-data)", ok: true };
    case "whoami": return { out: "www-data", ok: true };
    case "hostname": return { out: "shoplab-web-1", ok: true };
    case "pwd": return { out: "/srv/shoplab", ok: true };
    case "uname": return { out: args.includes("-a") ? "Linux shoplab-web-1 5.15.0-lab #1 SMP x86_64 GNU/Linux" : "Linux", ok: true };
    case "ls": return { out: args.some((a) => a.includes("/etc")) ? "hosts\npasswd\nshadow\nssl" : "app.js\nconfig\nnode_modules\npackage.json\nuploads\n.env", ok: true };
    case "cat": {
      const f = args[0] || "";
      if (!f && stdin) return { out: stdin, ok: true };
      if (f === "/etc/passwd") return { out: FAKE_PASSWD, ok: true };
      if (f.endsWith(".env")) return { out: "DB_PASSWORD=lab-db-pass-FAKE\nSHOPIFY_API_SECRET=shpss_FAKE_lab_secret", ok: true };
      if (f === "/etc/shadow") return { out: "cat: /etc/shadow: Permission denied", ok: false };
      return { out: `cat: ${f}: No such file or directory`, ok: false };
    }
    case "echo": return { out: args.join(" "), ok: true };
    case "sleep": return { out: `(mô phỏng: server ngủ ${Number(args[0]) || 0} giây – dấu hiệu blind command injection)`, ok: true };
    case "curl": case "wget": return { out: `(mô phỏng: ${cmd} ${args.join(" ")} – lab không ra internet, nhưng máy thật sẽ gửi request đi)`, ok: true };
    case "head": return { out: (stdin || "").split("\n").slice(0, 3).join("\n"), ok: true };
    case "wc": return { out: String((stdin || "").split("\n").length), ok: true };
    case "grep": return { out: (stdin || "").split("\n").filter((l) => l.includes(args[args.length - 1] || "")).join("\n"), ok: true };
    case "rm": return { out: `(mô phỏng: đã xóa ${args.join(" ")} – trên máy thật đây là thảm họa)`, ok: true };
    default: return { out: `sh: 1: ${cmd}: not found`, ok: false };
  }
}

/** Mô phỏng `sh -c "<cmdline>"`. Trả { output, commands[] }. */
export function simulateShell(cmdline, depth = 0) {
  const commands = [];
  // Command substitution $(...) và `...` (xử lý trước, đệ quy 1 cấp).
  let line = String(cmdline);
  if (depth < 2) {
    line = line.replace(/\$\(([^()]*)\)|`([^`]*)`/g, (all, a, b) => {
      const r = simulateShell(a ?? b, depth + 1);
      commands.push(...r.commands);
      return r.output.replace(/\s+/g, " ").trim();
    });
  }
  const out = [];
  // Tách theo ; && || xuống dòng (giữ toán tử để biết có chạy tiếp không).
  const parts = line.split(/(;|&&|\|\||\n)/);
  let lastOk = true, op = ";";
  for (const part of parts) {
    if ([";", "&&", "||", "\n"].includes(part)) { op = part; continue; }
    if (!part.trim()) continue;
    if (op === "&&" && !lastOk) continue;
    if (op === "||" && lastOk) continue;
    // Pipe
    let stdin = null, res = { out: "", ok: true };
    for (const seg of part.split("|")) {
      commands.push(seg.trim());
      res = runOne(seg, stdin);
      stdin = res.out;
    }
    lastOk = res.ok;
    if (res.out) out.push(res.out);
  }
  return { output: out.join("\n"), commands };
}
