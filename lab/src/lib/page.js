// Khung HTML cho trang render phía server. Script inline phải mang nonce để chạy được khi CSP bật (bài 04).
import { esc } from "./util.js";

export function page(res, title, body, { scripts = [], inline = "" } = {}) {
  const nonce = res.locals.nonce;
  return `<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · ShopLab</title><link rel="stylesheet" href="/static/style.css"></head><body>
<header class="topnav"><a href="/lab" class="brand">ShopLab<small>vuln lab</small></a>
<nav><a href="/lab">Lab</a><a href="/admin">Admin</a><a href="/store/alpha">Store Alpha</a><a href="/store/beta">Store Beta</a><a href="/assistant">Assistant</a><a href="/mcp/inspector">MCP Inspector</a><a href="/harness">Agent harness</a></nav></header>
<main class="wrap">${body}</main>
${scripts.map((s) => `<script src="${s}" nonce="${nonce}"></script>`).join("")}
${inline ? `<script nonce="${nonce}">${inline}</script>` : ""}
</body></html>`;
}
