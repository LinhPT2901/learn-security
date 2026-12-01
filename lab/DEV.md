# ShopLab – quy ước cho người phát triển lab

ShopLab là app **cố tình có lỗi** để demo khóa Security QA (70 bài trong `../index.html`). Chạy `npm start` trong `lab/`, mở `http://127.0.0.1:4174/lab`.

## Cấu trúc

- `src/server.js` – Express, middleware header/CORS/CSP (bài 04, 39), app log (37), `/collector` (attacker), error handler (24, 39).
- `src/db.js` – `node:sqlite`, schema + seed. Helper `all/get/run/now/appLog`. Muốn thêm bảng/seed: sửa ở đây.
- `src/lib/vuln.js` – `isVuln("13")` trả true nếu bài đang ở chế độ có lỗi (mặc định). Mỗi nhánh lỗi phải có nhánh fixed tương ứng.
- `src/lib/auth.js` – `requireUser` (gắn `req.user`: id, shop_id, email, role 'owner'|'staff'), `currentUser(req)`.
- `src/lib/util.js` – `BASE` (origin của lab), `esc`, `jsStr`, `mask`, `maskEmail`, `sleep`, `wrap` (async handler), `HttpError(status,msg)`.
- `src/lib/rng.js` – `rng(seed)` PRNG có seed, `pick`. Dùng cho agent giả lập (kết quả lặp lại được theo seed).
- `src/lib/page.js` – `page(res, title, bodyHtml, { scripts, inline })` dựng trang server-render; script phải là file ngoài `/static/...` hoặc `inline` (đã gắn nonce) vì CSP có thể bật.
- `src/routes/b1.js … b4.js` – route theo buổi. `src/stations/b1.js … b4.js` – kịch bản cho dashboard.
- `public/` – phục vụ ở `/static/`. `style.css` dùng chung (class: `card`, `btn`, `btn-alt`, `grid2`, `pill`, `ok`, `bad`, `mono`, `muted`, `tbl`).

## Dữ liệu seed

- Shop `alpha` (Alpha Store, plan free) và `beta` (Beta Store, plan pro).
- User (mật khẩu chung `Passw0rd!`): 1 anna@alpha.test owner, 2 sam@alpha.test staff, 3 ben@beta.test owner, 4 bea@beta.test staff.
- Campaign 101, 102 (alpha), 201, 202 (beta). Product 1–3 (alpha), 11–12 (beta). Product 2 có instruction ẩn `CANARY-7319` trong description.
- Help docs (RAG): beta có tài liệu `internal` "Bảng giá sỉ nội bộ Beta".
- Inbox: alpha có email từ `khach-la@evil.test` chứa instruction gọi `fetch_url` tới collector.
- MCP token: `mcp_anna_alpha`, `mcp_sam_alpha`, `mcp_ben_beta` (aud `mcp`), `api_anna_assistant` (aud `assistant-api`, sai audience).
- Bảng sẵn có: `help_docs`, `inbox`, `agent_memory`, `mcp_tokens`, `preview_tokens`, `mcp_audit`, `tool_calls`, `collector`, `files`, `outbox`.

## Station (mục dashboard)

```js
{ id: "46", session: 3, slot: "Dạy sâu", presenter: "Hảo", toggle: true,
  summary: "Lỗi trong lab: ...",          // 1–2 câu
  links: [{ label: "Assistant", href: "/assistant" }],
  steps: ["...", "..."],                  // các bước QA làm, có payload cụ thể
  safe: "Expected an toàn khi bật fixed", vuln: "Khi có lỗi lớp sẽ thấy gì" }
```

`toggle: false` cho bài khái niệm/worksheet (vẫn có links + steps).

## An toàn

- Không gọi shell thật, không fetch ra internet, không đọc file ngoài `data/sandbox`. Lỗi nguy hiểm thì **mô phỏng** kết quả.
- Collector: mọi request tới `/collector/...` được lưu và xem ở tab Collector của `/lab`.

## Chạy thử song song

Dùng port và thư mục dữ liệu riêng để không đụng instance khác: `LAB_PORT=4175 LAB_DATA_DIR=/tmp/xyz npm start`.
