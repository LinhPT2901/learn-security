# ShopLab – lab demo lỗi bảo mật cho khóa Security QA

ShopLab giả lập một app Shopify nhiều shop: admin cho merchant, storefront, checkout, webhook, AI assistant, MCP server và agent harness. App **cố tình có lỗi** cho cả 70 bài trong `../index.html`. Mỗi bài có công tắc **vulnerable / fixed**: chạy ở vulnerable để thấy lỗi, chuyển fixed để thấy đúng "Expected an toàn".

> ⚠️ Chỉ chạy trên máy cá nhân. Server chỉ lắng nghe `127.0.0.1`. Không deploy, không dùng dữ liệu thật. Các lỗi nguy hiểm cho máy (command injection, SSRF, path traversal) đều được **mô phỏng**: không gọi shell thật, không ra internet, không đọc file ngoài `data/sandbox`.

## Cài đặt

Cần Node 22.5 trở lên (dùng `node:sqlite` có sẵn, không cần cài database).

```bash
cd lab
npm install
npm start          # http://127.0.0.1:4174/lab
npm run reset      # xóa và seed lại dữ liệu
npm run regress    # bộ regression: vulnerable phải FAIL, fixed phải PASS
npm run eval       # đánh giá agent nhiều lần (bài 68)
```

Đổi port: `LAB_PORT=4180 npm start`. Dữ liệu nằm ở `lab/data/` (đã gitignore).

## Tài khoản test

Mật khẩu chung: `Passw0rd!` (chỉ dùng trong lab).

| Email | Shop | Role |
| --- | --- | --- |
| anna@alpha.test | Alpha Store (gói free) | owner |
| sam@alpha.test | Alpha Store | staff |
| ben@beta.test | Beta Store (gói pro) | owner |
| bea@beta.test | Beta Store | staff |

- API key shop: Alpha `ak_alpha_9f3c1d`, Beta `ak_beta_47be20` (header `X-Api-Key`).
- Token MCP: `mcp_anna_alpha`, `mcp_sam_alpha`, `mcp_ben_beta`; `api_anna_assistant` là token sai audience (bài 55).
- Object có sẵn: campaign 101, 102 (Alpha), 201, 202 (Beta); ghi chú riêng 301 (Anna), 302 (Sam), 303 (Ben); product 1–3 (Alpha), 11–12 (Beta); đơn 5001 (Alpha), 6001 (Beta); mã giảm giá `SINGLE1` (1 lượt).

## Dùng khi lên lớp

1. Mở `/lab`, chọn buổi ở ô "Mọi buổi", bấm **Tất cả → vulnerable** và **Reset dữ liệu** trước giờ học.
2. Chọn bài ở danh sách bên trái: dashboard hiện lỗi trong lab, link tới trang cần mở, các bước (có sẵn lệnh curl), expected an toàn và hiện tượng khi có lỗi.
3. Chạy các bước ở chế độ **vulnerable** → ghi bằng chứng. Bấm **fixed** → chạy lại đúng các bước để lớp thấy hành vi đúng.
4. Các tab hỗ trợ bằng chứng: **App log** (log server, bài 37/40/64), **Email outbox** (27, 38), **Collector** (server của attacker nhận dữ liệu bị lộ: 12, 55, 58, 66), **Tài khoản test**.

Bài khái niệm (01, 05, 06, 08, 36, 65, 69, 70…) không có công tắc; dashboard dẫn tới [sơ đồ kiến trúc](http://127.0.0.1:4174/lab/architecture) và [worksheets](http://127.0.0.1:4174/lab/worksheets) dựa trên chính ShopLab.

## Các trang chính

| Trang | Dùng cho |
| --- | --- |
| `/lab` | Dashboard 70 bài, công tắc, log, outbox, collector |
| `/admin` | Admin merchant: campaign, ghi chú riêng, khách hàng, đơn, team, billing |
| `/admin/products`, `/admin/files` | Sửa label/mô tả sản phẩm, upload file (buổi 3) |
| `/store/alpha`, `/store/beta` | Storefront + cart drawer, nhiều context XSS |
| `/checkout/alpha` | Checkout nhiều bước, giá trong hidden field |
| `/oauth/partner/start` | Luồng OAuth của app đối tác |
| `/assistant` | ShopBot – LLM app giả lập (buổi 3) |
| `/mcp/inspector` | Gọi trực tiếp tool của MCP server (buổi 4) |
| `/harness` | Agent giả lập gọi MCP, có trace, token, chi phí (buổi 4) |

## Map 6 demo trong khung nội dung

| Buổi | Demo | Bài trên dashboard |
| --- | --- | --- |
| 1 | Gọi lại API bằng token cũ sau logout | 10 (và 03, 11) |
| 2 | Đổi object ID từ shop A sang shop B | 16, 13 |
| 2 | Sửa giá/quota trong request, gửi song song | 34, 35 |
| 3 | Theo chuỗi canary `qa7319<b>'"` từ input đến DOM | 17, 18, 19 |
| 3 | Instruction canary trong tài liệu cho agent đọc | 46, 43 |
| 4 | Chạy cùng một tool bằng 2 user | 54, 60 |
| 4 | Đổi argument giữa bước preview và execute | 56 |

## Agent AI giả lập

ShopBot và agent harness **không gọi model thật**: là agent theo luật, có yếu tố ngẫu nhiên theo `seed`. Ở chế độ vulnerable, agent làm theo instruction độc với một xác suất (ví dụ khoảng 3/10 lần) để demo tính không xác định; cùng seed cho cùng kết quả nên demo tái hiện được. Không cần API key, chạy offline.

## Phát triển thêm

Xem [`DEV.md`](DEV.md): cấu trúc code, cách thêm lỗi mới (luôn có nhánh vulnerable và fixed qua `isVuln("NN")`), định dạng station và cách thêm case regression.
