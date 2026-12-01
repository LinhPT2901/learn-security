# Security QA Learning Lab

Mở `index.html` trực tiếp để học và lưu tiến độ bằng localStorage.

Để dùng nút **Nhờ Codex chấm bài**, chạy trong thư mục này:

```bash
node server.mjs
```

Sau đó mở `http://127.0.0.1:4173`.

Local server chỉ lắng nghe trên `127.0.0.1`, không nhúng API key vào HTML và gọi `codex exec` bằng sandbox `read-only`. Mỗi lần chấm là một phiên ephemeral; kết quả vẫn được lưu trong localStorage của browser.

Chế độ mặc định dùng Codex CLI với model `gpt-5.6-luna` và reasoning `low` để phản hồi nhanh. Bridge chạy local nhưng nội dung bài làm vẫn được gửi đến dịch vụ model của OpenAI.

Nếu cần AI xử lý hoàn toàn trên máy, cài và chạy Ollama rồi khởi động bằng:

```bash
SECURITY_QA_AI_MODE=ollama node server.mjs
```

Có thể đổi model Codex bằng biến `SECURITY_QA_MODEL`:

```bash
SECURITY_QA_MODEL=gpt-5.6-terra node server.mjs
```

## Lab demo lỗi bảo mật (ShopLab)

Thư mục [`lab/`](lab/) là một app giả lập kiểu app Shopify (2 shop, admin, storefront, checkout, webhook, AI assistant, MCP server) **cố tình có lỗi** cho cả 70 bài. Mỗi bài có công tắc *vulnerable / fixed* để so actual với expected an toàn.

```bash
cd lab
npm install
npm start
```

Mở `http://127.0.0.1:4174/lab`. Trong trang học (`index.html`), mỗi bài có nút **Mở bài NN trên lab demo**. Hướng dẫn chi tiết, tài khoản test và kịch bản demo theo buổi: [`lab/README.md`](lab/README.md).

> Lab chỉ lắng nghe trên `127.0.0.1`. Không deploy ra internet, không dùng dữ liệu thật.
