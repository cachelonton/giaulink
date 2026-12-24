# Giấu link tải file qua Railway

Dịch vụ nhỏ đứng giữa web buimanhtien.cv và GitHub: người tải chỉ thấy địa chỉ Railway,
không thấy link GitHub. File trả phí được kiểm tra mã mở khóa ngay trên máy chủ này,
sai mã là không tải được (khóa cứng hơn khóa mềm trên web tĩnh).

## Cách triển khai trên Railway

1. Tạo một kho GitHub mới (ví dụ `web-file-proxy`), tải 3 file trong gói này lên:
   `server.js`, `package.json`, `Dockerfile`.
2. Vào Railway → **New Project** → **Deploy from GitHub repo** → chọn kho vừa tạo.
   (Hoặc thêm dịch vụ vào project web sẵn có: **New** → **GitHub Repo**.)
3. Vào dịch vụ vừa tạo → tab **Variables** (Biến), đặt:
   - `GITHUB_REPO` = `cachelonton/web-buimanhtien`
   - `GITHUB_TOKEN` = chỉ cần khi kho để riêng tư (Private). Kho đang công khai thì bỏ trống.
     Nếu đặt, dùng khóa fine-grained chỉ quyền **Contents: Read-only** trên kho web.
   - Không cần đặt `PORT`, Railway tự cấp.
4. Tab **Settings** (Cài đặt) → **Networking** → **Generate Domain** để lấy địa chỉ dạng
   `ten-gi-do.up.railway.app`.
5. Mở địa chỉ đó, thấy dòng "Dịch vụ giấu link đang chạy" là xong.
6. Gửi địa chỉ đó cho Muse để gắn vào web (điền hằng số `FILE_PROXY_URL` trong index.html).
   Từ lúc đó nút Tải xuống trên web đi qua địa chỉ Railway này.

## Lưu ý tiền tài nguyên

Mỗi lượt tải file đi qua Railway nên tốn dữ liệu đi ra (egress) khoảng 0,05 đô/GB,
gói miễn phí có 5 đô/tháng dùng chung với các dịch vụ khác (web, trạm tunnel Minecraft).
File nhẹ ít người tải thì không đáng kể; file nặng nhiều lượt tải sẽ ăn hết tiền miễn phí
và dịch vụ bị tạm dừng tới tháng sau. Muốn tiết kiệm thì để trống `FILE_PROXY_URL`
trên web để quay lại tải trực tiếp từ GitHub.

## Kiểm tra nhanh

- `GET /` — trang báo dịch vụ đang chạy.
- `GET /download?name=ten-file` — tải file miễn phí.
- File trả phí: web tự gửi mã mở khóa bằng POST, sai mã máy chủ trả lỗi 403.
