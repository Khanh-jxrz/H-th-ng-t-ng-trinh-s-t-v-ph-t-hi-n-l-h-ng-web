# Môi trường lab (Docker)

Thư mục này chứa cấu hình Docker Compose cho môi trường thực nghiệm của đề tài
Pentest Auto (mục 7 trong context đề tài).

| Dịch vụ | Cổng | Mục đích |
|---|---:|---|
| DVWA | 8080 | Kiểm thử XSS, SQL Injection |
| Apache httpd 2.4.49 | 8081 | Kiểm chứng CVE-2021-41773, CVE-2021-42013 |
| Ollama | 11434 | Chạy mô hình LLM cục bộ cho ai_enricher.py, ai_probe.py |
| crAPI | 8083 | Giai đoạn mở rộng, dựng riêng bằng docker-compose chính thức của crAPI |

## 1. Khởi động lab

```bash
cd lab
docker compose up -d
```

Kiểm tra các container đã chạy:

```bash
docker compose ps
```

## 2. Ánh xạ domain giả lập qua file hosts

Thêm dòng sau vào file hosts (Linux/macOS: `/etc/hosts`, Windows:
`C:\Windows\System32\drivers\etc\hosts`, cần quyền quản trị):

```
127.0.0.1 labchualohong.lab
```

Sau đó truy cập:
- DVWA: `http://labchualohong.lab:8080`
- Apache httpd 2.4.49: `http://labchualohong.lab:8081`

## 3. Thiết lập DVWA lần đầu

1. Mở `http://labchualohong.lab:8080/setup.php`, bấm **Create / Reset Database**.
2. Đăng nhập bằng tài khoản mặc định `admin` / `password`.
3. Vào mục **DVWA Security**, đặt mức **Low** để phù hợp với kịch bản kiểm thử
   một bước của `ai_probe.py`.

## 4. Xác nhận Apache httpd 2.4.49 đã bật cgi-bin

```bash
curl http://labchualohong.lab:8081/cgi-bin/test.sh
```

Kết quả mong đợi: `cgi-bin is working`. Đây là điều kiện cấu hình cần thiết để
`ai_enricher.py` có dữ liệu banner/dịch vụ thực tế đối chiếu với
CVE-2021-41773 và CVE-2021-42013 ở bước B4.

## 5. Cài đặt mô hình Ollama

```bash
docker compose exec ollama ollama pull qwen2.5:7b
```

Sau đó đặt `OLLAMA_HOST=http://localhost:11434` (giá trị mặc định trong
`config.py`) khi chạy `python3 main.py` từ máy host.

## 6. Dừng và dọn dẹp

```bash
docker compose down          # dừng, giữ lại volume (dữ liệu Ollama)
docker compose down -v       # dừng và xóa toàn bộ volume
```

## 7. Lưu ý đạo đức và phạm vi

Theo mục 12 trong context đề tài: toàn bộ thực nghiệm chỉ chạy trong môi trường
Docker cô lập trên máy cá nhân, không triển khai công khai các ứng dụng chứa
lỗ hổng, và chỉ kiểm thử các hệ thống thuộc quyền sở hữu hoặc được phép.
