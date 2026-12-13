# Pentest Auto

Hệ thống tự động hóa trinh sát và phát hiện lỗ hổng web ứng dụng mô hình ngôn ngữ lớn.

**Phạm vi sử dụng:** chỉ chạy trong môi trường lab do bạn tự dựng (Docker, domain
giả lập ánh xạ qua file hosts), với các mục tiêu thuộc quyền sở hữu hoặc được
phép kiểm thử (DVWA, Apache httpd cố ý chứa lỗ hổng cũ). Không sử dụng để kiểm
thử hệ thống của bên thứ ba khi chưa được phép.

## 1. Cấu trúc thư mục

```
pentest_auto/
  main.py              # Điểm khởi chạy duy nhất (CLI): nhận domain từ dòng lệnh
  config.py             # Cấu hình chung (Ollama, đường dẫn công cụ, thư mục output)
  ai_common.py          # Giao tiếp với Ollama, kiểm tra JSON, thống kê số lần gọi
  nmap_runner.py         # B2 - quét cổng, nhận diện dịch vụ (wrapper Nmap)
  nuclei_runner.py       # B3 - quét lỗ hổng theo template (wrapper Nuclei)
  ai_enricher.py         # B4 - AI chuẩn hóa dịch vụ, gợi ý CVE
  ai_probe.py            # B5 - AI chọn payload, gửi và đánh giá phản hồi (SQLi)
  storage.py             # B6 - lưu SQLite (assets.db) + JSON Lines
  pipeline.py            # Điều phối toàn bộ B2 -> B3 -> B4 -> B5 -> B6
  dashboard/app.py       # Giao diện Flask hiển thị kết quả
  endpoints.example.json # File mẫu khai báo endpoint cố định cho AI Probe (B5)
  tests/                 # Test giả lập (mock) Ollama/HTTP, không cần lab thật
  lab/                   # Docker Compose cho môi trường thực nghiệm (DVWA, Apache, Ollama)
```

## 2. Cài đặt

```bash
cd pentest_auto
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Cài đặt công cụ bên thứ ba trên máy: Nmap, Nuclei (đi kèm theo máy host,
không đóng gói trong mã nguồn này).

Môi trường lab (DVWA, Apache httpd 2.4.49, Ollama) được dựng sẵn
bằng Docker Compose trong thư mục `lab/`, xem hướng dẫn chi tiết tại
`lab/README.md`:

```bash
cd lab
docker compose up -d
docker compose exec ollama ollama pull qwen2.5:7b
```

## 3. Cấu hình

Đặt biến môi trường nếu cần đổi mặc định (xem `config.py`):

```bash
export OLLAMA_MODEL=qwen2.5:7b
export NMAP_PATH=/usr/bin/nmap
export NUCLEI_PATH=/usr/local/bin/nuclei
```

## 4. Chạy pipeline đầu-cuối

Toàn bộ hệ thống chạy qua một điểm khởi chạy duy nhất là `main.py`, nhận domain
và các tham số qua dòng lệnh, không cần sửa mã nguồn.

```bash
# Chỉ quét và làm giàu dữ liệu (B2-B4), bỏ qua AI Probe vì chưa có endpoints.json
python3 main.py --domain labchualohong.lab

# Chạy đầy đủ cả AI Probe (B5), cần file JSON khai báo endpoint cố định
cp endpoints.example.json endpoints.json   # rồi chỉnh path/port/parameter cho khớp lab
python3 main.py --domain labchualohong.lab --endpoints endpoints.json

# Tùy chỉnh thêm: dải cổng quét, thư mục kết quả, mô hình Ollama
python3 main.py --domain labchualohong.lab --ports 1-2000 \
  --output ket_qua --ollama-model qwen2.5:7b
```

Xem toàn bộ tham số: `python3 main.py --help`.

URL cho B3 (Nuclei) được **tự dựng** từ domain kết hợp với các cổng mà
Nmap xác định là dịch vụ HTTP/HTTPS ở B2, không cần khai báo tay. Danh sách
endpoint cho B5 đọc từ file JSON (`--endpoints`, xem cấu trúc trong
`endpoints.example.json`): mỗi mục chỉ cần khai báo `port` và `path` tương
đối, hệ thống tự ghép với domain.

Kết quả được ghi vào `outputs/*.jsonl` và `outputs/assets.db` (hoặc thư mục
chỉ định qua `--output`).

## 5. Xem kết quả

```bash
python3 dashboard/app.py
```

Mở trình duyệt tại `http://127.0.0.1:5000`.

## 6. Chạy test (không cần lab thật)

```bash
python3 -m pytest tests/ -v
```

Các test này giả lập (mock) Ollama, Nmap XML và phản hồi HTTP để kiểm tra logic
xử lý JSON, retry, fallback và luồng chọn payload/đánh giá phản hồi.

## 7. Lưu ý quan trọng khi viết báo cáo

- `cve_suggestions` do `ai_enricher.py` đưa ra là **giả thuyết**, cần đối chiếu
  với nguồn CVE tham chiếu (NVD) trước khi coi là CVE đã xác minh.
- `ai_probe.py` chỉ triển khai cơ chế kiểm thử **một bước** trên danh sách
  endpoint cố định (chọn payload → gửi → đánh giá), chưa có cơ chế đệ quy tự
  động khám phá endpoint mới.
- `STATS` trong `ai_common.py` ghi nhận tổng số lần gọi mô hình, số lần JSON sai
  định dạng và tổng thời gian xử lý — dùng trực tiếp cho các chỉ số ở mục 3.3
  (đánh giá B4/B5) trong báo cáo.
- DVWA yêu cầu đăng nhập và đặt mức bảo mật trước khi kiểm thử; `ai_probe.py`
  có sẵn hàm `dvwa_login()` dùng tài khoản mặc định theo tài liệu cài đặt DVWA.
