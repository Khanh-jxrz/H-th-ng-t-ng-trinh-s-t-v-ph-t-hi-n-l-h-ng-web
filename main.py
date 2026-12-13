
"""
main.py
Điểm khởi chạy duy nhất của Pentest Auto.

Luồng thực thi:
B2 (Nmap) -> B3 (Nuclei) -> B4 (AI Enricher)
           -> B5 (AI Probe) -> B6 (Storage)

Ví dụ:
    python main.py --domain 203.0.113.100

    python main.py --domain 203.0.113.100 --endpoints endpoints.json

    python main.py --domain 203.0.113.100 --ports 1-1000,8080

    python main.py --domain 203.0.113.100 --ollama-model qwen2.5:7b
"""

import argparse
import os
import sys


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Pentest Auto - Tự động hóa trinh sát và phát hiện "
            "lỗ hổng web bằng mô hình ngôn ngữ lớn."
        )
    )

    parser.add_argument(
        "--domain",
        required=True,
        help="Domain hoặc IP mục tiêu trong môi trường được phép kiểm thử."
    )

    parser.add_argument(
        "--ports",
        default=None,
        help=(
            "Danh sách cổng Nmap cần quét. "
            "Mặc định: 1000 cổng TCP phổ biến của Nmap. "
            "Ví dụ: 1-1000,8080"
        )
    )

    parser.add_argument(
        "--endpoints",
        default=None,
        help="Đường dẫn file JSON chứa endpoint cho AI Probe."
    )

    parser.add_argument(
        "--output",
        default=None,
        help="Thư mục lưu kết quả. Mặc định: outputs/."
    )

    parser.add_argument(
        "--ollama-model",
        default=None,
        help="Tên mô hình Ollama cần sử dụng."
    )

    return parser.parse_args()


def main():
    args = parse_args()

    # Thiết lập cấu hình trước khi import các module đọc config.
    if args.output:
        os.environ["PENTEST_AUTO_OUTPUT"] = args.output

    if args.ollama_model:
        os.environ["OLLAMA_MODEL"] = args.ollama_model

    # Tìm file endpoints.json mặc định nếu người dùng không chỉ định.
    endpoints_path = args.endpoints

    if endpoints_path is None:
        default_endpoint_file = "endpoints.json"

        if os.path.isfile(default_endpoint_file):
            endpoints_path = default_endpoint_file

    # Kiểm tra file endpoint.
    if endpoints_path is not None:
        if not os.path.isfile(endpoints_path):
            print(
                f"[Lỗi] Không tìm thấy file endpoint: {endpoints_path}",
                file=sys.stderr
            )
            sys.exit(1)

    else:
        print(
            "[Cảnh báo] Không tìm thấy endpoints.json. "
            "Bước B5 (AI Probe) sẽ được bỏ qua.",
            file=sys.stderr
        )

    # Import sau khi thiết lập biến môi trường.
    from pipeline import run_pipeline

    print("=" * 60)
    print("PENTEST AUTO")
    print("=" * 60)
    print(f"Target       : {args.domain}")
    print(f"Nmap ports   : {args.ports or 'Nmap default (1000 TCP ports)'}")
    print(f"Endpoints    : {endpoints_path or 'Không sử dụng'}")
    print(f"Output       : {os.environ.get('PENTEST_AUTO_OUTPUT', 'outputs')}")
    print(f"Ollama model : {os.environ.get('OLLAMA_MODEL', 'qwen2.5:3b')}")
    print("=" * 60)

    try:
        run_pipeline(
            domain=args.domain,
            nmap_ports=args.ports,
            endpoints_path=endpoints_path
        )

    except KeyboardInterrupt:
        print("\n[!] Người dùng đã dừng chương trình.")

    except Exception as exc:
        print(f"\n[Lỗi] Pipeline thất bại: {exc}", file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
