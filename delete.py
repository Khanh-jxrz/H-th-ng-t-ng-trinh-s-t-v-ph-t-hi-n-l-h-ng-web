
"""
delete.py

Xóa toàn bộ dữ liệu đầu ra của Pentest Auto.

- Xóa file JSONL.
- Xóa database SQLite.
- Xóa các file kết quả khác.
- Xóa thư mục con bên trong outputs.
- Giữ nguyên thư mục outputs.
"""

import os
import shutil

from config import OUTPUT_DIR


def clear_output():
    """Xóa toàn bộ nội dung trong OUTPUT_DIR."""

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    deleted_files = 0
    deleted_dirs = 0

    for name in os.listdir(OUTPUT_DIR):
        path = os.path.join(OUTPUT_DIR, name)

        try:
            if os.path.isfile(path) or os.path.islink(path):
                os.remove(path)
                deleted_files += 1

            elif os.path.isdir(path):
                shutil.rmtree(path)
                deleted_dirs += 1

        except OSError as exc:
            print(f"[ERROR] Không thể xóa {path}: {exc}")

    print("\n========== OUTPUT CLEANUP ==========")
    print(f"Thư mục: {OUTPUT_DIR}")
    print(f"File đã xóa: {deleted_files}")
    print(f"Thư mục đã xóa: {deleted_dirs}")
    print("[SUCCESS] Đã dọn dẹp OUTPUT_DIR.")


if __name__ == "__main__":
    confirm = input(
        "Bạn có chắc chắn muốn xóa toàn bộ dữ liệu trong outputs? (y/n): "
    ).strip().lower()

    if confirm == "y":
        clear_output()
    else:
        print("[CANCEL] Đã hủy thao tác.")
