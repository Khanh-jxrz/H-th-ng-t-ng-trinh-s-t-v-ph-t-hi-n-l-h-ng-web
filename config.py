"""
config.py
Cấu hình chung cho toàn bộ hệ thống Pentest Auto.
Các giá trị có thể ghi đè bằng biến môi trường, phục vụ chạy trên nhiều máy khác nhau.
"""
import os

# ---- Ollama (mô hình ngôn ngữ lớn chạy cục bộ) ----
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:3b")
OLLAMA_TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT", "60"))
OLLAMA_MAX_RETRIES = int(os.environ.get("OLLAMA_MAX_RETRIES", "3"))

# ---- Đường dẫn công cụ bên thứ ba ----
NMAP_PATH = os.environ.get("NMAP_PATH", "nmap")
NUCLEI_PATH = os.environ.get("NUCLEI_PATH", "nuclei")

# ---- Lưu trữ ----
OUTPUT_DIR = os.environ.get(
    "PENTEST_AUTO_OUTPUT",
    os.path.join(os.path.dirname(__file__), "outputs")
)
DB_PATH = os.path.join(OUTPUT_DIR, "assets.db")
