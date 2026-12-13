"""
nuclei_runner.py (B3 - Quét lỗ hổng bằng Nuclei)
Gọi Nuclei để kiểm tra bảo mật bằng các template có sẵn, chuẩn hóa kết quả
thành danh sách đối tượng Python. Module này KHÔNG sử dụng AI.
"""
import json
import os
import subprocess
from dataclasses import asdict, dataclass
from typing import List


@dataclass
class NucleiFinding:
    scan_url: str
    target: str
    template_id: str
    name: str
    severity: str
    matched_at: str
    description: str
    matcher_name: str
    type: str


def run_nuclei(target_url: str) -> List[NucleiFinding]:
    """Chạy Nuclei (giới hạn protocol http) và phân tích kết quả JSON Lines."""
    nuclei_path = os.environ.get("NUCLEI_PATH", "nuclei")
    cmd = [nuclei_path, "-u", target_url, "-pt", "http", "-jsonl", "-silent"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    except FileNotFoundError:
        raise RuntimeError("Không tìm thấy Nuclei. Hãy kiểm tra NUCLEI_PATH.")
    except subprocess.TimeoutExpired:
        raise RuntimeError("Nuclei đã vượt quá thời gian quét cho phép.")

    if proc.returncode != 0:
        raise RuntimeError(f"Nuclei thất bại: {proc.stderr.strip()}")

    findings: List[NucleiFinding] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue

        info = raw.get("info") or {}
        findings.append(NucleiFinding(
            scan_url=target_url,
            target=raw.get("host", target_url),
            template_id=raw.get("template-id", ""),
            name=info.get("name", ""),
            severity=info.get("severity", ""),
            matched_at=raw.get("matched-at", ""),
            description=info.get("description", ""),
            matcher_name=raw.get("matcher-name", ""),
            type=raw.get("type", ""),
        ))
    return findings


if __name__ == "__main__":
    import sys

    url = sys.argv[1] if len(sys.argv) > 1 else "http://203.0.113.100:8081"
    results = run_nuclei(url)
    print(json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2))