"""
nmap_runner.py (B2 - Quét cổng và nhận diện dịch vụ)
Gọi Nmap để quét các cổng mạng, nhận diện dịch vụ/phiên bản và thu thập banner,
chuẩn hóa kết quả thành định dạng JSON thống nhất.

Thành phần này KHÔNG sử dụng AI và KHÔNG chỉnh sửa mã nguồn Nmap, chỉ đóng vai trò
wrapper điều phối và chuẩn hóa dữ liệu đầu vào cho các bước sau.
"""
import os
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from typing import List, Optional


@dataclass
class ServiceInfo:
    host: str
    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str
    banner: str


def run_nmap(target: str, ports: Optional[str] = None, out_dir: str = ".") -> str:
    """
    Chạy Nmap với:
    - -sV: nhận diện dịch vụ và phiên bản.
    - -sC: chạy các script mặc định (bao gồm banner, http-server-header...).
    - -p <ports>: giới hạn dải cổng quét nếu được chỉ định. Nên dùng để tránh
      quét trúng các cổng dịch vụ hệ điều hành không liên quan tới lab, ví dụ
      ports="8080-8081". Không truyền thì dùng mặc định của Nmap (top 1000
      cổng phổ biến).
    - -oX: xuất kết quả dưới định dạng XML.

    Trả về đường dẫn tới file XML kết quả.
    """
    safe_name = target.replace(".", "_").replace(":", "_").replace("/", "_")
    xml_path = os.path.join(out_dir, f"nmap_{safe_name}.xml")

    # NMAP_PATH cho phép trỏ tới đường dẫn Nmap khác qua biến môi trường,
    # mặc định dùng "nmap" (đã có sẵn trong PATH sau khi cài trên Windows).
    nmap_path = os.environ.get("NMAP_PATH", "nmap")
    cmd = [nmap_path, "-sV", "-sC"]
    if ports:
        cmd += ["-p", ports]
    cmd += ["-oX", xml_path, target]

    subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=600)
    return xml_path


def parse_nmap_xml(xml_path: str) -> List[ServiceInfo]:
    """Phân tích file XML đầu ra của Nmap, trả về danh sách dịch vụ đã chuẩn hóa."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    results: List[ServiceInfo] = []

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        host_ip = addr_el.get("addr") if addr_el is not None else "unknown"

        ports_el = host_el.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            service_el = port_el.find("service")
            service = service_el.get("name", "") if service_el is not None else ""
            product = service_el.get("product", "") if service_el is not None else ""
            version = service_el.get("version", "") if service_el is not None else ""

            banner = ""
            for script_el in port_el.findall("script"):
                script_id = script_el.get("id", "")
                if script_id in ("banner", "http-server-header"):
                    banner = script_el.get("output", "")
                    break

            results.append(ServiceInfo(
                host=host_ip,
                port=int(port_el.get("portid")),
                protocol=port_el.get("protocol", "tcp"),
                state="open",
                service=service,
                product=product,
                version=version,
                banner=banner,
            ))
    return results


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "203.0.113.100"
    xml_path = run_nmap(target)
    services = parse_nmap_xml(xml_path)
    print(json.dumps([asdict(s) for s in services], ensure_ascii=False, indent=2))