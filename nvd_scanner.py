
"""
nvd_scanner.py

B4.2 - Tra cứu lỗ hổng từ NVD API 2.0.

Luồng:
1. Nhận thông tin dịch vụ từ Nmap.
2. Chuẩn hóa tên sản phẩm và phiên bản.
3. Tìm CPE thông qua NVD CPE API.
4. Kiểm tra vendor, product và version.
5. Truy vấn CVE thông qua NVD CVE API.
6. Chuẩn hóa kết quả để lưu vào SQLite và JSONL.

Module hoạt động độc lập với AI Enricher.

Lưu ý:
- NVD Scanner thu thập danh sách CVE ứng viên.
- AI Enricher sẽ lựa chọn tối đa 5 CVE phù hợp.
- strict_version_match chỉ thể hiện CPE khớp chính xác
  với thông tin sản phẩm/phiên bản đã nhận diện.
- Không đồng nghĩa với việc xác nhận mục tiêu thực sự
  tồn tại lỗ hổng hoặc có thể khai thác.
"""

import os
import re
import time
import requests

from typing import Any, Dict, List, Optional, Tuple


# ==================================================
# CONFIGURATION
# ==================================================

NVD_CPE_API = (
    "https://services.nvd.nist.gov/rest/json/cpes/2.0"
)

NVD_CVE_API = (
    "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

NVD_API_KEY = os.environ.get(
    "NVD_API_KEY",
    ""
).strip()

REQUEST_DELAY = float(
    os.environ.get(
        "NVD_REQUEST_DELAY",
        "6.0" if not NVD_API_KEY else "0.7"
    )
)

REQUEST_TIMEOUT = int(
    os.environ.get("NVD_TIMEOUT", "30")
)

CPE_RESULTS_PER_PAGE = 100
CPE_MAX_RESULTS = 1000

CVE_RESULTS_PER_PAGE = 2000


# ==================================================
# NORMALIZATION
# ==================================================

def normalize_text(value: str) -> str:
    """
    Chuẩn hóa chuỗi để so sánh.

    Ví dụ:
    Apache HTTP Server -> apachehttpserver
    OpenSSH            -> openssh
    """

    return re.sub(
        r"[^a-z0-9]",
        "",
        (value or "").lower()
    )


def extract_upstream_version(version: str) -> str:
    """
    Tách phiên bản upstream từ banner Nmap.

    Ví dụ:
    8.9p1 Ubuntu 3ubuntu0.18 -> 8.9p1
    2.4.25 Debian            -> 2.4.25
    2.4.49                   -> 2.4.49

    Lưu ý:
    Đây chỉ là phiên bản upstream trích xuất từ banner.
    Không đại diện cho phiên bản package đã được vá
    bởi nhà phân phối Linux.
    """

    match = re.search(
        r"\d+(?:\.\d+)+(?:p\d+)?",
        version or "",
        re.IGNORECASE,
    )

    if match:
        return match.group(0)

    return (version or "").strip()


def normalize_product(
    product: str
) -> Tuple[str, List[str], List[str]]:
    """
    Xác định các từ khóa và tên sản phẩm dùng để tìm CPE.

    Trả về:
    - Vendor gợi ý.
    - Danh sách keyword tìm kiếm.
    - Danh sách product name có thể chấp nhận.
    """

    value = normalize_text(product)

    if "apache" in value:
        return (
            "apache",
            [
                "Apache HTTP Server",
                "Apache",
                "httpd",
            ],
            [
                "http_server",
                "apache_http_server",
            ],
        )

    if "openssh" in value:
        return (
            "openbsd",
            [
                "OpenSSH",
                "Open SSH",
            ],
            [
                "openssh",
            ],
        )

    return (
        "",
        [product],
        [normalize_text(product)],
    )


# ==================================================
# NVD DATA PARSING
# ==================================================

def extract_description(
    cve: Dict[str, Any]
) -> str:
    """Lấy mô tả tiếng Anh của CVE."""

    descriptions = cve.get("descriptions", [])

    for item in descriptions:
        if item.get("lang") == "en":
            return item.get("value", "")

    if descriptions:
        return descriptions[0].get("value", "")

    return ""


def extract_cvss(
    cve: Dict[str, Any]
) -> Dict[str, Any]:
    """Lấy thông tin CVSS."""

    metrics = cve.get("metrics", {})

    metric_names = (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    )

    for metric_name in metric_names:

        metric_list = metrics.get(metric_name, [])

        if not metric_list:
            continue

        metric = metric_list[0]
        cvss_data = metric.get("cvssData", {})

        return {
            "score": cvss_data.get("baseScore"),
            "severity": (
                cvss_data.get("baseSeverity")
                or metric.get("baseSeverity")
            ),
            "vector": cvss_data.get("vectorString"),
            "version": cvss_data.get("version"),
        }

    return {
        "score": None,
        "severity": None,
        "vector": None,
        "version": None,
    }


def extract_cwe(
    cve: Dict[str, Any]
) -> List[str]:
    """Lấy danh sách CWE."""

    result = []

    for weakness in cve.get("weaknesses", []):

        for description in weakness.get("description", []):

            value = description.get("value", "")

            if value.startswith("CWE-"):
                result.append(value)

    return sorted(set(result))


# ==================================================
# NVD SCANNER
# ==================================================

class NVDScanner:
    """Client truy vấn NVD API 2.0."""

    def __init__(self):

        self.session = requests.Session()

        self.session.headers.update({
            "User-Agent": "PentestAuto/1.0",
            "Accept": "application/json",
        })

        if NVD_API_KEY:
            self.session.headers["apiKey"] = NVD_API_KEY

        self.last_request_time = 0.0

    # --------------------------------------------------
    # HTTP REQUEST
    # --------------------------------------------------

    def _get(
        self,
        url: str,
        params: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Gửi GET request tới NVD API."""

        elapsed = time.time() - self.last_request_time

        if elapsed < REQUEST_DELAY:
            time.sleep(REQUEST_DELAY - elapsed)

        response = self.session.get(
            url,
            params=params,
            timeout=REQUEST_TIMEOUT,
        )

        self.last_request_time = time.time()

        if response.status_code == 403:
            raise RuntimeError(
                "NVD trả về HTTP 403. "
                "Kiểm tra API key hoặc quyền truy cập."
            )

        if response.status_code == 429:
            raise RuntimeError(
                "NVD rate limit HTTP 429. "
                "Hãy tăng NVD_REQUEST_DELAY."
            )

        response.raise_for_status()

        return response.json()

    # --------------------------------------------------
    # CPE SEARCH
    # --------------------------------------------------

    def find_cpe(
        self,
        product: str,
        version: str,
        vendor: str = "",
    ) -> Optional[str]:
        """
        Tìm CPE từ NVD.

        Yêu cầu:
        - Product phải phù hợp.
        - Version phải khớp chính xác.
        - Vendor phải phù hợp nếu có thông tin.

        Nếu có nhiều CPE phù hợp, không tự chọn ngẫu nhiên.
        """

        if not product or not version:
            return None

        vendor_hint, keywords, product_aliases = (
            normalize_product(product)
        )

        wanted_version = normalize_text(
            extract_upstream_version(version)
        )

        wanted_products = {
            normalize_text(item)
            for item in product_aliases
        }

        wanted_products.add(
            normalize_text(product)
        )

        wanted_vendor = normalize_text(
            vendor or vendor_hint
        )

        candidates = []

        # Thử từng keyword.
        for keyword in keywords:

            start_index = 0

            while start_index < CPE_MAX_RESULTS:

                params = {
                    "keywordSearch": keyword,
                    "resultsPerPage": CPE_RESULTS_PER_PAGE,
                    "startIndex": start_index,
                }

                data = self._get(
                    NVD_CPE_API,
                    params,
                )

                products = data.get("products", [])

                total_results = data.get(
                    "totalResults",
                    0,
                )

                for item in products:

                    cpe_data = item.get("cpe", {})

                    cpe_name = cpe_data.get(
                        "cpeName",
                        "",
                    )

                    if not cpe_name:
                        continue

                    if cpe_data.get("deprecated", False):
                        continue

                    parts = cpe_name.split(":")

                    if len(parts) != 13:
                        continue

                    cpe_vendor = normalize_text(parts[3])
                    cpe_product = normalize_text(parts[4])
                    cpe_version = normalize_text(parts[5])

                    # So sánh phiên bản chính xác.
                    if cpe_version != wanted_version:
                        continue

                    # So sánh tên sản phẩm.
                    if cpe_product not in wanted_products:
                        continue

                    # So sánh vendor nếu có.
                    if (
                        wanted_vendor
                        and cpe_vendor != wanted_vendor
                    ):
                        continue

                    candidates.append(cpe_name)

                if not products:
                    break

                start_index += len(products)

                if start_index >= total_results:
                    break

        # Loại bỏ CPE trùng lặp.
        candidates = list(dict.fromkeys(candidates))

        if not candidates:
            return None

        # Không tự chọn nếu có nhiều CPE phù hợp.
        if len(candidates) > 1:

            print(
                f"[NVD] Có {len(candidates)} CPE phù hợp "
                f"với {product} {version}."
            )

            for candidate in candidates[:5]:
                print(f"       {candidate}")

            print(
                "[NVD] Không tự chọn CPE vì có nhiều kết quả."
            )

            return None

        return candidates[0]

    # --------------------------------------------------
    # CVE SEARCH
    # --------------------------------------------------

    def find_cves(
        self,
        cpe_name: str,
    ) -> List[Dict[str, Any]]:
        """
        Truy vấn CVE theo CPE cụ thể.

        Chỉ lấy CVE mà NVD đánh dấu CPE này là vulnerable.

        Tự động phân trang để lấy đầy đủ kết quả.
        Không giới hạn số lượng CVE ở bước này.
        """

        if not cpe_name:
            return []

        results = []

        start_index = 0

        while True:

            params = {
                "cpeName": cpe_name,
                "isVulnerable": "",
                "resultsPerPage": CVE_RESULTS_PER_PAGE,
                "startIndex": start_index,
            }

            data = self._get(
                NVD_CVE_API,
                params,
            )

            vulnerabilities = data.get(
                "vulnerabilities",
                [],
            )

            total_results = data.get(
                "totalResults",
                0,
            )

            if not vulnerabilities:
                break

            for item in vulnerabilities:

                cve = item.get("cve", {})

                cve_id = cve.get("id")

                if not cve_id:
                    continue

                # Loại bỏ CVE đã bị REJECT.
                if (
                    cve.get("vulnStatus", "").lower()
                    == "rejected"
                ):
                    continue

                cvss = extract_cvss(cve)

                results.append({
                    "cve_id": cve_id,
                    "description": extract_description(cve),
                    "cvss_score": cvss["score"],
                    "cvss_severity": cvss["severity"],
                    "cvss_vector": cvss["vector"],
                    "cvss_version": cvss["version"],
                    "cwe": extract_cwe(cve),
                    "published": cve.get("published"),
                    "last_modified": cve.get("lastModified"),
                    "nvd_url": (
                        f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                    ),
                    "cpe_name": cpe_name,
                    "version_match": "nvd_cpe_vulnerable_match",
                    "source": "NVD",
                })

            start_index += len(vulnerabilities)

            if start_index >= total_results:
                break

        # Loại bỏ CVE trùng lặp.
        unique_results = {}

        for item in results:
            unique_results[item["cve_id"]] = item

        return list(unique_results.values())

    # --------------------------------------------------
    # SCAN ONE SERVICE
    # --------------------------------------------------

    def scan_service(
        self,
        service: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Tra cứu NVD cho một dịch vụ Nmap."""

        host = service.get("host", "")
        port = service.get("port")

        product = (
            service.get("product")
            or service.get("service")
            or ""
        )

        original_version = service.get("version") or ""

        version = extract_upstream_version(
            original_version
        )

        vendor = service.get("vendor") or ""

        result = {
            "host": host,
            "port": port,
            "service": service.get("service", ""),
            "product": product,
            "version": version,
            "original_version": original_version,
            "vendor": vendor,
            "cpe_name": None,
            "status": "",
            "cve_count": 0,
            "cves": [],
            "source": "NVD",
            "error": None,
            "filter_mode": "strict_version",
            "strict_version_match": False,
            "candidate_source": "NVD",
        }

        # Không đủ thông tin để xác định sản phẩm/phiên bản.
        if not product.strip() or not version.strip():

            result["status"] = "insufficient_service_info"

            return result

        try:

            # Bước 1: Tìm CPE.
            cpe_name = self.find_cpe(
                product=product,
                version=version,
                vendor=vendor,
            )

            if not cpe_name:

                result["status"] = "cpe_not_found"

                return result

            result["cpe_name"] = cpe_name

            # CPE đã khớp chính xác product/vendor/version.
            # Đây không phải bằng chứng xác nhận target vulnerable.
            result["strict_version_match"] = True

            # Bước 2: Truy vấn CVE theo CPE.
            cves = self.find_cves(cpe_name)

            result["cves"] = cves
            result["cve_count"] = len(cves)

            result["status"] = (
                "cves_found"
                if cves
                else "no_cves_found"
            )

            return result

        except Exception as exc:

            result["status"] = "error"
            result["error"] = str(exc)

            return result

    # --------------------------------------------------
    # CLOSE
    # --------------------------------------------------

    def close(self):
        """Đóng HTTP session."""

        self.session.close()


# ==================================================
# SCAN SERVICE LIST
# ==================================================

def scan_services(
    services: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Quét NVD cho toàn bộ danh sách dịch vụ Nmap.

    Trả về danh sách kết quả dạng dictionary.
    """

    scanner = NVDScanner()

    results = []

    try:

        for index, service in enumerate(
            services,
            start=1,
        ):

            print(
                f"[NVD] ({index}/{len(services)}) "
                f"{service.get('host')}:{service.get('port')} "
                f"- {service.get('product')} "
                f"{service.get('version')}"
            )

            result = scanner.scan_service(service)

            results.append(result)

            print(
                f"[NVD] Status: {result['status']} "
                f"| CVE: {result['cve_count']}"
            )

            if result.get("cpe_name"):

                print(
                    f"[NVD] CPE: {result['cpe_name']}"
                )

            if result.get("error"):

                print(
                    f"[NVD] Error: {result['error']}"
                )

    finally:

        scanner.close()

    return results
