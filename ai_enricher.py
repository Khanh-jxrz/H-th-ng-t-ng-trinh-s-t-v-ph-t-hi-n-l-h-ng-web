
"""
ai_enricher.py

B4 - Phân tích và làm giàu dữ liệu bằng AI.

Nhiệm vụ:
1. Nhận thông tin dịch vụ từ Nmap.
2. Nhận kết quả quét bổ sung từ Nuclei (nếu có).
3. Nhận danh sách CVE ứng viên từ NVD Scanner.
4. Gửi dữ liệu cho Ollama để AI phân tích và lựa chọn CVE.
5. Chỉ cho phép AI lựa chọn CVE có trong dữ liệu NVD.
6. Giới hạn tối đa 5 CVE được lựa chọn.

NGUYÊN TẮC:
- AI không được tự tạo CVE ID.
- AI không được tự tạo CVSS, CWE hoặc mô tả CVE.
- Python kiểm tra CVE ID trước khi chấp nhận kết quả.
- Thông tin CVE chính thức lấy từ NVD.
- Nếu không có CVE phù hợp, trả về danh sách rỗng.
- Không coi CVE được lựa chọn là lỗ hổng đã xác minh.
"""

import json

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ai_common import call_ollama_json


# ==================================================
# CONFIGURATION
# ==================================================

MAX_SELECTED_CVES = 5


# ==================================================
# AI PROMPT
# ==================================================

SYSTEM_PROMPT = (
    "Bạn là chuyên gia phân tích bảo mật ứng dụng web. "
    "Nhiệm vụ của bạn là phân tích thông tin dịch vụ và lựa chọn "
    "các CVE phù hợp từ danh sách CVE được cung cấp bởi NVD. "

    "QUY TẮC BẮT BUỘC: "

    "1. Chỉ được lựa chọn CVE có trong danh sách NVD đầu vào. "

    "2. Tuyệt đối không tự tạo, suy đoán hoặc sửa đổi CVE ID. "

    "3. Không sử dụng kiến thức bên ngoài danh sách CVE được cung cấp "
    "để bổ sung CVE mới. "

    "4. Ưu tiên CVE có liên quan trực tiếp đến vendor, product "
    "và version của dịch vụ. "

    "5. Phân tích mức độ liên quan giữa mô tả CVE và chức năng "
    "của sản phẩm. "

    "6. Không lựa chọn CVE chỉ vì CVSS cao nếu sản phẩm "
    "hoặc phiên bản không phù hợp. "

    "7. Nếu không có CVE nào đủ căn cứ để lựa chọn, "
    "hãy trả về danh sách rỗng. "

    "8. Chỉ lựa chọn tối đa 5 CVE. "

    "9. Không khẳng định mục tiêu chắc chắn tồn tại lỗ hổng. "

    "CHỈ trả lời bằng một đối tượng JSON duy nhất. "
    "Không thêm văn bản giải thích bên ngoài JSON."
)


OUTPUT_SCHEMA_HINT = {
    "vendor": "string",
    "product": "string",
    "version": "string",
    "cve_suggestions": [
        {
            "cve_id": "CVE ID phải tồn tại trong danh sách NVD",
            "confidence": "high|medium|low",
            "reason": "Lý do lựa chọn ngắn gọn"
        }
    ],
    "notes": "Ghi chú về quá trình phân tích"
}


# ==================================================
# DATA MODEL
# ==================================================

@dataclass
class EnrichmentResult:

    host: str
    port: int

    vendor: str = ""
    product: str = ""
    version: str = ""

    cve_suggestions: List[dict] = field(
        default_factory=list
    )

    notes: str = ""

    raw: Optional[dict] = None


# ==================================================
# PROMPT BUILDER
# ==================================================

def build_prompt(
    service: dict,
    nuclei_findings: Optional[List[dict]] = None,
    nvd_results: Optional[dict] = None,
) -> str:
    """
    Xây dựng prompt cho AI.

    nvd_results là kết quả của NVD Scanner cho một dịch vụ.

    AI chỉ được lựa chọn CVE từ trường cves trong nvd_results.
    """

    parts = []

    # --------------------------------------------------
    # SERVICE INFORMATION
    # --------------------------------------------------

    parts.append(
        "THÔNG TIN DỊCH VỤ TỪ NMAP:"
    )

    parts.append(
        json.dumps(
            service,
            ensure_ascii=False,
            indent=2,
        )
    )

    # --------------------------------------------------
    # NUCLEI INFORMATION
    # --------------------------------------------------

    if nuclei_findings:

        parts.append(
            "KẾT QUẢ QUÉT BỔ SUNG TỪ NUCLEI:"
        )

        parts.append(
            json.dumps(
                nuclei_findings,
                ensure_ascii=False,
                indent=2,
            )
        )

    else:

        parts.append(
            "Không có kết quả bổ sung từ Nuclei."
        )

    # --------------------------------------------------
    # NVD INFORMATION
    # --------------------------------------------------

    if nvd_results:

        parts.append(
            "KẾT QUẢ TRA CỨU CVE TỪ NVD:"
        )

        parts.append(
            json.dumps(
                nvd_results,
                ensure_ascii=False,
                indent=2,
            )
        )

    else:

        parts.append(
            "Không có kết quả CVE từ NVD."
        )

    # --------------------------------------------------
    # STRICT VERSION FILTER
    # --------------------------------------------------

    if not nvd_results or not nvd_results.get(
        "strict_version_match",
        False,
    ):

        parts.append(
            "CẢNH BÁO: Không có CPE khớp chính xác "
            "với thông tin sản phẩm và phiên bản. "
            "Không được lựa chọn CVE."
        )

    # --------------------------------------------------
    # OUTPUT FORMAT
    # --------------------------------------------------

    parts.append(
        "YÊU CẦU PHÂN TÍCH:\n"
        "- Chỉ lựa chọn CVE có trong danh sách NVD.\n"
        "- Không tự tạo CVE ID.\n"
        "- Chỉ lựa chọn CVE liên quan đến sản phẩm và phiên bản.\n"
        "- Ưu tiên CVE có mức độ nghiêm trọng cao "
        "nếu thực sự phù hợp.\n"
        "- Tối đa 5 CVE.\n"
        "- Nếu không có CVE phù hợp, trả về [].\n"
        "- Không tự tạo thông tin CVSS hoặc CWE.\n"
    )

    parts.append(
        "CẤU TRÚC JSON ĐẦU RA:\n"
        + json.dumps(
            OUTPUT_SCHEMA_HINT,
            ensure_ascii=False,
            indent=2,
        )
    )

    return "\n\n".join(parts)


# ==================================================
# VALIDATE AI OUTPUT
# ==================================================

def validate_cve_suggestions(
    ai_suggestions: Any,
    nvd_cves: List[dict],
) -> List[dict]:
    """
    Kiểm tra kết quả CVE do AI lựa chọn.

    Nguyên tắc:
    - CVE ID phải tồn tại trong NVD.
    - Không chấp nhận CVE ID do AI tự tạo.
    - Không chấp nhận CVE trùng lặp.
    - Tối đa 5 CVE.
    - Thông tin chính thức được lấy từ NVD.
    """

    if not isinstance(ai_suggestions, list):
        return []

    # Tạo danh sách CVE hợp lệ từ NVD.
    nvd_lookup = {}

    for item in nvd_cves:

        if not isinstance(item, dict):
            continue

        cve_id = item.get("cve_id")

        if not isinstance(cve_id, str):
            continue

        cve_id = cve_id.strip().upper()

        if cve_id:
            nvd_lookup[cve_id] = item

    selected = []

    seen_ids = set()

    for suggestion in ai_suggestions:

        if not isinstance(suggestion, dict):
            continue

        cve_id = suggestion.get("cve_id")

        if not isinstance(cve_id, str):
            continue

        cve_id = cve_id.strip().upper()

        # Kiểm tra định dạng CVE ID cơ bản.
        if not cve_id.startswith("CVE-"):
            continue

        # Chặn CVE không tồn tại trong dữ liệu NVD đầu vào.
        if cve_id not in nvd_lookup:

            print(
                f"[AI Enricher] Loại CVE không có trong NVD: "
                f"{cve_id}"
            )

            continue

        # Loại CVE trùng lặp.
        if cve_id in seen_ids:
            continue

        nvd_item = nvd_lookup[cve_id]

        confidence = str(
            suggestion.get("confidence", "low")
        ).lower()

        if confidence not in ("high", "medium", "low"):
            confidence = "low"

        reason = suggestion.get("reason", "")

        if not isinstance(reason, str):
            reason = ""

        # Chỉ lấy dữ liệu CVE chính thức từ NVD.
        selected_item = {
            "cve_id": cve_id,

            "confidence": confidence,

            "reason": reason,

            "description": nvd_item.get(
                "description",
                ""
            ),

            "cvss_score": nvd_item.get(
                "cvss_score"
            ),

            "cvss_severity": nvd_item.get(
                "cvss_severity"
            ),

            "cvss_vector": nvd_item.get(
                "cvss_vector"
            ),

            "cvss_version": nvd_item.get(
                "cvss_version"
            ),

            "cwe": nvd_item.get(
                "cwe",
                []
            ),

            "published": nvd_item.get(
                "published"
            ),

            "last_modified": nvd_item.get(
                "last_modified"
            ),

            "nvd_url": nvd_item.get(
                "nvd_url"
            ),

            "cpe_name": nvd_item.get(
                "cpe_name"
            ),

            "source": "NVD",
        }

        selected.append(selected_item)

        seen_ids.add(cve_id)

        # Giới hạn tối đa 5 CVE.
        if len(selected) >= MAX_SELECTED_CVES:
            break

    return selected


# ==================================================
# ENRICH ONE SERVICE
# ==================================================

def enrich_service(
    service: dict,
    nuclei_findings: Optional[List[dict]] = None,
    nvd_results: Optional[dict] = None,
) -> EnrichmentResult:
    """
    Gọi Ollama để phân tích một dịch vụ.

    Luồng:
    1. Kiểm tra kết quả NVD.
    2. Nếu không có CPE khớp nghiêm ngặt thì không chọn CVE.
    3. Gửi thông tin dịch vụ và CVE NVD cho AI.
    4. Nhận danh sách CVE AI lựa chọn.
    5. Python xác thực CVE ID.
    6. Trả về tối đa 5 CVE hợp lệ.
    """

    result = EnrichmentResult(
        host=service.get("host", ""),
        port=service.get("port", 0),
    )

    # --------------------------------------------------
    # SERVICE NORMALIZATION
    # --------------------------------------------------

    result.vendor = (
        service.get("vendor")
        or ""
    )

    result.product = (
        service.get("product")
        or service.get("service")
        or ""
    )

    result.version = (
        service.get("version")
        or ""
    )

    # --------------------------------------------------
    # STRICT NVD CHECK
    # --------------------------------------------------

    if not isinstance(nvd_results, dict):

        result.notes = (
            "Không có dữ liệu NVD. "
            "Không thực hiện lựa chọn CVE."
        )

        result.raw = {
            "status": "nvd_data_missing",
            "cve_suggestions": [],
        }

        return result

    if not nvd_results.get("strict_version_match", False):

        result.notes = (
            "Không tìm được CPE khớp chính xác "
            "với sản phẩm và phiên bản. "
            "Không lựa chọn CVE."
        )

        result.raw = {
            "status": "strict_version_not_matched",
            "cve_suggestions": [],
        }

        return result

    nvd_cves = nvd_results.get("cves", [])

    if not isinstance(nvd_cves, list):
        nvd_cves = []

    if not nvd_cves:

        result.notes = (
            "NVD không trả về CVE ứng viên "
            "cho CPE đã xác định."
        )

        result.raw = {
            "status": "no_nvd_candidates",
            "cve_suggestions": [],
        }

        return result

    # --------------------------------------------------
    # BUILD PROMPT
    # --------------------------------------------------

    prompt = build_prompt(
        service=service,
        nuclei_findings=nuclei_findings,
        nvd_results=nvd_results,
    )

    # --------------------------------------------------
    # CALL OLLAMA
    # --------------------------------------------------

    parsed = call_ollama_json(
        prompt,
        system=SYSTEM_PROMPT,
    )

    if not isinstance(parsed, dict):

        result.notes = (
            "Không nhận được phản hồi JSON hợp lệ "
            "từ mô hình sau các lần thử lại."
        )

        result.raw = {
            "status": "ai_response_error",
            "cve_suggestions": [],
        }

        return result

    # --------------------------------------------------
    # READ AI NORMALIZATION
    # --------------------------------------------------

    ai_vendor = parsed.get("vendor", "")
    ai_product = parsed.get("product", "")
    ai_version = parsed.get("version", "")

    if isinstance(ai_vendor, str) and ai_vendor.strip():
        result.vendor = ai_vendor.strip()

    if isinstance(ai_product, str) and ai_product.strip():
        result.product = ai_product.strip()

    if isinstance(ai_version, str) and ai_version.strip():
        result.version = ai_version.strip()

    # --------------------------------------------------
    # VALIDATE CVE SELECTION
    # --------------------------------------------------

    ai_suggestions = parsed.get(
        "cve_suggestions",
        [],
    )

    selected_cves = validate_cve_suggestions(
        ai_suggestions=ai_suggestions,
        nvd_cves=nvd_cves,
    )

    result.cve_suggestions = selected_cves

    notes = parsed.get("notes", "")

    if isinstance(notes, str):
        result.notes = notes

    # --------------------------------------------------
    # SAVE RAW RESULT
    # --------------------------------------------------

    result.raw = {
        "status": "success",
        "ai_response": parsed,
        "nvd_candidate_count": len(nvd_cves),
        "selected_cve_count": len(selected_cves),
        "cve_suggestions": selected_cves,
    }

    print(
        f"[AI Enricher] {result.host}:{result.port} "
        f"| NVD candidates: {len(nvd_cves)} "
        f"| Selected: {len(selected_cves)}"
    )

    return result


# ==================================================
# TEST
# ==================================================

if __name__ == "__main__":

    sample_service = {
        "host": "203.0.113.100",
        "port": 8081,
        "protocol": "tcp",
        "state": "open",
        "service": "http",
        "product": "Apache httpd",
        "version": "2.4.49",
        "banner": "Apache/2.4.49 (Unix)",
    }

    # Dữ liệu NVD giả lập để kiểm tra cấu trúc.
    # Khi chạy pipeline thật, dữ liệu này được lấy từ NVD Scanner.
    sample_nvd_results = {
        "host": "203.0.113.100",
        "port": 8081,
        "product": "Apache httpd",
        "version": "2.4.49",
        "cpe_name": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        "strict_version_match": True,
        "status": "cves_found",
        "cves": [],
    }

    result = enrich_service(
        service=sample_service,
        nvd_results=sample_nvd_results,
    )

    print(
        json.dumps(
            result.__dict__,
            ensure_ascii=False,
            indent=2,
        )
    )
