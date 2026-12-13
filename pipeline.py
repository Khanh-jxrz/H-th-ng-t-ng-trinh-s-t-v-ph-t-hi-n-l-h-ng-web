
"""
pipeline.py

Điều phối toàn bộ Pentest Auto:

B2: Nmap
B3: Nuclei
B4.2: NVD Scanner - chỉ tra cứu CVE cổng 8081
B4: AI Enricher - phân tích CVE từ dữ liệu NVD
B5: AI Probe
B6: Normalize và lưu trữ

Luồng CVE:
1. Nmap phát hiện dịch vụ.
2. NVD Scanner tìm CPE và thu thập CVE.
3. AI Enricher nhận danh sách CVE từ NVD.
4. AI lựa chọn tối đa 5 CVE phù hợp.
5. Python xác thực CVE ID được AI lựa chọn.
6. Lưu dữ liệu NVD gốc và kết quả AI riêng biệt.
"""

import json
import os

from dataclasses import asdict
from typing import List, Optional
from urllib.parse import urlparse

from ai_common import STATS
from ai_enricher import enrich_service
from ai_probe import dvwa_login, probe_endpoint_list

from config import OUTPUT_DIR

from nmap_runner import parse_nmap_xml, run_nmap
from nuclei_runner import run_nuclei
from nvd_scanner import scan_services

from normalizer import normalize_all

from storage import (
    append_jsonl,
    get_conn,
    init_db,
    save_enrichment,
    save_finding,
    save_probe_result,
    save_service,
    save_nvd_scan,
)


HTTP_SERVICE_HINTS = ("http", "https")

# Chỉ phân tích và tra cứu CVE trên cổng này.
CVE_TARGET_PORT = 8081


# ==================================================
# HELPER FUNCTIONS
# ==================================================

def build_http_urls(
    domain: str,
    services,
) -> List[str]:
    """Dựng URL từ domain và các cổng HTTP/HTTPS."""

    urls = []

    for svc in services:

        name = (svc.service or "").lower()

        if any(
            hint in name
            for hint in HTTP_SERVICE_HINTS
        ):

            scheme = (
                "https"
                if "https" in name or svc.port in (443, 8443)
                else "http"
            )

            url = f"{scheme}://{domain}:{svc.port}"

            if url not in urls:
                urls.append(url)

    return urls


def load_endpoints(
    endpoints_path: Optional[str],
    domain: str,
) -> List[dict]:
    """Đọc danh sách endpoint từ file JSON."""

    if not endpoints_path:
        return []

    if not os.path.exists(endpoints_path):

        raise FileNotFoundError(
            f"Không tìm thấy file endpoints: {endpoints_path}"
        )

    with open(
        endpoints_path,
        "r",
        encoding="utf-8",
    ) as f:

        raw_list = json.load(f)

    if not isinstance(raw_list, list):

        raise ValueError(
            "File endpoints phải chứa một JSON array."
        )

    endpoints = []

    for index, raw in enumerate(raw_list):

        if not isinstance(raw, dict):

            raise ValueError(
                f"Endpoint thứ {index + 1} không phải object."
            )

        if "port" not in raw or "parameter" not in raw:

            raise ValueError(
                f"Endpoint thứ {index + 1} thiếu port hoặc parameter."
            )

        port = int(raw["port"])

        if not 1 <= port <= 65535:

            raise ValueError(
                f"Port không hợp lệ tại endpoint thứ {index + 1}."
            )

        path = raw.get("path", "/")

        if not isinstance(path, str):

            raise ValueError(
                f"Path không hợp lệ tại endpoint thứ {index + 1}."
            )

        if not path.startswith("/"):
            path = "/" + path

        scheme = raw.get("scheme", "http")

        if scheme not in ("http", "https"):

            raise ValueError(
                f"Scheme không hợp lệ tại endpoint thứ {index + 1}."
            )

        base_url = f"{scheme}://{domain}:{port}"

        endpoints.append({
            "url": f"{base_url}{path}",
            "parameter": raw["parameter"],
            "method": raw.get("method", "GET"),
            "extra_params": raw.get("extra_params"),
            "context_note": raw.get("context_note", ""),
            "dvwa_login": bool(raw.get("dvwa_login", False)),
            "dvwa_base": base_url,
        })

    return endpoints


def nuclei_matches_service(
    nuclei_record: dict,
    domain: str,
    service,
) -> bool:
    """Ghép Nuclei finding với dịch vụ theo host và port."""

    target = (
        nuclei_record.get("scan_url")
        or nuclei_record.get("target")
        or nuclei_record.get("matched_at")
        or ""
    )

    try:

        parsed = urlparse(target)

        target_host = (parsed.hostname or "").lower()
        target_port = parsed.port

        if target_port is None:

            target_port = (
                443 if parsed.scheme == "https" else 80
            )

        expected_hosts = {
            str(domain).lower(),
            str(service.host).lower(),
        }

        return (
            target_port == service.port
            and target_host in expected_hosts
        )

    except (ValueError, TypeError):

        return False


def get_nvd_result_for_service(
    nvd_records: List[dict],
    service,
) -> Optional[dict]:
    """
    Tìm kết quả NVD tương ứng với một dịch vụ.

    Ghép theo host và port để tránh truyền nhầm
    kết quả CVE giữa các dịch vụ.
    """

    for record in nvd_records:

        if (
            str(record.get("host", "")).lower()
            == str(service.host).lower()
            and record.get("port") == service.port
        ):

            return record

    return None


# ==================================================
# MAIN PIPELINE
# ==================================================

def run_pipeline(
    domain: str,
    nmap_ports: Optional[str] = None,
    endpoints_path: Optional[str] = None,
) -> None:
    """Chạy toàn bộ pipeline cho một domain."""

    if not domain or not domain.strip():

        raise ValueError(
            "Domain không được để trống."
        )

    domain = domain.strip()

    os.makedirs(
        OUTPUT_DIR,
        exist_ok=True,
    )

    init_db()

    # ==================================================
    # B2: NMAP
    # ==================================================

    print(f"\n[B2] Đang quét {domain} ...")

    xml_path = run_nmap(
        domain,
        ports=nmap_ports,
        out_dir=OUTPUT_DIR,
    )

    services = parse_nmap_xml(xml_path)

    service_records = [
        asdict(service)
        for service in services
    ]

    append_jsonl(
        os.path.join(
            OUTPUT_DIR,
            "b2_services.jsonl",
        ),
        service_records,
    )

    print(
        f"[B2] Phát hiện {len(services)} dịch vụ."
    )

    # --------------------------------------------------
    # Chọn dịch vụ cổng 8081 cho B4 và B4.2.
    # --------------------------------------------------

    cve_target_services = [
        service
        for service in services
        if service.port == CVE_TARGET_PORT
    ]

    print(
        f"[INFO] Có {len(cve_target_services)} dịch vụ "
        f"được chọn để phân tích CVE tại cổng "
        f"{CVE_TARGET_PORT}."
    )

    # ==================================================
    # B3: NUCLEI
    # ==================================================

    http_urls = build_http_urls(
        domain,
        services,
    )

    print(
        f"\n[B3] Phát hiện {len(http_urls)} dịch vụ HTTP/HTTPS."
    )

    all_nuclei = []

    for url in http_urls:

        print(
            f"[B3] Đang quét {url} ..."
        )

        try:

            results = run_nuclei(url)

            all_nuclei.extend(
                asdict(item)
                for item in results
            )

        except Exception as exc:

            print(
                f"[B3] Lỗi khi quét {url}: {exc}"
            )

            all_nuclei.append({
                "scan_url": url,
                "target": url,
                "error": str(exc),
                "source": "nuclei",
            })

    append_jsonl(
        os.path.join(
            OUTPUT_DIR,
            "b3_nuclei.jsonl",
        ),
        all_nuclei,
    )

    nuclei_findings = [
        item
        for item in all_nuclei
        if item.get("template_id")
    ]

    print(
        f"[B3] Có {len(nuclei_findings)} template match."
    )

    # ==================================================
    # B4.2: NVD API SCANNER
    # Chạy trước AI Enricher để cung cấp dữ liệu CVE.
    # Chỉ tra cứu cổng 8081.
    # ==================================================

    print(
        f"\n[B4.2] NVD Scanner đang tra cứu cổng "
        f"{CVE_TARGET_PORT} ..."
    )

    nvd_service_records = [
        asdict(service)
        for service in cve_target_services
    ]

    nvd_records = scan_services(
        nvd_service_records
    )

    # Lưu toàn bộ kết quả NVD.
    # Không giới hạn 5 CVE ở bước này.

    with get_conn() as conn:

        for nvd_record in nvd_records:

            save_nvd_scan(
                conn,
                nvd_record,
            )

    append_jsonl(
        os.path.join(
            OUTPUT_DIR,
            "b4_nvd_results.jsonl",
        ),
        nvd_records,
    )

    total_nvd_cves = sum(
        record.get("cve_count", 0)
        for record in nvd_records
    )

    print(
        f"[B4.2] Đã tra cứu {len(nvd_records)} dịch vụ."
    )

    print(
        f"[B4.2] Tổng số CVE từ NVD: {total_nvd_cves}"
    )

    # ==================================================
    # B4: AI ENRICHER
    # Nhận danh sách CVE thực tế từ NVD.
    # Chỉ phân tích cổng 8081.
    # ==================================================

    enrichment_records = []

    print(
        f"\n[B4] AI Enricher đang phân tích cổng "
        f"{CVE_TARGET_PORT} ..."
    )

    with get_conn() as conn:

        # Lưu toàn bộ dịch vụ Nmap.
        for svc in services:

            service_data = asdict(svc)

            save_service(
                conn,
                service_data,
            )

        # Chỉ gọi AI Enricher với dịch vụ cổng 8081.
        for svc in cve_target_services:

            service_data = asdict(svc)

            # Tìm dữ liệu NVD tương ứng với dịch vụ.
            nvd_result = get_nvd_result_for_service(
                nvd_records,
                svc,
            )

            # Tìm Nuclei findings tương ứng.
            related_nuclei = [
                item
                for item in nuclei_findings
                if nuclei_matches_service(
                    item,
                    domain,
                    svc,
                )
            ]

            print(
                f"[AI Enricher] Đang phân tích "
                f"{svc.host}:{svc.port} - "
                f"{svc.product} {svc.version}"
            )

            if nvd_result is None:

                print(
                    "[AI Enricher] Không tìm thấy kết quả NVD "
                    "tương ứng. Không lựa chọn CVE."
                )

            # Truyền dữ liệu NVD vào AI Enricher.
            enrichment = enrich_service(
                service=service_data,
                nuclei_findings=related_nuclei,
                nvd_results=nvd_result,
            )

            enrichment_data = asdict(
                enrichment
            )

            save_enrichment(
                conn,
                svc.host,
                svc.port,
                enrichment_data,
            )

            enrichment_records.append(
                enrichment_data
            )

    append_jsonl(
        os.path.join(
            OUTPUT_DIR,
            "b4_enrichment.jsonl",
        ),
        enrichment_records,
    )

    total_selected_cves = sum(
        len(record.get("cve_suggestions", []))
        for record in enrichment_records
    )

    print(
        f"[B4] Đã xử lý {len(enrichment_records)} dịch vụ."
    )

    print(
        f"[B4] Tổng số CVE được AI lựa chọn: "
        f"{total_selected_cves}"
    )

    # ==================================================
    # B5: AI PROBE
    # ==================================================

    endpoints = load_endpoints(
        endpoints_path,
        domain,
    )

    probe_results = []

    sessions_cache = {}

    print(
        f"\n[B5] Có {len(endpoints)} endpoint cần kiểm thử."
    )

    try:

        for endpoint_config in endpoints:

            ep = dict(endpoint_config)

            use_dvwa_login = ep.pop(
                "dvwa_login",
                False,
            )

            dvwa_base = ep.pop(
                "dvwa_base",
                None,
            )

            session = None

            if use_dvwa_login:

                if not dvwa_base:

                    raise ValueError(
                        "Endpoint yêu cầu DVWA login "
                        "nhưng thiếu dvwa_base."
                    )

                if dvwa_base not in sessions_cache:

                    print(
                        f"[B5] Đăng nhập DVWA tại "
                        f"{dvwa_base} ..."
                    )

                    sessions_cache[dvwa_base] = dvwa_login(
                        dvwa_base
                    )

                session = sessions_cache[dvwa_base]

            print(
                f"[B5] Kiểm thử {ep['url']} "
                f"(parameter={ep['parameter']}) ..."
            )

            results = probe_endpoint_list(
                [ep],
                session=session,
            )

            if results:

                probe_results.append(
                    results[0]
                )

    finally:

        for session in sessions_cache.values():

            try:
                session.close()

            except Exception:
                pass

    probe_records = [
        asdict(result)
        for result in probe_results
    ]

    # Lưu kết quả B5.
    with get_conn() as conn:

        for result, result_data in zip(
            probe_results,
            probe_records,
        ):

            save_probe_result(
                conn=conn,
                endpoint=result.endpoint,
                parameter=result.parameter,
                payload=result.payload,
                http_status=result.test_status,
                verdict=result.verdict,
                reason=result.reason,
                raw_result=result_data,
            )

    append_jsonl(
        os.path.join(
            OUTPUT_DIR,
            "b5_probe_results.jsonl",
        ),
        probe_records,
    )

    print(
        f"[B5] Đã xử lý {len(probe_results)} endpoint."
    )

    # ==================================================
    # B6: NORMALIZE VÀ LƯU FINDINGS
    # ==================================================

    print(
        "\n[B6] Đang chuẩn hóa kết quả ..."
    )

    findings = normalize_all(
        nuclei_records=nuclei_findings,
        enrichment_records=enrichment_records,
        probe_records=probe_records,
    )

    finding_records = [
        finding.to_dict()
        for finding in findings
    ]

    with get_conn() as conn:

        for finding in finding_records:

            save_finding(
                conn,
                finding,
            )

    append_jsonl(
        os.path.join(
            OUTPUT_DIR,
            "findings.jsonl",
        ),
        finding_records,
    )

    # ==================================================
    # TỔNG KẾT
    # ==================================================

    status_counts = {}

    for finding in finding_records:

        status = finding["status"]

        status_counts[status] = (
            status_counts.get(status, 0) + 1
        )

    print(
        "\n========== PIPELINE SUMMARY =========="
    )

    print(f"Domain: {domain}")

    print(
        f"Dịch vụ Nmap: {len(services)}"
    )

    print(
        f"Nuclei template matches: {len(nuclei_findings)}"
    )

    print(
        f"AI Enrichment records: {len(enrichment_records)}"
    )

    print(
        f"NVD services scanned: {len(nvd_records)}"
    )

    print(
        f"NVD CVE results: {total_nvd_cves}"
    )

    print(
        f"AI selected CVEs: {total_selected_cves}"
    )

    print(
        f"AI Probe endpoints: {len(probe_results)}"
    )

    print(
        f"Total normalized findings: {len(findings)}"
    )

    print("\nFinding status:")

    for status, count in status_counts.items():

        print(
            f"  {status}: {count}"
        )

    print("\nAI statistics:")

    print(
        f"  Total calls: {STATS.total_calls}"
    )

    print(
        f"  Failed JSON parses: {STATS.failed_json_parses}"
    )

    print(
        f"  Average time/call: {STATS.avg_time_sec:.2f}s"
    )

    print(
        f"\nOutput directory: {OUTPUT_DIR}"
    )

    print(
        "\nPipeline hoàn tất."
    )
