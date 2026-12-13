
"""
normalizer.py

Chuẩn hóa kết quả từ:
- B3: Nuclei
- B4: AI Enricher
- B5: AI Probe

Tất cả được chuyển thành Finding thống nhất.

Nguyên tắc:
- Không tự xác minh lỗ hổng.
- Không tự thay đổi kết luận của AI.
- Không tự gán severity khi nguồn không cung cấp.
- CVE chính thức phải lấy từ dữ liệu NVD.
- CVE do AI lựa chọn chỉ là gợi ý, không phải lỗ hổng đã xác minh.
- Giữ lại bằng chứng và dữ liệu gốc.
"""

from dataclasses import asdict, is_dataclass
from typing import Any, Dict, List


from models.finding import Finding


def to_dict(data: Any) -> Dict[str, Any]:
    """
    Chuyển dataclass hoặc dictionary thành dictionary.
    """
    if isinstance(data, dict):
        return data

    if is_dataclass(data):
        return asdict(data)

    if hasattr(data, "__dict__"):
        return dict(data.__dict__)

    raise TypeError(
        f"Không thể chuyển {type(data).__name__} thành dictionary"
    )


def normalize_confidence(value: Any):
    """
    Chuẩn hóa confidence về high/medium/low.

    Không tự suy luận confidence.
    Giá trị không hợp lệ được chuyển thành None.
    """
    if value is None:
        return None

    value = str(value).strip().lower()

    if value in ("high", "medium", "low"):
        return value

    return None


def normalize_severity(value: Any):
    """
    Chuẩn hóa severity nếu nguồn có cung cấp.
    """
    if value is None:
        return None

    value = str(value).strip().lower()

    if value in (
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "informational",
    ):
        return value

    return value or None


def normalize_nuclei(records: List[Any]) -> List[Finding]:
    """
    Chuyển kết quả Nuclei thành Finding.

    Một template match được ghi nhận là phát hiện từ Nuclei.
    Không khẳng định đây là xác minh độc lập.
    """
    findings = []

    for item in records:
        data = to_dict(item)

        target = (
            data.get("scan_url")
            or data.get("matched_at")
            or data.get("target")
            or ""
        )

        title = (
            data.get("name")
            or data.get("template_id")
            or "Nuclei finding"
        )

        evidence = {
            "template_id": data.get("template_id"),
            "matched_at": data.get("matched_at"),
            "matcher_name": data.get("matcher_name"),
            "detection_type": data.get("type"),
        }

        metadata = {
            "raw": data
        }

        findings.append(
            Finding(
                source="nuclei",
                finding_type="template_match",
                title=title,
                target=target,
                severity=normalize_severity(
                    data.get("severity")
                ),
                confidence=None,
                status="detected",
                description=data.get("description") or "",
                evidence=evidence,
                metadata=metadata,
            )
        )

    return findings


def normalize_enrichment(records: List[Any]) -> List[Finding]:
    """
    Chuyển CVE suggestions từ AI Enricher thành Finding.

    Dữ liệu CVE chính thức lấy từ NVD:
    - CVE ID
    - Description
    - CVSS
    - Severity
    - CWE
    - Published date
    - Last modified date
    - NVD URL

    AI chỉ cung cấp:
    - Confidence
    - Reason

    Đây chỉ là gợi ý về CVE có khả năng liên quan,
    không phải kết quả xác minh lỗ hổng.
    """
    findings = []

    for item in records:
        data = to_dict(item)

        host = data.get("host") or ""
        port = data.get("port")

        target = f"{host}:{port}" if port else host

        vendor = data.get("vendor") or ""
        product = data.get("product") or ""
        version = data.get("version") or ""

        suggestions = data.get("cve_suggestions") or []

        for suggestion in suggestions:
            if not isinstance(suggestion, dict):
                continue

            cve_id = (
                suggestion.get("cve_id")
                or suggestion.get("id")
            )

            # Không tạo Finding nếu không có CVE ID hợp lệ.
            if not cve_id:
                continue

            cve_id = str(cve_id).strip().upper()

            if not cve_id.startswith("CVE-"):
                continue

            # Thông tin CVE chính thức từ NVD.
            # Không lấy description hoặc CVSS do AI tự tạo.
            nvd_description = (
                suggestion.get("description") or ""
            )

            cvss = suggestion.get("cvss")

            severity = normalize_severity(
                suggestion.get("severity")
            )

            cwe = suggestion.get("cwe") or []

            published = suggestion.get("published")
            last_modified = suggestion.get("last_modified")

            nvd_url = suggestion.get("nvd_url") or (
                f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            )

            # Lý do lựa chọn do AI cung cấp.
            reason = suggestion.get("reason") or ""

            confidence = normalize_confidence(
                suggestion.get("confidence")
            )

            findings.append(
                Finding(
                    source="ai_enricher",
                    finding_type="cve_suggestion",
                    title=cve_id,
                    target=target,
                    severity=severity,
                    confidence=confidence,
                    status="suggested",
                    description=nvd_description,
                    evidence={
                        "vendor": vendor,
                        "product": product,
                        "version": version,
                        "reason": reason,
                    },
                    metadata={
                        "cve_id": cve_id,

                        # Dữ liệu CVE từ NVD.
                        "nvd": {
                            "cvss": cvss,
                            "severity": severity,
                            "cwe": cwe,
                            "published": published,
                            "last_modified": last_modified,
                            "nvd_url": nvd_url,
                            "description": nvd_description,
                            "cpe_name": suggestion.get("cpe_name"),
                            "version_match": suggestion.get(
                                "version_match"
                            ),
                            "source": suggestion.get("source"),
                        },

                        # Dữ liệu AI.
                        "ai": {
                            "confidence": confidence,
                            "reason": reason,
                        },

                        "enrichment_notes": data.get("notes", ""),

                        # Bảo toàn dữ liệu gốc.
                        "raw_suggestion": suggestion,
                        "raw_enrichment": data,
                    },
                )
            )

    return findings


def normalize_probe(records: List[Any]) -> List[Finding]:
    """
    Chuyển kết quả AI Probe thành Finding.

    Verdict của AI được giữ nguyên trong metadata.

    Python chỉ ánh xạ verdict sang trạng thái thống nhất:
    vulnerable     -> detected
    not_vulnerable -> not_detected
    unknown        -> inconclusive

    Không thực hiện đánh giá lại evidence.
    """
    findings = []

    status_mapping = {
        "vulnerable": "detected",
        "not_vulnerable": "not_detected",
        "unknown": "inconclusive",
    }

    for item in records:
        data = to_dict(item)

        endpoint = data.get("endpoint") or ""
        parameter = data.get("parameter") or ""

        ai_verdict = str(
            data.get("ai_verdict") or "unknown"
        ).strip().lower()

        result_verdict = str(
            data.get("verdict") or ai_verdict
        ).strip().lower()

        status = status_mapping.get(
            result_verdict,
            "inconclusive",
        )

        confidence = normalize_confidence(
            data.get("ai_confidence")
        )

        reason = (
            data.get("reason")
            or data.get("ai_analysis")
            or ""
        )

        payload = data.get("payload")

        evidence = {
            "payload": payload,
            "payload_reason": data.get("payload_reason"),

            "baseline_status": data.get("baseline_status"),
            "test_status": data.get("test_status"),

            "baseline_length": data.get("baseline_length"),
            "test_length": data.get("test_length"),

            "http_evidence": data.get("evidence") or {},

            "response_excerpt": data.get("response_excerpt"),
        }

        metadata = {
            "ai_verdict": ai_verdict,
            "result_verdict": result_verdict,
            "ai_confidence": confidence,
            "ai_analysis": data.get("ai_analysis"),
            "raw_probe_result": data,
        }

        findings.append(
            Finding(
                source="ai_probe",
                finding_type="sql_injection",
                title="SQL Injection assessment",
                target=endpoint,
                affected_parameter=parameter,
                severity=None,
                confidence=confidence,
                status=status,
                description=reason,
                evidence=evidence,
                metadata=metadata,
            )
        )

    return findings


def normalize_all(
    nuclei_records=None,
    enrichment_records=None,
    probe_records=None,
) -> List[Finding]:
    """
    Chuẩn hóa tất cả kết quả của pipeline.
    """
    findings = []

    findings.extend(
        normalize_nuclei(nuclei_records or [])
    )

    findings.extend(
        normalize_enrichment(enrichment_records or [])
    )

    findings.extend(
        normalize_probe(probe_records or [])
    )

    return findings
