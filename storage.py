
"""
storage.py

B6 - Lưu trữ kết quả Pentest Auto.

Lưu:
- Services từ Nmap.
- Kết quả NVD Scanner.
- Enrichment từ AI.
- Probe results từ AI Probe.
- Findings đã được chuẩn hóa.

Hình thức:
- SQLite: assets.db
- JSON Lines: các file kết quả từng giai đoạn.

Nguyên tắc:
- Lưu riêng dữ liệu NVD và kết quả AI.
- Không để AI ghi đè dữ liệu CVE gốc.
- Bảo toàn dữ liệu gốc bằng raw_json.
- Hỗ trợ nâng cấp database từ phiên bản cũ.
"""

import json
import os
import sqlite3

from contextlib import contextmanager
from typing import Any, Dict, Iterable

from config import DB_PATH, OUTPUT_DIR


SCHEMA = """
CREATE TABLE IF NOT EXISTS nvd_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT,
    port INTEGER,
    service TEXT,
    product TEXT,
    version TEXT,
    cpe_name TEXT,
    status TEXT,
    cve_count INTEGER,
    error TEXT,
    raw_json TEXT
);

CREATE TABLE IF NOT EXISTS nvd_cve_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT,
    port INTEGER,
    cpe_name TEXT,
    cve_id TEXT,
    description TEXT,
    cvss_score REAL,
    cvss_severity TEXT,
    cwe TEXT,
    nvd_url TEXT,
    published TEXT,
    last_modified TEXT,
    cvss_version TEXT,
    cvss_vector TEXT,
    cvss_json TEXT,
    raw_json TEXT
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT,
    port INTEGER,
    protocol TEXT,
    service TEXT,
    product TEXT,
    version TEXT,
    banner TEXT
);

CREATE TABLE IF NOT EXISTS enrichments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT,
    port INTEGER,
    vendor TEXT,
    product TEXT,
    version TEXT,
    cve_suggestions TEXT,
    notes TEXT,
    raw_json TEXT
);

CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint TEXT,
    parameter TEXT,
    payload TEXT,
    http_status INTEGER,
    verdict TEXT,
    reason TEXT,
    raw_json TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT,
    finding_type TEXT,
    title TEXT,
    target TEXT,
    affected_parameter TEXT,
    severity TEXT,
    confidence TEXT,
    status TEXT,
    description TEXT,
    evidence TEXT,
    metadata TEXT,
    schema_version TEXT,
    raw_json TEXT
);
"""


def _ensure_column(
    conn: sqlite3.Connection,
    table: str,
    column: str,
    definition: str,
) -> None:
    """
    Bổ sung cột còn thiếu cho database được tạo từ phiên bản cũ.
    """
    columns = {
        row["name"]
        for row in conn.execute(
            f"PRAGMA table_info({table})"
        ).fetchall()
    }

    if column not in columns:
        conn.execute(
            f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
        )


@contextmanager
def get_conn():
    """
    Mở SQLite connection và tự động commit/rollback/close.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    db_parent = os.path.dirname(DB_PATH)

    if db_parent:
        os.makedirs(db_parent, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def init_db() -> None:
    """
    Khởi tạo database và nâng cấp schema cũ nếu cần.
    """
    with get_conn() as conn:
        conn.executescript(SCHEMA)

        # Nâng cấp bảng enrichments.
        _ensure_column(
            conn,
            "enrichments",
            "raw_json",
            "TEXT",
        )

        # Nâng cấp bảng probe_results.
        _ensure_column(
            conn,
            "probe_results",
            "raw_json",
            "TEXT",
        )

        # Nâng cấp bảng nvd_cve_results.
        _ensure_column(
            conn,
            "nvd_cve_results",
            "published",
            "TEXT",
        )

        _ensure_column(
            conn,
            "nvd_cve_results",
            "last_modified",
            "TEXT",
        )

        _ensure_column(
            conn,
            "nvd_cve_results",
            "cvss_version",
            "TEXT",
        )

        _ensure_column(
            conn,
            "nvd_cve_results",
            "cvss_vector",
            "TEXT",
        )

        _ensure_column(
            conn,
            "nvd_cve_results",
            "cvss_json",
            "TEXT",
        )


def _json_dump(data: Any) -> str:
    """
    Serialize dữ liệu thành JSON UTF-8.
    """
    return json.dumps(
        data,
        ensure_ascii=False,
        default=str,
    )


def _get_cvss_data(cve: Dict[str, Any]) -> Dict[str, Any]:
    """
    Chuẩn hóa dữ liệu CVSS từ NVD Scanner.

    Hỗ trợ:
    - cvss dạng dictionary.
    - cvss dạng số.
    - Các trường cvss_score/cvss_severity của phiên bản cũ.

    Không tự tính toán hoặc suy luận CVSS.
    """
    cvss = cve.get("cvss")

    if isinstance(cvss, dict):
        score = (
            cvss.get("baseScore")
            or cvss.get("score")
            or cvss.get("cvss_score")
        )

        severity = (
            cvss.get("baseSeverity")
            or cvss.get("severity")
            or cvss.get("cvss_severity")
        )

        version = (
            cvss.get("version")
            or cvss.get("cvss_version")
        )

        vector = (
            cvss.get("vectorString")
            or cvss.get("vector")
            or cvss.get("cvss_vector")
        )

    elif isinstance(cvss, (int, float)):
        score = cvss
        severity = cve.get("cvss_severity")
        version = cve.get("cvss_version")
        vector = cve.get("cvss_vector")

    else:
        score = cve.get("cvss_score")
        severity = cve.get("cvss_severity")
        version = cve.get("cvss_version")
        vector = cve.get("cvss_vector")

    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None

    return {
        "score": score,
        "severity": severity,
        "version": version,
        "vector": vector,
        "raw": cvss,
    }


def _get_cve_dates(cve: Dict[str, Any]) -> Dict[str, Any]:
    """
    Lấy ngày công bố và ngày cập nhật CVE.

    Hỗ trợ trường trực tiếp hoặc dictionary dates.
    """
    dates = cve.get("dates") or {}

    if not isinstance(dates, dict):
        dates = {}

    return {
        "published": (
            cve.get("published")
            or dates.get("published")
        ),
        "last_modified": (
            cve.get("last_modified")
            or dates.get("last_modified")
            or dates.get("lastModified")
        ),
    }


def save_service(
    conn: sqlite3.Connection,
    svc: Dict[str, Any],
) -> None:
    """
    Lưu thông tin dịch vụ từ Nmap.
    """
    conn.execute(
        """
        INSERT INTO services (
            host, port, protocol, service,
            product, version, banner
        )
        VALUES (
            :host, :port, :protocol, :service,
            :product, :version, :banner
        )
        """,
        {
            "host": svc.get("host"),
            "port": svc.get("port"),
            "protocol": svc.get("protocol"),
            "service": svc.get("service"),
            "product": svc.get("product"),
            "version": svc.get("version"),
            "banner": svc.get("banner"),
        },
    )


def save_enrichment(
    conn: sqlite3.Connection,
    host: str,
    port: int,
    result: Dict[str, Any],
) -> None:
    """
    Lưu kết quả AI Enricher.

    cve_suggestions:
        Danh sách CVE được AI lựa chọn từ dữ liệu NVD.

    raw_json:
        Bảo toàn toàn bộ kết quả Enricher.
    """
    conn.execute(
        """
        INSERT INTO enrichments (
            host, port, vendor, product, version,
            cve_suggestions, notes, raw_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            host,
            port,
            result.get("vendor", ""),
            result.get("product", ""),
            result.get("version", ""),
            _json_dump(result.get("cve_suggestions", [])),
            result.get("notes", ""),
            _json_dump(result),
        ),
    )


def save_probe_result(
    conn: sqlite3.Connection,
    endpoint: str,
    parameter: str,
    payload: str,
    http_status: int,
    verdict: str,
    reason: str,
    raw_result: Dict[str, Any] = None,
) -> None:
    """
    Lưu kết quả AI Probe.

    http_status là test_status.
    raw_json lưu thêm baseline, payload, evidence và AI analysis.
    """
    conn.execute(
        """
        INSERT INTO probe_results (
            endpoint, parameter, payload,
            http_status, verdict, reason, raw_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            endpoint,
            parameter,
            payload,
            http_status,
            verdict,
            reason,
            _json_dump(raw_result or {}),
        ),
    )


def save_finding(
    conn: sqlite3.Connection,
    finding: Dict[str, Any],
) -> None:
    """
    Lưu một Finding đã được chuẩn hóa.
    """
    conn.execute(
        """
        INSERT INTO findings (
            source,
            finding_type,
            title,
            target,
            affected_parameter,
            severity,
            confidence,
            status,
            description,
            evidence,
            metadata,
            schema_version,
            raw_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            finding.get("source"),
            finding.get("finding_type"),
            finding.get("title"),
            finding.get("target"),
            finding.get("affected_parameter"),
            finding.get("severity"),
            finding.get("confidence"),
            finding.get("status"),
            finding.get("description"),
            _json_dump(finding.get("evidence", {})),
            _json_dump(finding.get("metadata", {})),
            finding.get("schema_version", "1.0"),
            _json_dump(finding),
        ),
    )


def append_jsonl(
    path: str,
    records: Iterable[Dict[str, Any]],
) -> None:
    """
    Ghi thêm nhiều record vào file JSONL.
    Mỗi record nằm trên một dòng riêng.
    """
    os.makedirs(
        os.path.dirname(path) or ".",
        exist_ok=True,
    )

    with open(path, "a", encoding="utf-8") as f:
        for record in records:
            f.write(_json_dump(record) + "\n")


def save_nvd_scan(
    conn: sqlite3.Connection,
    result: Dict[str, Any],
) -> None:
    """
    Lưu kết quả tra cứu NVD của một dịch vụ.

    Lưu:
    - Trạng thái scan.
    - CPE được nhận diện.
    - Toàn bộ danh sách CVE từ NVD.
    - CVSS, CWE, dates và NVD URL.

    Mỗi CVE được lưu thành một record riêng.

    Lưu ý:
    Kết quả NVD không đồng nghĩa với việc máy chủ
    thực sự tồn tại lỗ hổng.
    """

    conn.execute(
        """
        INSERT INTO nvd_scans (
            host, port, service, product, version,
            cpe_name, status, cve_count, error, raw_json
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result.get("host"),
            result.get("port"),
            result.get("service"),
            result.get("product"),
            result.get("version"),
            result.get("cpe_name"),
            result.get("status"),
            result.get("cve_count", 0),
            result.get("error"),
            _json_dump(result),
        ),
    )

    for cve in result.get("cves", []):
        if not isinstance(cve, dict):
            continue

        cvss = _get_cvss_data(cve)
        dates = _get_cve_dates(cve)

        conn.execute(
            """
            INSERT INTO nvd_cve_results (
                host,
                port,
                cpe_name,
                cve_id,
                description,
                cvss_score,
                cvss_severity,
                cwe,
                nvd_url,
                published,
                last_modified,
                cvss_version,
                cvss_vector,
                cvss_json,
                raw_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.get("host"),
                result.get("port"),
                result.get("cpe_name"),
                cve.get("cve_id"),
                cve.get("description"),
                cvss.get("score"),
                cvss.get("severity"),
                _json_dump(cve.get("cwe", [])),
                cve.get("nvd_url"),
                dates.get("published"),
                dates.get("last_modified"),
                cvss.get("version"),
                cvss.get("vector"),
                _json_dump(cvss.get("raw")),
                _json_dump(cve),
            ),
        )
