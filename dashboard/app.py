"""
dashboard/app.py

Pentest Auto Dashboard

Hiển thị dữ liệu từ SQLite:
- B2: Services
- B4: AI Enrichment / CVE Suggestions
- B4.2: NVD Scanner / CVE Results
- B3-B5: Normalized Findings
- B5: AI Probe Results

Dashboard chỉ đọc dữ liệu từ SQLite.
Không thực hiện scan, không gửi HTTP request
và không thay đổi cấu trúc database.
"""

import os
import sys
import json

sys.path.append(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)

from flask import Flask, render_template_string
from storage import get_conn


app = Flask(__name__)


# =========================================================
# HTML TEMPLATE
# =========================================================

TEMPLATE = """
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Pentest Auto Dashboard</title>

<style>
:root {
    --bg: #ffffff;
    --panel: #ffffff;
    --panel2: #f3f4f6;
    --border: #e5e7eb;
    --text: #111827;
    --muted: #6b7280;
    --blue: #2563eb;
    --green: #15803d;
    --red: #dc2626;
    --yellow: #b45309;
    --purple: #9333ea;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    font-family: Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
}

/* =========================================================
   SIDEBAR
========================================================= */

.sidebar {
    width: 235px;
    position: fixed;
    top: 0;
    bottom: 0;
    left: 0;
    padding: 25px 18px;
    background: #f9fafb;
    border-right: 1px solid var(--border);
    overflow-y: auto;
}

.logo {
    font-size: 21px;
    font-weight: bold;
    margin-bottom: 5px;
    color: #111827;
}

.logo span {
    color: var(--blue);
}

.subtitle {
    font-size: 11px;
    color: var(--muted);
    margin-bottom: 35px;
}

.nav-title {
    color: var(--muted);
    font-size: 11px;
    margin: 25px 0 10px;
    text-transform: uppercase;
}

.sidebar a {
    display: block;
    padding: 11px 12px;
    margin-bottom: 5px;
    color: #4b5563;
    text-decoration: none;
    border-radius: 7px;
    font-size: 14px;
}

.sidebar a:hover {
    background: #e5e7eb;
    color: #111827;
}

/* =========================================================
   MAIN CONTENT
========================================================= */

.main {
    margin-left: 235px;
    padding: 30px;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 30px;
    gap: 15px;
}

.header h1 {
    margin: 0 0 8px;
    font-size: 25px;
    color: #111827;
}

.header p {
    color: var(--muted);
    margin: 0;
    font-size: 13px;
}

.status {
    padding: 8px 13px;
    background: #dcfce7;
    color: #15803d;
    border-radius: 20px;
    font-size: 12px;
    white-space: nowrap;
    font-weight: bold;
}

/* =========================================================
   SECTIONS
========================================================= */

.section {
    margin-top: 35px;
    scroll-margin-top: 20px;
}

.section h2 {
    font-size: 18px;
    margin-bottom: 16px;
    color: #111827;
}

/* =========================================================
   OVERVIEW CARDS
========================================================= */

.cards {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 15px;
}

.card {
    background: var(--panel);
    border: 1px solid var(--border);
    padding: 20px;
    border-radius: 10px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
}

.card-label {
    color: var(--muted);
    font-size: 13px;
}

.card-value {
    font-size: 30px;
    font-weight: bold;
    margin-top: 12px;
    color: #111827;
}

.card-description {
    color: var(--muted);
    font-size: 11px;
    margin-top: 8px;
}

/* =========================================================
   PANELS
========================================================= */

.panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.04);
}

.panel-header {
    padding: 15px 18px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    background: #ffffff;
}

.panel-header h3 {
    margin: 0;
    font-size: 15px;
    color: #111827;
}

/* =========================================================
   SEARCH
========================================================= */

.search {
    background: #ffffff;
    border: 1px solid #d1d5db;
    border-radius: 6px;
    padding: 9px 12px;
    color: #111827;
    width: 230px;
    max-width: 100%;
    outline: none;
}

.search:focus {
    border-color: var(--blue);
    box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.12);
}

.search::placeholder {
    color: #9ca3af;
}

/* =========================================================
   TABLES
========================================================= */

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 650px;
}

th, td {
    padding: 13px 15px;
    text-align: left;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
    vertical-align: top;
}

th {
    color: #4b5563;
    font-size: 11px;
    text-transform: uppercase;
    background: #f3f4f6;
    font-weight: bold;
}

td {
    color: #374151;
}

tr:hover td {
    background: #f9fafb;
}

.empty {
    text-align: center;
    padding: 30px;
    color: var(--muted);
}

/* =========================================================
   STATUS BADGES
========================================================= */

.badge {
    display: inline-block;
    padding: 5px 9px;
    border-radius: 5px;
    font-size: 11px;
    font-weight: bold;
    white-space: nowrap;
}

.detected {
    background: #fee2e2;
    color: #b91c1c;
}

.suggested {
    background: #fef3c7;
    color: #92400e;
}

.not-detected {
    background: #dcfce7;
    color: #166534;
}

.inconclusive {
    background: #e5e7eb;
    color: #374151;
}

/* =========================================================
   SEVERITY COLORS
========================================================= */

.high {
    color: #dc2626;
    font-weight: bold;
}

.medium {
    color: #b45309;
    font-weight: bold;
}

.low {
    color: #15803d;
    font-weight: bold;
}

.neutral {
    color: var(--muted);
}

/* =========================================================
   DETAILS AND EVIDENCE
========================================================= */

details {
    margin-top: 8px;
}

summary {
    cursor: pointer;
    color: var(--blue);
    font-size: 12px;
}

summary:hover {
    text-decoration: underline;
}

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #f3f4f6;
    color: #1f2937;
    border: 1px solid var(--border);
    padding: 13px;
    border-radius: 7px;
    font-size: 12px;
    max-width: 900px;
}

/* =========================================================
   CVE CARDS
========================================================= */

.nvd-link {
    color: var(--blue);
    text-decoration: none;
    margin-left: 8px;
    font-size: 12px;
}

.nvd-link:hover {
    text-decoration: underline;
}

.cve-card {
    background: #f9fafb;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 13px;
    margin-bottom: 10px;
}

.cve-card:last-child {
    margin-bottom: 0;
}

.cve-title {
    font-weight: bold;
    color: var(--blue);
    font-size: 14px;
}

.cve-meta {
    display: grid;
    grid-template-columns: repeat(2, minmax(100px, 1fr));
    gap: 10px;
    margin: 12px 0;
}

.cve-meta-item {
    background: #f3f4f6;
    border-radius: 6px;
    padding: 9px;
}

.cve-meta-label {
    color: var(--muted);
    font-size: 10px;
    margin-bottom: 5px;
}

.cve-meta-value {
    font-size: 13px;
    color: #111827;
    overflow-wrap: anywhere;
}

.cve-description {
    color: #374151;
    font-size: 12px;
    line-height: 1.6;
    margin-top: 10px;
}

.cve-reason {
    color: #6b21a8;
    font-size: 12px;
    line-height: 1.6;
    margin-top: 10px;
}

.cve-note {
    color: #92400e;
    font-size: 11px;
    margin-top: 12px;
    background: #fef3c7;
    padding: 8px;
    border-radius: 5px;
}

.info-note {
    color: var(--muted);
    font-size: 12px;
    line-height: 1.6;
    margin-top: 12px;
}

/* =========================================================
   FOOTER
========================================================= */

.footer {
    margin-top: 40px;
    padding: 20px 0;
    border-top: 1px solid var(--border);
    color: var(--muted);
    font-size: 12px;
}

/* =========================================================
   RESPONSIVE
========================================================= */

@media (max-width: 1200px) {
    .cards {
        grid-template-columns: repeat(3, 1fr);
    }
}

@media (max-width: 1000px) {
    .cards {
        grid-template-columns: repeat(2, 1fr);
    }
}

@media (max-width: 700px) {
    .sidebar {
        position: static;
        width: 100%;
        height: auto;
        border-right: none;
        border-bottom: 1px solid var(--border);
    }

    .sidebar a {
        display: inline-block;
    }

    .main {
        margin-left: 0;
        padding: 18px;
    }

    .cards {
        grid-template-columns: repeat(2, 1fr);
    }

    .header {
        align-items: flex-start;
        flex-direction: column;
    }

    .panel-header {
        align-items: flex-start;
        flex-direction: column;
    }
}

@media (max-width: 450px) {
    .cards {
        grid-template-columns: 1fr;
    }

    .cve-meta {
        grid-template-columns: 1fr;
    }
}

</style>
</head>

<body>

<!-- SIDEBAR -->

<aside class="sidebar">

    <div class="logo">PENTEST <span>AUTO</span></div>
    <div class="subtitle">WEB SECURITY ANALYSIS</div>

    <div class="nav-title">Overview</div>
    <a href="#overview">Dashboard</a>

    <div class="nav-title">Pipeline Results</div>
    <a href="#services">B2 - Services</a>
    <a href="#enrichments">B4 - AI Enricher</a>
    <a href="#nvd">B4.2 - NVD Scanner</a>
    <a href="#findings">Findings</a>
    <a href="#probes">B5 - AI Probe</a>

</aside>


<!-- MAIN CONTENT -->

<main class="main">

    <header class="header">
        <div>
            <h1>Security Dashboard</h1>
            <p>Automated Web Reconnaissance & Vulnerability Detection</p>
        </div>

        <div class="status">● Database Connected</div>
    </header>


    <!-- OVERVIEW -->

    <section class="section" id="overview">

        <h2>Overview</h2>

        <div class="cards">

            <div class="card">
                <div class="card-label">Service Records</div>
                <div class="card-value">{{ stats.services }}</div>
                <div class="card-description">B2 · Nmap</div>
            </div>

            <div class="card">
                <div class="card-label">AI CVE Suggestions</div>
                <div class="card-value">{{ stats.cve_suggestions }}</div>
                <div class="card-description">B4 · AI Enricher</div>
            </div>

            <div class="card">
                <div class="card-label">NVD CVE Records</div>
                <div class="card-value">{{ stats.nvd_cves }}</div>
                <div class="card-description">B4.2 · NVD Database</div>
            </div>

            <div class="card">
                <div class="card-label">Detected Findings</div>
                <div class="card-value">{{ stats.detected }}</div>
                <div class="card-description">B3 - B5</div>
            </div>

            <div class="card">
                <div class="card-label">Inconclusive Findings</div>
                <div class="card-value">{{ stats.inconclusive }}</div>
                <div class="card-description">Chưa đủ bằng chứng</div>
            </div>

        </div>

        <p class="info-note">
            Các chỉ số trên là tổng số bản ghi hiện có trong database,
            không phải số lượng tài sản hoặc lỗ hổng duy nhất.
        </p>

    </section>


    <!-- SERVICES -->

    <section class="section" id="services">

        <h2>Discovered Services</h2>

        <div class="panel">

            <div class="panel-header">
                <h3>B2 - Nmap Results</h3>
                <input class="search"
                       placeholder="Tìm dịch vụ..."
                       oninput="filterTable(this, 'services-table')">
            </div>

            <div class="table-wrap">
                <table id="services-table">
                    <thead>
                        <tr>
                            <th>Host</th>
                            <th>Port</th>
                            <th>Protocol</th>
                            <th>Service</th>
                            <th>Product</th>
                            <th>Version</th>
                            <th>Banner</th>
                        </tr>
                    </thead>

                    <tbody>
                    {% for s in services %}
                        <tr>
                            <td>{{ s.host or '-' }}</td>
                            <td>{{ s.port or '-' }}</td>
                            <td>{{ s.protocol or '-' }}</td>
                            <td>{{ s.service or '-' }}</td>
                            <td>{{ s.product or '-' }}</td>
                            <td>{{ s.version or '-' }}</td>
                            <td>{{ s.banner or '-' }}</td>
                        </tr>
                    {% else %}
                        <tr>
                            <td colspan="7" class="empty">
                                Chưa có dữ liệu Services
                            </td>
                        </tr>
                    {% endfor %}
                    </tbody>
                </table>
            </div>

        </div>

    </section>


    <!-- ENRICHMENTS -->

    <section class="section" id="enrichments">

        <h2>AI Enrichment & CVE Suggestions</h2>

        <div class="panel">

            <div class="panel-header">
                <h3>B4 - AI Enricher Results</h3>
                <input class="search"
                       placeholder="Tìm CVE..."
                       oninput="filterTable(this, 'enrichment-table')">
            </div>

            <div class="table-wrap">
                <table id="enrichment-table">

                    <thead>
                        <tr>
                            <th>Host</th>
                            <th>Port</th>
                            <th>Vendor</th>
                            <th>Product</th>
                            <th>Version</th>
                            <th>CVE Suggestions</th>
                            <th>AI Notes</th>
                        </tr>
                    </thead>

                    <tbody>
                    {% for e in enrichments %}
                        <tr>
                            <td>{{ e.host or '-' }}</td>
                            <td>{{ e.port or '-' }}</td>
                            <td>{{ e.vendor or '-' }}</td>
                            <td>{{ e.product or '-' }}</td>
                            <td>{{ e.version or '-' }}</td>

                            <td>
                                {% if e.cve_cards %}
                                    <details>
                                        <summary>
                                            Xem {{ e.cve_cards|length }} CVE gợi ý
                                        </summary>

                                        {% for c in e.cve_cards %}
                                            <div class="cve-card">

                                                <div class="cve-title">
                                                    {{ c.cve_id }}
                                                </div>

                                                <div style="margin-top:8px">
                                                    <span class="badge suggested">
                                                        AI Suggested
                                                    </span>

                                                    {% if c.nvd_url %}
                                                        <a class="nvd-link"
                                                           href="{{ c.nvd_url }}"
                                                           target="_blank"
                                                           rel="noopener noreferrer">
                                                            NVD Details
                                                        </a>
                                                    {% endif %}
                                                </div>

                                                <div class="cve-meta">

                                                    <div class="cve-meta-item">
                                                        <div class="cve-meta-label">
                                                            CVSS
                                                        </div>
                                                        <div class="cve-meta-value">
                                                            {{ c.cvss_score }}
                                                        </div>
                                                    </div>

                                                    <div class="cve-meta-item">
                                                        <div class="cve-meta-label">
                                                            Severity
                                                        </div>
                                                        <div class="cve-meta-value">
                                                            <span class="{{ c.severity_class }}">
                                                                {{ c.severity }}
                                                            </span>
                                                        </div>
                                                    </div>

                                                    <div class="cve-meta-item">
                                                        <div class="cve-meta-label">
                                                            AI Confidence
                                                        </div>
                                                        <div class="cve-meta-value">
                                                            {{ c.confidence }}
                                                        </div>
                                                    </div>

                                                    <div class="cve-meta-item">
                                                        <div class="cve-meta-label">
                                                            CWE
                                                        </div>
                                                        <div class="cve-meta-value">
                                                            {{ c.cwe }}
                                                        </div>
                                                    </div>

                                                </div>

                                                <div class="cve-description">
                                                    <strong>NVD Description</strong>
                                                    <p>{{ c.description }}</p>
                                                </div>

                                                <div class="cve-reason">
                                                    <strong>AI Reason</strong>
                                                    <p>{{ c.reason }}</p>
                                                </div>

                                                <div class="cve-note">
                                                    Đây là CVE được AI lựa chọn
                                                    từ danh sách NVD, chưa phải
                                                    lỗ hổng đã được xác minh.
                                                </div>

                                            </div>
                                        {% endfor %}

                                    </details>
                                {% else %}
                                    <span class="neutral">Không có CVE được đề xuất</span>
                                {% endif %}
                            </td>

                            <td>{{ e.notes or '-' }}</td>
                        </tr>
                    {% else %}
                        <tr>
                            <td colspan="7" class="empty">
                                Chưa có dữ liệu Enrichment
                            </td>
                        </tr>
                    {% endfor %}
                    </tbody>

                </table>
            </div>

        </div>

        <p class="info-note">
            NVD cung cấp thông tin CVE chính thức.
            AI chỉ lựa chọn CVE từ danh sách NVD và đưa ra nhận xét,
            không tự tạo CVE ID. AI Suggestions không đồng nghĩa
            với lỗ hổng đã được xác minh.
        </p>

    </section>


    <!-- NVD SCANNER -->

    <section class="section" id="nvd">

        <h2>NVD Vulnerability Results</h2>

        <div class="panel">

            <div class="panel-header">
                <h3>B4.2 - NVD Scan Summary</h3>
                <span class="neutral">
                    {{ nvd_scans|length }} scan records
                </span>
            </div>

            <div class="table-wrap">

                <table id="nvd-scans-table">

                    <thead>
                        <tr>
                            <th>Host</th>
                            <th>Port</th>
                            <th>Service</th>
                            <th>Product</th>
                            <th>Version</th>
                            <th>CPE</th>
                            <th>Status</th>
                            <th>CVE Count</th>
                        </tr>
                    </thead>

                    <tbody>

                    {% for n in nvd_scans %}
                        <tr>
                            <td>{{ n.host or '-' }}</td>
                            <td>{{ n.port or '-' }}</td>
                            <td>{{ n.service or '-' }}</td>
                            <td>{{ n.product or '-' }}</td>
                            <td>{{ n.version or '-' }}</td>
                            <td>{{ n.cpe_name or '-' }}</td>
                            <td>{{ n.status or '-' }}</td>
                            <td>
                                {{ n.cve_count if n.cve_count is not none else 0 }}
                            </td>
                        </tr>
                    {% else %}
                        <tr>
                            <td colspan="8" class="empty">
                                Chưa có dữ liệu NVD Scan
                            </td>
                        </tr>
                    {% endfor %}

                    </tbody>

                </table>

            </div>

        </div>


        <!-- NVD CVE DETAILS -->

        <div class="panel" style="margin-top:20px">

            <div class="panel-header">
                <h3>NVD CVE Database Results</h3>

                <input
                    class="search"
                    placeholder="Tìm CVE..."
                    oninput="filterTable(this, 'nvd-cves-table')"
                >
            </div>

            <div class="table-wrap">

                <table id="nvd-cves-table">

                    <thead>
                        <tr>
                            <th>Host</th>
                            <th>Port</th>
                            <th>CVE ID</th>
                            <th>CVSS</th>
                            <th>Severity</th>
                            <th>CWE</th>
                            <th>Published</th>
                            <th>Last Modified</th>
                            <th>CVSS Version</th>
                            <th>Description</th>
                            <th>Reference</th>
                        </tr>
                    </thead>

                    <tbody>

                    {% for c in nvd_cves %}
                        <tr>

                            <td>{{ c.host or '-' }}</td>
                            <td>{{ c.port or '-' }}</td>

                            <td>
                                <strong>{{ c.cve_id or '-' }}</strong>
                            </td>

                            <td>
                                {{ c.cvss_score if c.cvss_score is not none else '-' }}
                            </td>

                            <td>
                                <span class="{{ c.severity_class }}">
                                    {{ c.cvss_severity or 'N/A' }}
                                </span>
                            </td>

                            <td>{{ c.cwe or '-' }}</td>

                            <td>{{ c.published or '-' }}</td>

                            <td>{{ c.last_modified or '-' }}</td>

                            <td>{{ c.cvss_version or '-' }}</td>

                            <td>
                                <details>
                                    <summary>View Description</summary>
                                    <pre>{{ c.description or '-' }}</pre>

                                    {% if c.cvss_vector %}
                                        <strong>CVSS Vector</strong>
                                        <pre>{{ c.cvss_vector }}</pre>
                                    {% endif %}
                                </details>
                            </td>

                            <td>
                                {% if c.nvd_url %}
                                    <a
                                        class="nvd-link"
                                        href="{{ c.nvd_url }}"
                                        target="_blank"
                                        rel="noopener noreferrer"
                                    >
                                        NVD Details
                                    </a>
                                {% else %}
                                    -
                                {% endif %}
                            </td>

                        </tr>
                    {% else %}
                        <tr>
                            <td colspan="11" class="empty">
                                Chưa có CVE từ NVD
                            </td>
                        </tr>
                    {% endfor %}

                    </tbody>

                </table>

            </div>

        </div>

        <p class="info-note">
            NVD CVE Results là kết quả tra cứu dựa trên CPE và thông tin
            phiên bản. Kết quả này không chứng minh rằng hệ thống mục tiêu
            thực sự tồn tại lỗ hổng hoặc có thể khai thác được.
        </p>

    </section>


    <!-- FINDINGS -->

    <section class="section" id="findings">

        <h2>Vulnerability Findings</h2>

        <div class="panel">

            <div class="panel-header">
                <h3>Normalized Findings</h3>
                <input class="search"
                       placeholder="Tìm finding..."
                       oninput="filterTable(this, 'findings-table')">
            </div>

            <div class="table-wrap">
                <table id="findings-table">

                    <thead>
                        <tr>
                            <th>Source</th>
                            <th>Type</th>
                            <th>Title</th>
                            <th>Target</th>
                            <th>Severity</th>
                            <th>Confidence</th>
                            <th>Status</th>
                            <th>Details</th>
                        </tr>
                    </thead>

                    <tbody>
                    {% for f in findings %}
                        <tr>
                            <td>{{ f.source or '-' }}</td>
                            <td>{{ f.finding_type or '-' }}</td>
                            <td>{{ f.title or '-' }}</td>
                            <td>{{ f.target or '-' }}</td>

                            <td>
                                <span class="{{ f.severity_class }}">
                                    {{ f.severity or 'N/A' }}
                                </span>
                            </td>

                            <td>{{ f.confidence or 'N/A' }}</td>

                            <td>
                                <span class="badge {{ f.status_class }}">
                                    {{ f.status or 'unknown' }}
                                </span>
                            </td>

                            <td>
                                <details>
                                    <summary>Evidence</summary>

                                    <strong>Description</strong>
                                    <pre>{{ f.description or '-' }}</pre>

                                    <strong>Evidence</strong>
                                    <pre>{{ f.evidence_pretty }}</pre>

                                    <strong>Metadata</strong>
                                    <pre>{{ f.metadata_pretty }}</pre>
                                </details>
                            </td>
                        </tr>
                    {% else %}
                        <tr>
                            <td colspan="8" class="empty">
                                Chưa có Findings
                            </td>
                        </tr>
                    {% endfor %}
                    </tbody>

                </table>
            </div>

        </div>

        <p class="info-note">
            Detected: đã ghi nhận kết quả phát hiện từ module tương ứng.
            Suggested: chỉ là đề xuất.
            Inconclusive: chưa đủ bằng chứng để kết luận.
            Not Detected: chưa phát hiện dấu hiệu trong lần kiểm tra.
        </p>

    </section>


    <!-- AI PROBE -->

    <section class="section" id="probes">

        <h2>AI Probe Results</h2>

        <div class="panel">

            <div class="panel-header">
                <h3>B5 - AI HTTP Testing</h3>
                <input class="search"
                       placeholder="Tìm endpoint..."
                       oninput="filterTable(this, 'probes-table')">
            </div>

            <div class="table-wrap">
                <table id="probes-table">

                    <thead>
                        <tr>
                            <th>Endpoint</th>
                            <th>Parameter</th>
                            <th>Payload</th>
                            <th>HTTP Status</th>
                            <th>Verdict</th>
                            <th>Reason</th>
                            <th>Evidence</th>
                        </tr>
                    </thead>

                    <tbody>
                    {% for p in probes %}
                        <tr>
                            <td>{{ p.endpoint or '-' }}</td>
                            <td>{{ p.parameter or '-' }}</td>
                            <td>{{ p.payload or '-' }}</td>
                            <td>{{ p.http_status or '-' }}</td>

                            <td>
                                <span class="badge {{ p.status_class }}">
                                    {{ p.verdict or 'unknown' }}
                                </span>
                            </td>

                            <td>{{ p.reason or '-' }}</td>

                            <td>
                                <details>
                                    <summary>View HTTP Evidence</summary>
                                    <pre>{{ p.raw_pretty }}</pre>
                                </details>
                            </td>
                        </tr>
                    {% else %}
                        <tr>
                            <td colspan="7" class="empty">
                                Chưa có Probe Results
                            </td>
                        </tr>
                    {% endfor %}
                    </tbody>

                </table>
            </div>

        </div>

        <p class="info-note">
            AI Probe sử dụng HTTP response và evidence để đưa ra verdict.
            Verdict do AI đánh giá chưa phải kết quả xác minh độc lập.
        </p>

    </section>


    <footer class="footer">
        Pentest Auto · Automated Web Reconnaissance & Vulnerability Detection
        <br>
        Dashboard chỉ hiển thị dữ liệu được lưu trong SQLite.
    </footer>

</main>


<script>
function filterTable(input, tableId) {
    const keyword = input.value.toLowerCase();
    const table = document.getElementById(tableId);

    if (!table) return;

    const rows = table.querySelectorAll("tbody tr");

    rows.forEach(row => {
        const text = row.innerText.toLowerCase();
        row.style.display = text.includes(keyword) ? "" : "none";
    });
}
</script>

</body>
</html>
"""


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def parse_json(value, default=None):
    """
    Đọc JSON từ SQLite.
    Nếu dữ liệu không hợp lệ, trả về default.
    """
    if default is None:
        default = {}

    if value is None or value == "":
        return default

    if isinstance(value, (dict, list)):
        return value

    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default


def pretty_json(value):
    """
    Format JSON để hiển thị trong Dashboard.
    """
    if isinstance(value, str):
        value = parse_json(value, value)

    return json.dumps(
        value,
        ensure_ascii=False,
        indent=2,
        default=str
    )


def status_class(status):
    """
    Chuyển trạng thái Finding hoặc AI Probe thành CSS class.
    """
    status = str(status or "").strip().lower()

    if status in ("detected", "vulnerable"):
        return "detected"

    if status == "suggested":
        return "suggested"

    if status in ("not_detected", "not_vulnerable"):
        return "not-detected"

    return "inconclusive"


def severity_class(severity):
    """
    Chuyển mức độ nghiêm trọng thành CSS class.
    """
    severity = str(severity or "").strip().lower()

    if severity in ("critical", "high"):
        return "high"

    if severity == "medium":
        return "medium"

    if severity == "low":
        return "low"

    return "neutral"


def get_cvss_data(cve):
    """
    Lấy CVSS từ dữ liệu NVD.

    Hỗ trợ:
    - cvss_score / cvss_severity
    - cvss dạng dictionary
    - cvss_json dạng JSON string
    """
    cvss = cve.get("cvss")

    if not cvss:
        cvss = parse_json(
            cve.get("cvss_json"),
            {}
        )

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

    else:
        score = cvss
        severity = None
        version = None
        vector = None

    if score is None:
        score = cve.get("cvss_score")

    if severity is None:
        severity = cve.get("cvss_severity")

    if version is None:
        version = cve.get("cvss_version")

    if vector is None:
        vector = cve.get("cvss_vector")

    return {
        "score": score if score is not None else "-",
        "severity": severity or "N/A",
        "version": version or "-",
        "vector": vector or "-"
    }


def prepare_cve_card(suggestion):
    """
    Chuẩn bị một CVE Suggestion để hiển thị.

    Thông tin NVD:
        description, cvss, severity, cwe, published,
        last_modified, nvd_url.

    Thông tin AI:
        confidence, reason.

    Hỗ trợ cả cấu trúc dữ liệu phẳng và cấu trúc
    có hai dictionary nvd / ai nếu được sử dụng.
    """
    if not isinstance(suggestion, dict):
        return None

    nvd = suggestion.get("nvd")
    ai = suggestion.get("ai")

    if not isinstance(nvd, dict):
        nvd = {}

    if not isinstance(ai, dict):
        ai = {}

    cve_id = (
        suggestion.get("cve_id")
        or nvd.get("cve_id")
        or ""
    )

    cvss_data = get_cvss_data({
        **nvd,
        **suggestion
    })

    description = (
        suggestion.get("description")
        or nvd.get("description")
        or "-"
    )

    severity = (
        suggestion.get("severity")
        or nvd.get("severity")
        or cvss_data["severity"]
    )

    confidence = (
        suggestion.get("confidence")
        or ai.get("confidence")
        or "N/A"
    )

    reason = (
        suggestion.get("reason")
        or ai.get("reason")
        or "-"
    )

    cwe = (
        suggestion.get("cwe")
        or nvd.get("cwe")
        or "-"
    )

    nvd_url = (
        suggestion.get("nvd_url")
        or nvd.get("nvd_url")
        or ""
    )

    return {
        "cve_id": cve_id or "Unknown CVE",
        "cvss_score": cvss_data["score"],
        "severity": severity or "N/A",
        "severity_class": severity_class(severity),
        "confidence": confidence,
        "cwe": cwe,
        "description": description,
        "reason": reason,
        "nvd_url": nvd_url
    }


# =========================================================
# DASHBOARD ROUTE
# =========================================================

@app.route("/")
def index():

    # Dashboard chỉ đọc dữ liệu.
    # Database và schema phải được khởi tạo bởi pipeline
    # hoặc chương trình chính trước khi chạy Dashboard.

    with get_conn() as conn:

        # -------------------------
        # B2: SERVICES
        # -------------------------

        services = [
            dict(row)
            for row in conn.execute(
                """
                SELECT *
                FROM services
                ORDER BY host, port
                """
            ).fetchall()
        ]

        # -------------------------
        # B4: ENRICHMENTS
        # -------------------------

        enrichments = [
            dict(row)
            for row in conn.execute(
                """
                SELECT *
                FROM enrichments
                ORDER BY id DESC
                """
            ).fetchall()
        ]

        cve_suggestion_count = 0

        for e in enrichments:

            suggestions = parse_json(
                e.get("cve_suggestions"),
                []
            )

            if not isinstance(suggestions, list):
                suggestions = []

            e["cve_cards"] = []

            for suggestion in suggestions:
                card = prepare_cve_card(suggestion)

                if card:
                    e["cve_cards"].append(card)

            cve_suggestion_count += len(e["cve_cards"])

        # -------------------------
        # B4.2: NVD SCANNER
        # -------------------------

        nvd_scans = [
            dict(row)
            for row in conn.execute(
                """
                SELECT *
                FROM nvd_scans
                ORDER BY id DESC
                """
            ).fetchall()
        ]

        nvd_cves = [
            dict(row)
            for row in conn.execute(
                """
                SELECT *
                FROM nvd_cve_results
                ORDER BY id DESC
                """
            ).fetchall()
        ]

        for c in nvd_cves:

            cvss_data = get_cvss_data(c)

            # Ưu tiên giá trị đã lưu trong SQLite.
            # Nếu cột không có giá trị thì đọc từ cvss_json.
            if c.get("cvss_score") is None:
                c["cvss_score"] = (
                    cvss_data["score"]
                    if cvss_data["score"] != "-"
                    else None
                )

            if not c.get("cvss_severity"):
                c["cvss_severity"] = cvss_data["severity"]

            if not c.get("cvss_version"):
                c["cvss_version"] = cvss_data["version"]

            if not c.get("cvss_vector"):
                c["cvss_vector"] = cvss_data["vector"]

            c["severity_class"] = severity_class(
                c.get("cvss_severity")
            )

        # -------------------------
        # B3-B5: FINDINGS
        # -------------------------

        findings = [
            dict(row)
            for row in conn.execute(
                """
                SELECT *
                FROM findings
                ORDER BY id DESC
                """
            ).fetchall()
        ]

        for f in findings:

            f["evidence_pretty"] = pretty_json(
                parse_json(f.get("evidence"), {})
            )

            f["metadata_pretty"] = pretty_json(
                parse_json(f.get("metadata"), {})
            )

            f["status_class"] = status_class(
                f.get("status")
            )

            f["severity_class"] = severity_class(
                f.get("severity")
            )

        # -------------------------
        # B5: PROBE RESULTS
        # -------------------------

        probes = [
            dict(row)
            for row in conn.execute(
                """
                SELECT *
                FROM probe_results
                ORDER BY id DESC
                """
            ).fetchall()
        ]

        for p in probes:

            p["status_class"] = status_class(
                p.get("verdict")
            )

            p["raw_pretty"] = pretty_json(
                parse_json(p.get("raw_json"), {})
            )

        # -------------------------
        # STATISTICS
        # -------------------------

        detected = sum(
            1
            for f in findings
            if str(f.get("status") or "").lower() == "detected"
        )

        inconclusive = sum(
            1
            for f in findings
            if str(f.get("status") or "").lower() == "inconclusive"
        )

        stats = {
            "services": len(services),
            "cve_suggestions": cve_suggestion_count,
            "nvd_cves": len(nvd_cves),
            "detected": detected,
            "inconclusive": inconclusive,
        }

    return render_template_string(
        TEMPLATE,
        stats=stats,
        services=services,
        enrichments=enrichments,
        nvd_scans=nvd_scans,
        nvd_cves=nvd_cves,
        findings=findings,
        probes=probes,
    )


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    print("=" * 55)
    print("PENTEST AUTO DASHBOARD")
    print("=" * 55)

    print("URL: http://127.0.0.1:5000")
    print("Database: SQLite")
    print("Mode: Read-only Dashboard")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )