
"""
finding.py

Model Finding thống nhất cho Pentest Auto.

Mục đích:
- Chuẩn hóa kết quả từ Nuclei, AI Enricher và AI Probe.
- Giúp Dashboard đọc kết quả từ một cấu trúc duy nhất.
- Bảo toàn evidence và metadata gốc.

Lưu ý:
Finding chỉ biểu diễn kết quả của nguồn phát hiện.
Model này không tự xác minh lỗ hổng.
"""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional


VALID_STATUSES = {
    "detected",
    "not_detected",
    "inconclusive",
    "suggested",
}


@dataclass
class Finding:
    """
    Cấu trúc phát hiện bảo mật thống nhất.
    """

    source: str
    finding_type: str
    title: str
    target: str

    affected_parameter: Optional[str] = None
    severity: Optional[str] = None
    confidence: Optional[str] = None

    # detected       : nguồn phát hiện báo có kết quả
    # not_detected   : AI Probe kết luận không phát hiện lỗ hổng
    # inconclusive   : không đủ bằng chứng hoặc không thể kết luận
    # suggested      : AI chỉ đưa ra đề xuất

    status: str = "inconclusive"

    description: str = ""

    # Bằng chứng phục vụ phân tích và hiển thị.
    evidence: Dict[str, Any] = field(default_factory=dict)

    # Dữ liệu bổ sung theo từng nguồn.
    # Ví dụ:
    # metadata["nvd"]: thông tin CVE chính thức.
    # metadata["ai"]: lý do và confidence do AI cung cấp.
    metadata: Dict[str, Any] = field(default_factory=dict)

    schema_version: str = "1.0"

    def __post_init__(self):
        """
        Kiểm tra trạng thái Finding sau khi khởi tạo.
        """
        if self.status not in VALID_STATUSES:
            raise ValueError(
                f"Status không hợp lệ: {self.status}. "
                f"Các giá trị hợp lệ: {sorted(VALID_STATUSES)}"
            )

        if self.evidence is None:
            self.evidence = {}

        if self.metadata is None:
            self.metadata = {}

    def to_dict(self) -> Dict[str, Any]:
        """
        Chuyển Finding thành dictionary để lưu JSON/SQLite.
        """
        return asdict(self)
