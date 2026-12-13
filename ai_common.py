"""
ai_common.py
Thư viện dùng chung để giao tiếp với Ollama, trích xuất và kiểm tra định dạng JSON
trong phản hồi của mô hình, đồng thời theo dõi số lần gọi mô hình, số lần JSON sai
định dạng và thời gian xử lý để phục vụ đánh giá ở Chương 3 (mục B4, B5).
"""
import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Optional

import requests

from config import OLLAMA_HOST, OLLAMA_MODEL, OLLAMA_MAX_RETRIES, OLLAMA_TIMEOUT

logger = logging.getLogger("ai_common")


@dataclass
class CallStats:
    """Thống kê việc gọi mô hình, dùng cho các chỉ số đánh giá ở mục 3.3."""
    total_calls: int = 0
    failed_json_parses: int = 0
    total_time_sec: float = 0.0

    def record(self, elapsed: float, json_ok: bool) -> None:
        self.total_calls += 1
        self.total_time_sec += elapsed
        if not json_ok:
            self.failed_json_parses += 1

    @property
    def avg_time_sec(self) -> float:
        return self.total_time_sec / self.total_calls if self.total_calls else 0.0

    def reset(self) -> None:
        self.total_calls = 0
        self.failed_json_parses = 0
        self.total_time_sec = 0.0


STATS = CallStats()


def _extract_json(text: str):
    """Trích xuất khối JSON đầu tiên từ phản hồi thô của mô hình."""
    cleaned = text.strip()
    cleaned = re.sub(r"^```(json)?", "", cleaned, flags=re.IGNORECASE).strip()
    cleaned = re.sub(r"```$", "", cleaned).strip()

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    match = re.search(r"(\{.*\}|\[.*\])", cleaned, flags=re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            return None
    return None


def call_ollama(prompt: str, system: Optional[str] = None,
                 model: str = OLLAMA_MODEL, json_mode: bool = True,
                 timeout: int = OLLAMA_TIMEOUT) -> str:
    """Gọi Ollama qua endpoint /api/generate, trả về chuỗi phản hồi thô."""
    payload = {"model": model, "prompt": prompt, "stream": False}
    if system:
        payload["system"] = system
    if json_mode:
        payload["format"] = "json"

    resp = requests.post(f"{OLLAMA_HOST}/api/generate", json=payload, timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    return data.get("response", "")


def call_ollama_json(prompt: str, system: Optional[str] = None,
                      model: str = OLLAMA_MODEL,
                      retries: int = OLLAMA_MAX_RETRIES) -> Optional[dict]:
    """
    Gọi Ollama và đảm bảo phản hồi là JSON hợp lệ.
    Thử lại tối đa `retries` lần nếu mô hình trả JSON sai định dạng hoặc lỗi kết nối.
    Mỗi lần gọi đều được ghi nhận vào STATS, phục vụ các chỉ số đánh giá ở mục 3.3.
    """
    last_raw = None
    for attempt in range(1, retries + 1):
        start = time.time()
        try:
            raw = call_ollama(prompt, system=system, model=model, json_mode=True)
        except requests.RequestException as exc:
            elapsed = time.time() - start
            STATS.record(elapsed, json_ok=False)
            logger.warning("Gọi Ollama thất bại (lần %d/%d): %s", attempt, retries, exc)
            continue

        last_raw = raw
        parsed = _extract_json(raw)
        elapsed = time.time() - start
        STATS.record(elapsed, json_ok=parsed is not None)

        if parsed is not None:
            return parsed

        logger.warning("JSON sai định dạng (lần %d/%d). Phản hồi thô: %.200s",
                        attempt, retries, raw)

    logger.error("Không nhận được JSON hợp lệ sau %d lần thử. Phản hồi cuối: %.300s",
                 retries, last_raw)
    return None